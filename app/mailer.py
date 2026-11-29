"""Envoi d'emails transactionnels via SMTP (stdlib uniquement).

Configuration dans `.env` / variables d'environnement :

    SMTP_HOST=smtp.exemple.fr
    SMTP_PORT=587
    SMTP_USER=no-reply@exemple.fr
    SMTP_PASSWORD=...
    SMTP_FROM="Askaria <no-reply@exemple.fr>"
    SMTP_STARTTLS=true     # port 587
    SMTP_SSL=false         # port 465 (TLS implicite)

Si `SMTP_HOST` est vide, `send_email` renvoie simplement False : la
récupération de compte en libre-service est désactivée et seul l'admin
peut réinitialiser un mot de passe.
"""
from __future__ import annotations

import asyncio
import html
import logging
import smtplib
import ssl
from email.message import EmailMessage

from .config import settings

logger = logging.getLogger(__name__)


def _sanitize_header(value: str) -> str:
    """Empêche l'injection d'en-têtes SMTP (CR/LF)."""
    return value.replace("\r", "").replace("\n", "").strip()


def _send_sync(msg: EmailMessage) -> None:
    host = settings.SMTP_HOST.strip()
    port = int(settings.SMTP_PORT)
    timeout = int(settings.SMTP_TIMEOUT)

    if settings.SMTP_SSL:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
            if settings.SMTP_USER:
                smtp.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            smtp.send_message(msg)
        return

    with smtplib.SMTP(host, port, timeout=timeout) as smtp:
        smtp.ehlo()
        if settings.SMTP_STARTTLS:
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
        if settings.SMTP_USER:
            smtp.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        smtp.send_message(msg)


async def send_email(to: str, subject: str, text: str,
                     html_body: str | None = None) -> bool:
    """Envoie un email. Ne lève jamais d'exception (log + False)."""
    to = _sanitize_header(to)
    if not to or "@" not in to or not settings.smtp_configured:
        logger.warning("SMTP non configuré : email non envoyé")
        return False

    msg = EmailMessage()
    msg["From"] = _sanitize_header(settings.SMTP_FROM)
    msg["To"] = to
    msg["Subject"] = _sanitize_header(subject)
    msg.set_content(text)
    if html_body:
        msg.add_alternative(html_body, subtype="html")

    try:
        await asyncio.to_thread(_send_sync, msg)
        logger.info("Email envoyé à %s", to)
        return True
    except Exception as exc:  # noqa: BLE001 — on ne doit jamais casser la requête
        logger.error("Échec de l'envoi de l'email à %s : %s", to, exc)
        return False


async def send_recovery_email(to: str, username: str, code: str,
                              ttl_minutes: int) -> bool:
    """Envoie le nom d'utilisateur + un code de réinitialisation."""
    safe_user = html.escape(username)
    safe_code = html.escape(code)
    subject = "Askaria — Récupération de votre compte"

    text = (
        f"Bonjour {username},\n\n"
        f"Vous avez demandé à récupérer l'accès à votre compte Askaria.\n\n"
        f"Nom d'utilisateur : {username}\n"
        f"Code de réinitialisation : {code}\n\n"
        f"Ce code est valable {ttl_minutes} minutes et ne peut être utilisé "
        f"qu'une seule fois.\n\n"
        f"Si vous n'êtes pas à l'origine de cette demande, ignorez simplement "
        f"cet email : votre mot de passe reste inchangé.\n\n"
        f"— Askaria"
    )

    html_body = f"""\
<!doctype html>
<html lang="fr">
  <body style="margin:0;padding:0;background:#0d0d0d;font-family:Arial,Helvetica,sans-serif;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0"
           style="background:#0d0d0d;padding:32px 16px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0"
                 style="max-width:480px;background:#181818;border-radius:20px;
                        border:1px solid #2a2a2a;overflow:hidden;">
            <tr>
              <td style="padding:28px 28px 8px 28px;text-align:center;">
                <div style="font-size:22px;font-weight:bold;color:#ffffff;">
                  Askaria
                </div>
                <div style="font-size:13px;color:#9e9e9e;margin-top:4px;">
                  Récupération de compte
                </div>
              </td>
            </tr>
            <tr>
              <td style="padding:20px 28px 8px 28px;color:#e0e0e0;font-size:14px;
                         line-height:1.6;">
                Bonjour <strong>{safe_user}</strong>,<br><br>
                Voici les informations permettant de récupérer votre compte :
              </td>
            </tr>
            <tr>
              <td style="padding:8px 28px;">
                <div style="background:#101010;border:1px solid #2a2a2a;
                            border-radius:12px;padding:16px;">
                  <div style="font-size:12px;color:#9e9e9e;margin-bottom:6px;">
                    Nom d'utilisateur
                  </div>
                  <div style="font-size:16px;color:#ffffff;font-weight:bold;
                              margin-bottom:14px;">{safe_user}</div>
                  <div style="font-size:12px;color:#9e9e9e;margin-bottom:6px;">
                    Code de réinitialisation
                  </div>
                  <div style="font-size:30px;letter-spacing:8px;color:#b388ff;
                              font-weight:bold;">{safe_code}</div>
                </div>
              </td>
            </tr>
            <tr>
              <td style="padding:16px 28px 28px 28px;color:#9e9e9e;font-size:13px;
                         line-height:1.6;">
                Ce code est valable <strong style="color:#e0e0e0;">{ttl_minutes} minutes</strong>
                et ne peut être utilisé qu'une seule fois.<br><br>
                Si vous n'êtes pas à l'origine de cette demande, ignorez cet
                email : votre mot de passe reste inchangé.
              </td>
            </tr>
          </table>
          <div style="max-width:480px;color:#616161;font-size:11px;
                      text-align:center;padding-top:16px;">
            Email automatique — merci de ne pas y répondre.
          </div>
        </td>
      </tr>
    </table>
  </body>
</html>
"""
    return await send_email(to, subject, text, html_body)
