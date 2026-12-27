"""Invitations par email : codes à 8 caractères, liés à une adresse email.

Flux :
  1. l'administrateur génère un code pour une adresse email
     (`POST /users/invitations`) ;
  2. le serveur envoie le lien `/invite/{code}` par email (SMTP) ;
  3. la personne ouvre le lien et choisit elle-même son pseudo et son mot de
     passe (`POST /auth/invite/{code}`) ;
  4. le compte est créé avec le rôle `user` et le téléchargement **refusé**,
     puis le code est supprimé : il ne peut plus servir.

Sécurité :
  • code CSPRNG de 8 caractères, alphabets sans I/O/0/1, stocké haché
    (HMAC-SHA256 + SECRET_KEY) et jamais renvoyé après la création ;
  • un nouveau code pour la même adresse invalide le précédent ;
  • validation/inscription limitées par IP (partagé entre workers) ;
  • l'email du compte vient du code, jamais du formulaire.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta

import bcrypt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..database import InvitationCode, User, get_db
from ..mailer import send_invitation_email
from ..rate_limit import enforce_rate_limit
from .auth import (_get_client_ip, create_token, require_admin_console,
                   set_access_cookie, set_refresh_cookie)

router = APIRouter()

# Alphabet sans caractères ambigus (pas de I, O, 0, 1) : 32 symboles.
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_CODE_LEN = 8
_CODE_RE = re.compile(rf"^[{_ALPHABET}]{{{_CODE_LEN}}}$")

# Limites par IP (partagées entre les workers uvicorn).
_CHECK_LIMIT = 30          # ouvertures de lien / IP / fenêtre
_ACCEPT_LIMIT = 10         # créations de compte / IP / fenêtre
_RATE_WINDOW = 600         # 10 minutes


# ── Utilitaires ───────────────────────────────────────────────────────────────

def _normalize_email(value: str) -> str:
    return (value or "").strip().lower()


def _valid_email(value: str) -> bool:
    if not value or len(value) > 200 or value.count("@") != 1:
        return False
    local, domain = value.split("@", 1)
    return bool(local) and "." in domain and not domain.startswith(".")


def _hash_code(code: str) -> str:
    """HMAC déterministe : permet de retrouver un code sans le stocker en clair."""
    return hmac.new(
        settings.SECRET_KEY.encode(),
        f"invite:{code}".encode(),
        hashlib.sha256,
    ).hexdigest()


def _generate_code() -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(_CODE_LEN))


def _normalize_code(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", raw or "").upper()


def _invite_url(request: Request, code: str) -> str:
    return f"{str(request.base_url).rstrip('/')}/invite/{code}"


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() + "Z" if dt else None


def _not_found() -> HTTPException:
    # Message unique : ne distingue pas un code inexistant d'un code expiré.
    return HTTPException(
        status_code=404,
        detail="Invitation introuvable, expirée ou déjà utilisée.",
    )


async def _get_invite(db: AsyncSession, code: str, *,
                      lock: bool = False) -> InvitationCode:
    normalized = _normalize_code(code)
    if not _CODE_RE.fullmatch(normalized):
        raise _not_found()

    stmt = select(InvitationCode).where(
        InvitationCode.code_hash == _hash_code(normalized)
    )
    if lock:
        stmt = stmt.with_for_update()
    invite = (await db.execute(stmt)).scalar_one_or_none()
    if not invite:
        raise _not_found()
    if invite.expires_at <= datetime.utcnow():
        await db.delete(invite)
        await db.commit()
        raise _not_found()
    return invite


# ── Modèles ───────────────────────────────────────────────────────────────────

class InviteRequest(BaseModel):
    email: str

    @field_validator("email")
    @classmethod
    def email_valid(cls, v: str) -> str:
        v = _normalize_email(v)
        if not _valid_email(v):
            raise ValueError("Adresse email invalide.")
        return v


class InviteAccept(BaseModel):
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def username_valid(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 2 or len(v) > 50:
            raise ValueError("Le nom doit faire entre 2 et 50 caractères.")
        if not re.match(r"^[\w\-\.]+$", v):
            raise ValueError("Caractères non autorisés dans le nom d'utilisateur.")
        return v

    @field_validator("password")
    @classmethod
    def password_valid(cls, v: str) -> str:
        minimum = settings.INVITE_MIN_PASSWORD_LENGTH
        if len(v) < minimum:
            raise ValueError(f"Mot de passe trop court (min {minimum} caractères).")
        if len(v) > 200:
            raise ValueError("Mot de passe trop long.")
        return v


# ── Administration ────────────────────────────────────────────────────────────

@router.get("/users/invitations")
async def list_invitations(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin_console),
):
    """Invitations encore valides (les codes sont hachés, jamais réaffichés)."""
    now = datetime.utcnow()
    await db.execute(delete(InvitationCode).where(InvitationCode.expires_at <= now))
    await db.commit()

    rows = (await db.execute(
        select(InvitationCode).order_by(InvitationCode.created_at.desc())
    )).scalars().all()

    return {
        "invitations": [
            {"id": r.id, "email": r.email,
             "created_at": _iso(r.created_at), "expires_at": _iso(r.expires_at)}
            for r in rows
        ],
        "smtp_configured": settings.smtp_configured,
    }


@router.post("/users/invitations")
async def create_invitation(
    body: InviteRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin_console),
):
    """Génère un code pour cette adresse, l'envoie par email et le renvoie."""
    count = (await db.execute(select(func.count(User.id)))).scalar() or 0
    if count >= settings.MAX_USERS:
        raise HTTPException(400, f"Limite {settings.MAX_USERS} utilisateurs atteinte")

    existing = (await db.execute(
        select(User.id).where(func.lower(User.email) == body.email)
    )).scalar_one_or_none()
    if existing:
        raise HTTPException(400, "Un compte utilise déjà cette adresse email.")

    # Un nouveau code remplace l'ancien pour la même adresse.
    await db.execute(
        delete(InvitationCode).where(InvitationCode.email == body.email)
    )

    code = _generate_code()
    while (await db.execute(
        select(InvitationCode.id).where(
            InvitationCode.code_hash == _hash_code(code)
        )
    )).scalar_one_or_none():
        code = _generate_code()

    now = datetime.utcnow()
    invite = InvitationCode(
        email=body.email,
        code_hash=_hash_code(code),
        created_by=admin.id,
        created_at=now,
        expires_at=now + timedelta(hours=settings.INVITE_CODE_TTL_HOURS),
    )
    db.add(invite)
    await db.commit()
    await db.refresh(invite)

    url = _invite_url(request, code)
    sent = await send_invitation_email(
        body.email, code, url, settings.INVITE_CODE_TTL_HOURS
    )

    return {
        "ok": True,
        "id": invite.id,
        "email": body.email,
        "code": code,
        "url": url,
        "expires_at": _iso(invite.expires_at),
        "email_sent": sent,
        "smtp_configured": settings.smtp_configured,
    }


@router.delete("/users/invitations/{invite_id}")
async def revoke_invitation(
    invite_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin_console),
):
    invite = await db.get(InvitationCode, invite_id)
    if not invite:
        raise HTTPException(404, "Invitation introuvable")
    await db.delete(invite)
    await db.commit()
    return {"ok": True}


# ── Public : page d'inscription ───────────────────────────────────────────────

@router.get("/auth/invite/{code}")
async def check_invitation(
    code: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Vérifie le code et renvoie l'email lié (affiché en lecture seule)."""
    await enforce_rate_limit(
        db, f"invite-check:{_get_client_ip(request)}",
        _CHECK_LIMIT, _RATE_WINDOW,
        detail="Trop de tentatives. Réessayez dans quelques minutes.",
    )
    invite = await _get_invite(db, code)
    return {
        "email": invite.email,
        "expires_at": _iso(invite.expires_at),
        "min_password_length": settings.INVITE_MIN_PASSWORD_LENGTH,
    }


@router.post("/auth/invite/{code}")
async def accept_invitation(
    code: str,
    body: InviteAccept,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Crée le compte à partir de l'invitation puis supprime le code."""
    await enforce_rate_limit(
        db, f"invite-accept:{_get_client_ip(request)}",
        _ACCEPT_LIMIT, _RATE_WINDOW,
        detail="Trop de tentatives. Réessayez dans quelques minutes.",
    )
    invite = await _get_invite(db, code, lock=True)

    if (await db.execute(
        select(User.id).where(User.username == body.username)
    )).scalar_one_or_none():
        raise HTTPException(400, "Ce nom d'utilisateur est déjà pris.")

    if (await db.execute(
        select(User.id).where(func.lower(User.email) == invite.email)
    )).scalar_one_or_none():
        raise HTTPException(400, "Un compte existe déjà avec cette adresse email.")

    count = (await db.execute(select(func.count(User.id)))).scalar() or 0
    if count >= settings.MAX_USERS:
        raise HTTPException(400, f"Limite {settings.MAX_USERS} utilisateurs atteinte")

    hashed = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt()).decode()
    user = User(
        username=body.username,
        password=hashed,
        role="user",
        email=invite.email,
        is_active=True,
        can_download=False,
    )

    # Usage unique : le code (et tout autre code pour cette adresse) disparaît.
    await db.execute(
        delete(InvitationCode).where(InvitationCode.email == invite.email)
    )
    db.add(user)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(400, "Ce nom d'utilisateur ou cette adresse email "
                                 "est déjà utilisé.") from None
    await db.refresh(user)

    access_token = create_token(user.id, "access", user.token_version)
    set_access_cookie(response, request, access_token)
    set_refresh_cookie(response, request,
                       create_token(user.id, "refresh", user.token_version))

    return {
        "ok": True,
        "user": {"id": user.id, "username": user.username,
                 "role": user.role, "can_download": user.can_download},
    }
