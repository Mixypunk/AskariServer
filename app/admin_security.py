"""Sécurité du panneau d'administration web.

Deux facteurs distincts, vérifiés **côté serveur** :

1. Une *combinaison secrète* connue uniquement de l'administrateur. Le serveur
   ne stocke qu'un hash PBKDF2-HMAC-SHA256 salé (variable d'environnement
   ``ADMIN_UNLOCK_HASH``) : la combinaison n'apparaît jamais en clair dans le
   code, le dépôt ou la base de données.
2. Un code TOTP (RFC 6238, 6 chiffres, 30 s), compatible Google
   Authenticator / Aegis / Microsoft Authenticator.

Le secret TOTP n'est pas stocké en clair : seule une graine aléatoire
(``users.mfa_seed``) est conservée. Le secret réellement utilisé par
l'application d'authentification est dérivé de cette graine **et** de
``SECRET_KEY``. Une copie de la base sans ``SECRET_KEY`` ne permet donc pas de
recalculer les codes.

Aucune dépendance externe : ``hashlib``/``hmac``/``base64`` de la stdlib
suffisent.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
import unicodedata
from typing import Optional
from urllib.parse import quote

from .config import settings

# ── Combinaison secrète ───────────────────────────────────────────────────────
_PBKDF2_ALGORITHM = "pbkdf2_sha256"
_PBKDF2_ITERATIONS = 600_000
_PBKDF2_SALT_BYTES = 16
_MIN_UNLOCK_LENGTH = 12


_MODIFIER_ALIASES = {
    "ctrl": "ctrl",
    "control": "ctrl",
    "alt": "alt",
    "option": "alt",
    "shift": "shift",
    "meta": "meta",
    "win": "meta",
    "cmd": "meta",
    "super": "meta",
}


def normalize_unlock_code(code: str) -> str:
    """Normalise une combinaison clavier (ou un mot de passe).

    Insensible à la casse et aux espaces, avec des alias de modificateurs
    (``Control`` → ``ctrl``, ``Win``/``Cmd`` → ``meta``). Ainsi
    ``Ctrl + Alt + 1476``, ``ctrl+alt+1476`` et la capture du navigateur
    produisent exactement la même empreinte.
    """
    text = unicodedata.normalize("NFC", code or "").strip().lower()
    text = re.sub(r"\s+", "", text)
    if not text:
        return ""
    parts = [part for part in text.split("+") if part]
    return "+".join(_MODIFIER_ALIASES.get(part, part) for part in parts)


def hash_unlock_code(code: str) -> str:
    """Génère la valeur à placer dans ``ADMIN_UNLOCK_HASH``.

    Format : ``pbkdf2_sha256$<itérations>$<salt_hex>$<hash_hex>``.
    """
    code = normalize_unlock_code(code)
    if len(code) < _MIN_UNLOCK_LENGTH:
        raise ValueError(
            f"La combinaison doit contenir au moins {_MIN_UNLOCK_LENGTH} caractères."
        )
    salt = secrets.token_bytes(_PBKDF2_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", code.encode("utf-8"), salt, _PBKDF2_ITERATIONS
    )
    return (
        f"{_PBKDF2_ALGORITHM}${_PBKDF2_ITERATIONS}"
        f"${salt.hex()}${digest.hex()}"
    )


def verify_unlock_code(code: str) -> bool:
    """Compare la combinaison au hash configuré, en temps constant."""
    stored = (settings.ADMIN_UNLOCK_HASH or "").strip()
    if not stored:
        return False
    try:
        algorithm, iterations_raw, salt_hex, expected_hex = stored.split("$")
        if algorithm != _PBKDF2_ALGORITHM:
            return False
        iterations = int(iterations_raw)
        if not (10_000 <= iterations <= 2_000_000):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
        if len(salt) < 8 or len(expected) < 16:
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", normalize_unlock_code(code).encode("utf-8"), salt, iterations
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def generate_unlock_code(length: int = 32) -> str:
    """Génère une combinaison aléatoire forte (pour la CLI)."""
    length = max(_MIN_UNLOCK_LENGTH, min(int(length or 32), 128))
    # URL-safe : aucun caractère ambigu à recopier depuis un terminal.
    return secrets.token_urlsafe(length)[:length]


# ── TOTP (RFC 6238) ───────────────────────────────────────────────────────────
TOTP_DIGITS = 6
TOTP_PERIOD = 30
TOTP_WINDOW = 1          # tolère ±30 s (horloges légèrement décalées)
# 20 octets → 32 caractères Base32, soit un multiple de 8. C'est la longueur
# canonique des secrets TOTP et la seule acceptée par certaines applications
# (un secret plus long, comme 52 caractères, est refusé par Google
# Authenticator iOS avec « caractère non autorisé »).
TOTP_SECRET_BYTES = 20


def new_mfa_seed() -> str:
    """Graine aléatoire stockée en base (le secret TOTP en est dérivé)."""
    return secrets.token_hex(32)


def derive_totp_secret(user_id: int, seed: str) -> str:
    """Dérive le secret Base32 affiché à l'application d'authentification.

    On tronque le HMAC à 20 octets (160 bits) pour obtenir 32 caractères
    Base32 sans padding : la longueur attendue par toutes les applications
    d'authentification.
    """
    raw = hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        f"askaria:totp:{int(user_id)}:{seed}".encode("utf-8"),
        hashlib.sha256,
    ).digest()[:TOTP_SECRET_BYTES]
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = TOTP_DIGITS) -> str:
    padding = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32 + padding, casefold=True)
    message = struct.pack(">Q", counter)
    digest = hmac.new(key, message, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** digits)).zfill(digits)


def totp_now(secret_b32: str, at_time: Optional[float] = None) -> str:
    counter = int((time.time() if at_time is None else at_time) // TOTP_PERIOD)
    return _hotp(secret_b32, counter)


def verify_totp_counter(
    secret_b32: str, code: str, window: int = TOTP_WINDOW
) -> Optional[int]:
    """Retourne le compteur TOTP accepté (le plus récent), sinon None."""
    cleaned = (code or "").strip().replace(" ", "")
    if len(cleaned) != TOTP_DIGITS or not cleaned.isdigit():
        return None
    counter = int(time.time() // TOTP_PERIOD)
    # On parcourt du plus récent au plus ancien pour mémoriser le compteur
    # maximal accepté et bloquer tout rejeu ultérieur.
    for offset in range(window, -window - 1, -1):
        candidate = counter + offset
        if hmac.compare_digest(_hotp(secret_b32, candidate), cleaned):
            return candidate
    return None


def verify_totp(secret_b32: str, code: str, window: int = TOTP_WINDOW) -> bool:
    return verify_totp_counter(secret_b32, code, window) is not None


def otpauth_url(secret_b32: str, account: str, issuer: str = "Askaria") -> str:
    label = quote(f"{issuer}:{account}", safe="")
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret_b32}"
        f"&issuer={quote(issuer, safe='')}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
    )


def mfa_seed_fingerprint(user_id: int, seed: str) -> str:
    """Empreinte courte liée au challenge MFA (détecte un changement de graine)."""
    return hashlib.sha256(
        f"{int(user_id)}:{seed}".encode("utf-8")
    ).hexdigest()[:16]
