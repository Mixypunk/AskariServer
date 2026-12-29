"""Politique de mot de passe unifiée (AUTH-15).

Tous les flux (setup, création admin, invitation, profil, admin, reset)
appliquent la même règle : au moins 8 caractères et au plus 72 octets
UTF-8 (limite au-delà de laquelle bcrypt tronque silencieusement).
"""
from __future__ import annotations

PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_BYTES = 72


def validate_password(password: str, *, min_length: int = PASSWORD_MIN_LENGTH) -> str:
    """Retourne le mot de passe valide ou lève ValueError avec un message clair."""
    pw = password or ""
    if len(pw) < min_length:
        raise ValueError(
            f"Le mot de passe doit contenir au moins {min_length} caractères."
        )
    if len(pw.encode("utf-8")) > PASSWORD_MAX_BYTES:
        raise ValueError(
            "Le mot de passe dépasse 72 octets (limite bcrypt) ; raccourcissez-le."
        )
    return pw
