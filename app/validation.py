"""Validation partagée des adresses email (ADM-11).

Règle unique alignée avec le client : une partie locale non vide, un seul @,
un domaine contenant un point, aucun espace, longueur maximale 200.
"""
from __future__ import annotations

import re

EMAIL_MAX_LENGTH = 200
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def normalize_email(value: str | None) -> str:
    return (value or "").strip().lower()


def is_valid_email(value: str | None) -> bool:
    email = normalize_email(value)
    if not email or len(email) > EMAIL_MAX_LENGTH or email.count("@") != 1:
        return False
    if not EMAIL_RE.fullmatch(email):
        return False
    local, domain = email.split("@", 1)
    if not local or local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    if not domain or domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return False
    return True
