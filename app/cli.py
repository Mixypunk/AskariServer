"""Outils d'administration Askaria (ligne de commande).

Réinitialisation d'urgence d'un mot de passe — utile si l'admin a oublié
le sien, si un compte n'a pas d'email, ou si le SMTP n'est pas configuré.

Dans le conteneur :

    docker compose exec askariserver python -m app.cli reset-password <username>

En local :

    python -m app.cli reset-password <username>
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

import bcrypt
from sqlalchemy import select

from .config import settings
from .database import AsyncSessionLocal, User


async def _reset_password(username: str, password: str) -> int:
    async with AsyncSessionLocal() as db:
        user = (await db.execute(
            select(User).where(User.username == username)
        )).scalar_one_or_none()
        if not user:
            print(f"❌ Utilisateur '{username}' introuvable.")
            return 1

        user.password = bcrypt.hashpw(
            password.encode(), bcrypt.gensalt()
        ).decode()
        # Invalide immédiatement toutes les sessions existantes.
        user.token_version = (user.token_version or 0) + 1
        await db.commit()

        print(f"✅ Mot de passe de '{username}' réinitialisé.")
        print("   Toutes ses sessions actives ont été révoquées.")
        return 0


def _read_password() -> str | None:
    password = getpass.getpass("Nouveau mot de passe : ")
    confirm = getpass.getpass("Confirmer le mot de passe : ")
    if password != confirm:
        print("❌ Les mots de passe ne correspondent pas.")
        return None
    if len(password) < settings.RECOVERY_MIN_PASSWORD_LENGTH:
        print(
            "❌ Mot de passe trop court "
            f"(minimum {settings.RECOVERY_MIN_PASSWORD_LENGTH} caractères)."
        )
        return None
    return password


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Outils d'administration Askaria",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    reset = sub.add_parser(
        "reset-password",
        help="Réinitialise le mot de passe d'un utilisateur",
    )
    reset.add_argument("username", help="Nom d'utilisateur")
    reset.add_argument(
        "--password",
        help="Mot de passe (déconseillé : visible dans l'historique shell)",
    )

    args = parser.parse_args()

    if args.command == "reset-password":
        password = args.password or _read_password()
        if not password:
            sys.exit(1)
        sys.exit(asyncio.run(_reset_password(args.username, password)))


if __name__ == "__main__":
    main()
