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

from .admin_security import generate_unlock_code, hash_unlock_code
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


async def _reset_mfa(username: str) -> int:
    """Supprime l'enrôlement MFA d'un compte (secours admin)."""
    async with AsyncSessionLocal() as db:
        user = (await db.execute(
            select(User).where(User.username == username)
        )).scalar_one_or_none()
        if not user:
            print(f"❌ Utilisateur '{username}' introuvable.")
            return 1

        user.mfa_seed = None
        user.mfa_enabled = False
        user.mfa_setup_emitted = False
        user.mfa_last_totp_counter = None
        # Invalide les éventuels jetons de console admin encore actifs.
        user.token_version = (user.token_version or 0) + 1
        user.console_version = (user.console_version or 0) + 1
        await db.commit()

        print(f"✅ MFA réinitialisée pour '{username}'.")
        print("   Le prochain déverrouillage admin proposera un nouvel enrôlement.")
        print("   Toutes les sessions de ce compte ont été révoquées.")
        return 0


def _print_unlock_hash(code: str, generated: bool) -> None:
    print("")
    if generated:
        print("Combinaison secrète générée — notez-la maintenant :")
        print(f"  {code}")
        print("")
    print("Ajoutez cette ligne dans .env (ou dans les variables d'environnement")
    print("du conteneur), puis redémarrez le serveur. Les guillemets simples")
    print("sont importants : ils empêchent Docker Compose d'interpréter les '$'")
    print("du hash comme des variables :")
    print("")
    print(f"ADMIN_UNLOCK_HASH='{hash_unlock_code(code)}'")
    print("")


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

    hash_unlock = sub.add_parser(
        "hash-unlock",
        help="Génère ADMIN_UNLOCK_HASH (combinaison du panneau admin)",
    )
    hash_unlock.add_argument(
        "--generate", action="store_true",
        help="Génère une combinaison aléatoire au lieu de la demander",
    )
    hash_unlock.add_argument(
        "--length", type=int, default=32,
        help="Longueur de la combinaison générée (défaut : 32)",
    )

    reset_mfa = sub.add_parser(
        "reset-mfa",
        help="Supprime l'enrôlement MFA du panneau admin d'un utilisateur",
    )
    reset_mfa.add_argument("username", help="Nom d'utilisateur")

    args = parser.parse_args()

    if args.command == "reset-password":
        password = args.password or _read_password()
        if not password:
            sys.exit(1)
        sys.exit(asyncio.run(_reset_password(args.username, password)))

    if args.command == "hash-unlock":
        if args.generate:
            code = generate_unlock_code(args.length)
            _print_unlock_hash(code, generated=True)
            sys.exit(0)

        print("Combinaison : tape-la sous forme texte, par exemple Ctrl+Alt+1476.")
        print("Dans le panneau, tu appuieras sur les mêmes touches.")
        code = getpass.getpass("Combinaison secrète : ")
        confirm = getpass.getpass("Confirmer la combinaison : ")
        if code != confirm:
            print("❌ Les combinaisons ne correspondent pas.")
            sys.exit(1)
        try:
            _print_unlock_hash(code, generated=False)
        except ValueError as exc:
            print(f"❌ {exc}")
            sys.exit(1)
        sys.exit(0)

    if args.command == "reset-mfa":
        sys.exit(asyncio.run(_reset_mfa(args.username)))


if __name__ == "__main__":
    main()
