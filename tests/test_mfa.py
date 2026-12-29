"""MFA admin : enrôlement unique, challenge usage unique, anti-rejeu, lock, CLI."""
from __future__ import annotations

import os
import subprocess
import sys
import time

from app.admin_security import _hotp, totp_now
from support import ADMIN_UNLOCK_CODE, ROOT, bearer, clear_cookies, fetch_one


def _current_counter() -> int:
    return int(time.time() // 30)


def test_admin_mfa_enrollment_once_single_use_challenge_and_replay(
    client, create_user, login
):
    create_user("admin", "AdminPass123!", role="admin")
    create_user("simple", "Password123!", role="user")
    admin = login("admin", "AdminPass123!")
    simple = login("simple")

    # La porte admin répond 404 pour un non-admin.
    assert (
        client.get("/auth/admin/status", headers=simple["headers"]).status_code == 404
    )

    status = client.get("/auth/admin/status", headers=admin["headers"])
    assert status.status_code == 200
    assert status.json() == {"configured": True, "mfa_enabled": False}

    # Mauvaise combinaison : 404 générique, jamais 403.
    bad = client.post(
        "/auth/admin/unlock",
        json={"code": "MauvaiseCombinaison123"},
        headers=admin["headers"],
    )
    assert bad.status_code == 404
    # Le handler 404 global ne laisse filtrer aucun détail interne.
    assert bad.json() == {"error": "Non trouve"}

    # Premier déverrouillage : enrôlement, secret affiché UNE seule fois.
    first = client.post(
        "/auth/admin/unlock",
        json={"code": ADMIN_UNLOCK_CODE},
        headers=admin["headers"],
    )
    assert first.status_code == 200, first.text
    data = first.json()
    assert data["mfa_setup_required"] is True
    assert data["expires_in"] == 300
    assert data["otpauth_url"].startswith("otpauth://totp/")
    secret = data["secret"]
    challenge = data["challenge"]
    assert len(secret) == 32

    # Deuxième déverrouillage avant activation : secret non réémis (409).
    second = client.post(
        "/auth/admin/unlock",
        json={"code": ADMIN_UNLOCK_CODE},
        headers=admin["headers"],
    )
    assert second.status_code == 409
    assert "reset-mfa" in second.json()["detail"]

    # Mauvais code TOTP : 404, challenge non consommé.
    bad_code = "000000" if totp_now(secret) != "000000" else "111111"
    r = client.post(
        "/auth/admin/mfa", json={"challenge": challenge, "code": bad_code}
    )
    assert r.status_code == 404

    # Code valide : la console est ouverte, jeton uniquement en cookie HttpOnly.
    r = client.post(
        "/auth/admin/mfa",
        json={"challenge": challenge, "code": totp_now(secret)},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert "token" not in body and "access" not in body
    console_token = r.cookies.get("askaria_admin_console")
    assert console_token
    set_cookie = r.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie and "secure" in set_cookie
    clear_cookies(client)

    # Le jeton de console ouvre /auth/admin/console ; l'access token non.
    assert (
        client.get("/auth/admin/console", headers=admin["headers"]).status_code == 404
    )
    assert client.get("/auth/admin/console").status_code == 404
    assert (
        client.get(
            "/auth/admin/console",
            headers={"Cookie": f"askaria_admin_console={console_token}"},
        ).status_code
        == 200
    )
    assert (
        client.get(
            "/auth/admin/console",
            headers={"X-Admin-Console": console_token},
        ).status_code
        == 200
    )
    # Un jeton de console n'est pas un access token pour l'API lecteur.
    assert (
        client.get("/auth/user", headers=bearer(console_token)).status_code == 401
    )

    # Console admin requise pour les routes d'administration.
    assert client.get("/users/invitations", headers=admin["headers"]).status_code == 404
    assert (
        client.get(
            "/users/invitations", headers={"X-Admin-Console": console_token}
        ).status_code
        == 200
    )

    # Rejeu du MÊME challenge avec un code d'un autre compteur : refusé (usage unique).
    next_code = _hotp(secret, _current_counter() + 1)
    reused = client.post(
        "/auth/admin/mfa", json={"challenge": challenge, "code": next_code}
    )
    assert reused.status_code == 404

    # MFA activée : le nouveau déverrouillage n'émet plus de secret.
    second_unlock = client.post(
        "/auth/admin/unlock",
        json={"code": ADMIN_UNLOCK_CODE},
        headers=admin["headers"],
    )
    assert second_unlock.status_code == 200
    unlock_data = second_unlock.json()
    assert unlock_data["mfa_required"] is True
    assert "secret" not in unlock_data
    challenge2 = unlock_data["challenge"]

    # Rejeu d'un code TOTP déjà consommé (même compteur ou précédent) : refusé.
    original_code = None
    # Le code d'enrôlement est encore valide dans la fenêtre ±30 s : on le rejoue.
    # On le recalcule via le compteur exact mémorisé en base pour être déterministe.
    row = fetch_one(
        "SELECT mfa_last_totp_counter FROM users WHERE username='admin'"
    )
    last_counter = int(row["mfa_last_totp_counter"])
    original_code = _hotp(secret, last_counter)
    replay = client.post(
        "/auth/admin/mfa", json={"challenge": challenge2, "code": original_code}
    )
    assert replay.status_code == 404

    # Un code frais (compteur strictement supérieur) ouvre une nouvelle console.
    fresh_counter = max(_current_counter() + 1, last_counter + 1)
    fresh_code = _hotp(secret, fresh_counter)
    ok = client.post(
        "/auth/admin/mfa", json={"challenge": challenge2, "code": fresh_code}
    )
    assert ok.status_code == 200, ok.text
    assert ok.cookies.get("askaria_admin_console")
    clear_cookies(client)

    # Le challenge challenge2 est bien consommé.
    again = client.post(
        "/auth/admin/mfa", json={"challenge": challenge2, "code": fresh_code}
    )
    assert again.status_code == 404


def test_non_admin_and_invalid_tokens_on_admin_routes(client, create_user, login):
    create_user("admin", "AdminPass123!", role="admin")
    create_user("simple", "Password123!", role="user")
    simple = login("simple")
    admin = login("admin", "AdminPass123!")

    assert client.get("/auth/admin/status").status_code == 404
    assert (
        client.post(
            "/auth/admin/unlock",
            json={"code": ADMIN_UNLOCK_CODE},
            headers=simple["headers"],
        ).status_code
        == 404
    )
    assert client.get("/auth/admin/console").status_code == 404
    assert client.post("/auth/admin/lock").status_code == 404
    # Console avec un access token admin : pas un jeton de console → 404.
    assert (
        client.get(
            "/auth/admin/console", headers={"X-Admin-Console": admin["access"]}
        ).status_code
        == 404
    )


def test_admin_lock_requires_console_and_revokes_console_tokens(client, make_console):
    admin = make_console()
    headers = admin["headers"]

    assert (
        client.post(
            "/auth/admin/lock", headers=bearer(admin["access"])
        ).status_code
        == 404
    )
    assert client.post("/auth/admin/lock").status_code == 404

    r = client.post("/auth/admin/lock", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"ok": True}

    # Tous les jetons de console (anciens) sont révoqués.
    assert client.get("/auth/admin/console", headers=headers).status_code == 404
    assert client.get("/users/invitations", headers=headers).status_code == 404

    # L'access token admin reste valide pour l'API lecteur (seule la console est fermée).
    assert client.get("/auth/user", headers=bearer(admin["access"])).status_code == 200

    # Une console rouverte nécessite un nouveau déverrouillage + MFA.
    relogin = client.post(
        "/auth/login",
        json={"username": admin["username"], "password": admin["password"]},
    ).json()["accesstoken"]
    unlock = client.post(
        "/auth/admin/unlock",
        json={"code": ADMIN_UNLOCK_CODE},
        headers=bearer(relogin),
    )
    assert unlock.status_code == 200
    challenge = unlock.json()["challenge"]
    assert "secret" not in unlock.json()


def test_cli_reset_mfa_clears_enrollment_and_sessions(client, make_console):
    admin = make_console()
    old_secret = admin["secret"]
    old_access = admin["access"]
    old_console = admin["headers"]
    old_token_version = int(
        fetch_one("SELECT token_version FROM users WHERE id=?", (admin["user"]["id"],))[
            "token_version"
        ]
    )
    old_console_version = int(
        fetch_one("SELECT console_version FROM users WHERE id=?", (admin["user"]["id"],))[
            "console_version"
        ]
    )

    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sys.executable, "-m", "app.cli", "reset-mfa", admin["username"]],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "MFA" in proc.stdout

    row = fetch_one(
        "SELECT mfa_seed, mfa_enabled, mfa_setup_emitted, mfa_last_totp_counter,"
        " token_version, console_version FROM users WHERE id=?",
        (admin["user"]["id"],),
    )
    assert row["mfa_seed"] is None
    assert int(row["mfa_enabled"]) == 0
    assert int(row["mfa_setup_emitted"]) == 0
    assert row["mfa_last_totp_counter"] is None
    assert int(row["token_version"]) == old_token_version + 1
    assert int(row["console_version"]) == old_console_version + 1

    # Anciennes sessions (access et console) refusées.
    assert client.get("/auth/user", headers=bearer(old_access)).status_code == 401
    assert (
        client.get("/users/invitations", headers=old_console).status_code == 404
    )

    # Re-connexion : nouveau déverrouillage propose un nouvel enrôlement + secret neuf.
    new_access = client.post(
        "/auth/login",
        json={"username": admin["username"], "password": admin["password"]},
    ).json()["accesstoken"]
    unlock = client.post(
        "/auth/admin/unlock",
        json={"code": ADMIN_UNLOCK_CODE},
        headers=bearer(new_access),
    )
    assert unlock.status_code == 200, unlock.text
    data = unlock.json()
    assert data["mfa_setup_required"] is True
    assert data["secret"] and data["secret"] != old_secret
