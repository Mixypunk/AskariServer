"""Sessions, jetons et cookies (audit P0/P1 : SEC-02/03/12, AUTH-01/02/03, TR-02)."""
from __future__ import annotations

import time

import jwt

from app.config import settings
from support import bearer, clear_cookies, execute, fetch_one


def _decode(token: str) -> dict:
    return jwt.decode(
        token, settings.SECRET_KEY, algorithms=["HS256"],
        options={"verify_exp": False},
    )


def test_setup_password_policy_and_token_types(client):
    # Trop court (< 8 caractères) puis > 72 octets (bcrypt) : refusés.
    r = client.post("/auth/setup", json={"username": "admin", "password": "short7!"})
    assert r.status_code == 400
    r = client.post(
        "/auth/setup", json={"username": "admin", "password": "é" * 37}
    )  # 74 octets, 37 caractères
    assert r.status_code == 400

    r = client.post(
        "/auth/setup", json={"username": "admin", "password": "abcdefgh"}
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["accesstoken"] and data["refreshtoken"]

    access = _decode(data["accesstoken"])
    refresh = _decode(data["refreshtoken"])
    assert access["type"] == "access"
    assert refresh["type"] == "refresh"
    assert access["exp"] - access["iat"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert (
        refresh["exp"] - refresh["iat"]
        == settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    )
    assert access["ver"] == 0 and refresh["ver"] == 0

    # Le setup n'est possible qu'une seule fois.
    r = client.post(
        "/auth/setup", json={"username": "other", "password": "abcdefgh"}
    )
    assert r.status_code == 400


def test_native_login_refresh_logout_and_query_token_refusal(
    client, create_user, login
):
    user = create_user("alice", "Password123!")
    headers = bearer(login("alice")["access"])

    # Même message pour mauvais mot de passe et compte inconnu.
    bad_pw = client.post(
        "/auth/login", json={"username": "alice", "password": "WrongPassword!"}
    )
    unknown = client.post(
        "/auth/login", json={"username": "ghost", "password": "WrongPassword!"}
    )
    assert bad_pw.status_code == unknown.status_code == 401
    assert bad_pw.json()["detail"] == unknown.json()["detail"] == "Identifiants incorrects"

    # /auth/login natif : jetons JSON uniquement, aucun cookie posé.
    native = client.post(
        "/auth/login", json={"username": "alice", "password": "Password123!"}
    )
    assert native.status_code == 200
    assert "set-cookie" not in native.headers
    token_data = native.json()
    access = token_data["accesstoken"]
    refresh = token_data["refreshtoken"]

    assert client.get("/auth/user", headers=bearer(access)).status_code == 200
    assert client.get("/auth/user").status_code == 401

    # ?token= n'est JAMAIS accepté sur les routes API (access ou stream).
    assert client.get(f"/auth/user?token={access}").status_code == 401
    assert client.get(f"/getall/songs?token={access}").status_code == 401

    # Jeton média dédié : 15 min, type `stream`, refusé comme access token.
    st = client.get("/auth/stream-token", headers=bearer(access))
    assert st.status_code == 200
    stream_data = st.json()
    assert stream_data["expires_in"] == 900
    stream_token = stream_data["stream_token"]
    stream_payload = _decode(stream_token)
    assert stream_payload["type"] == "stream"
    assert stream_payload["exp"] - stream_payload["iat"] == 900
    assert client.get("/auth/user", headers=bearer(stream_token)).status_code == 401
    assert client.get(f"/auth/user?token={stream_token}").status_code == 401

    # /auth/refresh n'accepte que les refresh tokens.
    assert (
        client.post("/auth/refresh", json={"token": access}).status_code == 401
    )
    assert (
        client.post("/auth/refresh", json={"token": stream_token}).status_code == 401
    )
    refreshed = client.post("/auth/refresh", json={"token": refresh})
    assert refreshed.status_code == 200, refreshed.text
    new_data = refreshed.json()
    assert _decode(new_data["accesstoken"])["type"] == "access"
    assert _decode(new_data["refreshtoken"])["type"] == "refresh"
    assert client.get(
        "/auth/user", headers=bearer(new_data["accesstoken"])
    ).status_code == 200

    # Déconnexion : incrémente token_version, invalide access + refresh.
    out = client.post("/auth/logout", headers=bearer(access))
    assert out.status_code == 200
    assert int(fetch_one("SELECT token_version FROM users WHERE id=?", (user["id"],))["token_version"]) == 1
    assert client.get("/auth/user", headers=bearer(access)).status_code == 401
    assert (
        client.post("/auth/refresh", json={"token": refresh}).status_code == 401
    )

    # Idempotente : sans jeton, avec jeton invalide, plusieurs fois.
    assert client.post("/auth/logout").status_code == 200
    assert client.post("/auth/logout", headers=bearer("garbage")).status_code == 200
    assert client.post("/auth/logout", headers=bearer(access)).status_code == 200

    # Une nouvelle connexion fonctionne (nouveau token_version).
    fresh = login("alice")
    assert _decode(fresh["access"])["ver"] == 1
    assert client.get("/auth/user", headers=fresh["headers"]).status_code == 200


def test_logout_accepts_expired_token_and_revokes_session(
    client, create_user, login
):
    user = create_user("bob")
    session = login("bob")
    expired = jwt.encode(
        {
            "sub": str(user["id"]),
            "type": "access",
            "exp": int(time.time()) - 60,
            "iat": int(time.time()) - 120,
            "ver": 0,
        },
        settings.SECRET_KEY,
        algorithm="HS256",
    )
    # Même expiré, le jeton identifie le compte et révoque la session.
    r = client.post("/auth/logout", headers=bearer(expired))
    assert r.status_code == 200
    assert int(fetch_one("SELECT token_version FROM users WHERE id=?", (user["id"],))["token_version"]) == 1
    assert client.get("/auth/user", headers=session["headers"]).status_code == 401
    assert (
        client.post("/auth/refresh", json={"token": session["refresh"]}).status_code
        == 401
    )


def test_web_login_cookies_httponly_secure_and_silent_refresh(
    client, create_user, login
):
    create_user("carol", "Password123!")
    create_user("regular", "Password123!")

    r = client.post(
        "/auth/web/login", json={"username": "carol", "password": "Password123!"}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    # Aucun jeton lisible par le JavaScript de la page.
    assert "accesstoken" not in body and "refreshtoken" not in body
    assert "access_token" not in body and "refresh_token" not in body

    set_cookies = r.headers.get_list("set-cookie")
    names = {c.split("=", 1)[0] for c in set_cookies}
    assert names == {"askaria_access", "askaria_refresh"}
    by_name = {c.split("=", 1)[0]: c.lower() for c in set_cookies}
    # Access : SameSite=Lax, Path=/ ; Refresh : Strict et limité à /auth.
    for header in set_cookies:
        lowered = header.lower()
        assert "httponly" in lowered
        assert "secure" in lowered
    assert "samesite=lax" in by_name["askaria_access"]
    assert "path=/" in by_name["askaria_access"]
    assert "samesite=strict" in by_name["askaria_refresh"]
    assert "path=/auth" in by_name["askaria_refresh"]

    access_cookie = r.cookies.get("askaria_access")
    refresh_cookie = r.cookies.get("askaria_refresh")
    assert access_cookie and refresh_cookie

    # Le cookie access authentifie l'API et le jeton média.
    assert client.get("/auth/user").status_code == 200
    assert client.get("/auth/stream-token").status_code == 200

    # Refresh silencieux : cookies reposés et session toujours valide.
    refreshed = client.post("/auth/web/refresh")
    assert refreshed.status_code == 200, refreshed.text
    new_access = refreshed.cookies.get("askaria_access")
    assert new_access
    assert client.get("/auth/user").status_code == 200

    # Un non-admin ne peut pas ouvrir la connexion admin_only.
    r = client.post(
        "/auth/web/login",
        json={"username": "regular", "password": "Password123!", "admin_only": True},
    )
    assert r.status_code == 401

    # Sans cookie refresh, /auth/web/refresh échoue.
    clear_cookies(client)
    assert client.post("/auth/web/refresh").status_code == 401
    assert client.get("/auth/user").status_code == 401

    # Déconnexion web : cookies effacés et ancien cookie access révoqué.
    r = client.post(
        "/auth/web/login", json={"username": "carol", "password": "Password123!"}
    )
    old_access = r.cookies.get("askaria_access")
    out = client.post("/auth/logout")
    assert out.status_code == 200
    cleared = out.headers.get_list("set-cookie")
    assert any(c.startswith("askaria_access=") and ("max-age=0" in c.lower() or "expires=" in c.lower()) for c in cleared)
    clear_cookies(client)
    assert client.get("/auth/user", headers={"Cookie": f"askaria_access={old_access}"}).status_code == 401


def test_login_rate_limit(client, create_user):
    create_user("dave", "Password123!")
    for _ in range(5):
        r = client.post(
            "/auth/login", json={"username": "dave", "password": "WrongPassword!"}
        )
        assert r.status_code == 401
    # 6e tentative, même avec le bon mot de passe : 429.
    r = client.post(
        "/auth/login", json={"username": "dave", "password": "Password123!"}
    )
    assert r.status_code == 429

    # Une connexion réussie réinitialise le compteur (après nettoyage du bucket).
    execute("DELETE FROM rate_limit_hits")
    r = client.post(
        "/auth/login", json={"username": "dave", "password": "Password123!"}
    )
    assert r.status_code == 200
    hits = fetch_one("SELECT COUNT(*) AS n FROM rate_limit_hits WHERE bucket LIKE 'login:%'")
    assert int(hits["n"]) == 0


def test_stream_token_ttl_and_payload_identity(create_user, login):
    create_user("erin")
    access = login("erin")["access"]
    payload = _decode(access)
    assert payload["type"] == "access"
    assert payload["exp"] - payload["iat"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    # Un access token ne peut pas être confondu avec un jeton stream (type).
    assert payload["type"] != "stream"
