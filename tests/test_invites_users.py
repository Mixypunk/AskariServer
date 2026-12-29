"""Invitations, utilisateurs, avatar, profil, recherche, playlists, favoris (ADM-11/14, AUTH-12/14/15, LIB-02/03)."""
from __future__ import annotations

import io
import json
from datetime import datetime

from PIL import Image

from support import (
    CACHE_DIR,
    bearer,
    clear_cookies,
    execute,
    fetch_one,
    insert_album,
    insert_artist,
    insert_song,
)


def _create_invite(client, headers, email="alice@example.com"):
    r = client.post("/users/invitations", json={"email": email}, headers=headers)
    return r


def test_invitation_flow_hashed_email_imposed_single_use_404_detail(
    client, make_console
):
    admin = make_console()
    h = admin["headers"]

    # Email invalide refusé.
    assert _create_invite(client, h, "pas-un-email").status_code == 422

    r = _create_invite(client, h, "Alice@Example.COM")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["ok"] is True
    assert data["email"] == "alice@example.com"
    assert data["smtp_configured"] is False
    assert data["email_sent"] is False
    code = data["code"]
    assert len(code) == 8
    assert f"/invite/{code}" in data["url"]

    # Code jamais stocké en clair, seulement son HMAC.
    from app.routers.invites import _hash_code

    row = fetch_one(
        "SELECT email, code_hash FROM invitation_codes WHERE email=?",
        ("alice@example.com",),
    )
    assert row is not None
    assert row["code_hash"] != code
    assert row["code_hash"] == _hash_code(code)

    # La liste admin n'expose ni le code ni son hash.
    listed = client.get("/users/invitations", headers=h)
    assert listed.status_code == 200
    invitations = listed.json()["invitations"]
    assert len(invitations) == 1
    assert set(invitations[0].keys()) == {"id", "email", "created_at", "expires_at"}
    assert code not in listed.text

    # Vérification publique du code.
    check = client.get(f"/auth/invite/{code}")
    assert check.status_code == 200
    assert check.json()["email"] == "alice@example.com"
    assert check.json()["min_password_length"] == 8

    # Code inconnu (format invalide ou valide) : même détail 404 préservé.
    for unknown in ("!!!", "ZZZZZZZZ"):
        rr = client.get(f"/auth/invite/{unknown}")
        assert rr.status_code == 404
        assert (
            rr.json()["detail"]
            == "Invitation introuvable, expirée ou déjà utilisée."
        )

    # Politique de mot de passe unifiée : < 8 caractères et > 72 octets refusés.
    short = client.post(
        f"/auth/invite/{code}", json={"username": "Alice", "password": "short7!"}
    )
    assert short.status_code == 422
    too_long = client.post(
        f"/auth/invite/{code}", json={"username": "Alice", "password": "é" * 37}
    )
    assert too_long.status_code == 422

    # Acceptation : l'email du formulaire est ignoré, celui de l'invitation imposé.
    accepted = client.post(
        f"/auth/invite/{code}",
        json={
            "username": "Alice",
            "password": "Password123!",
            "email": "evil@example.com",
        },
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["ok"] is True
    assert accepted.json()["user"]["username"] == "Alice"
    set_cookies = accepted.headers.get_list("set-cookie")
    cookie_names = {c.split("=", 1)[0] for c in set_cookies}
    assert cookie_names == {"askaria_access", "askaria_refresh"}
    for c in set_cookies:
        assert "httponly" in c.lower() and "secure" in c.lower()
    clear_cookies(client)

    user_row = fetch_one(
        "SELECT email, role, can_download, is_active FROM users WHERE username='Alice'"
    )
    assert user_row["email"] == "alice@example.com"
    assert user_row["role"] == "user"
    assert int(user_row["can_download"]) == 0
    assert int(user_row["is_active"]) == 1

    # Usage unique : code supprimé, rejeu = même 404 générique.
    assert fetch_one("SELECT id FROM invitation_codes WHERE email=?", ("alice@example.com",)) is None
    again = client.post(
        f"/auth/invite/{code}",
        json={"username": "Alice2", "password": "Password123!"},
    )
    assert again.status_code == 404
    assert (
        again.json()["detail"]
        == "Invitation introuvable, expirée ou déjà utilisée."
    )
    assert client.get(f"/auth/invite/{code}").status_code == 404

    # Le compte créé peut se connecter.
    login = client.post(
        "/auth/login", json={"username": "Alice", "password": "Password123!"}
    )
    assert login.status_code == 200


def test_expired_invitation_returns_404_and_is_removed(client, make_console):
    admin = make_console()
    code = _create_invite(client, admin["headers"], "late@example.com").json()["code"]
    execute(
        "UPDATE invitation_codes SET expires_at = ? WHERE email = ?",
        ("2000-01-01 00:00:00.000000", "late@example.com"),
    )
    r = client.get(f"/auth/invite/{code}")
    assert r.status_code == 404
    assert r.json()["detail"] == "Invitation introuvable, expirée ou déjà utilisée."
    assert fetch_one("SELECT id FROM invitation_codes WHERE email=?", ("late@example.com",)) is None

    second = _create_invite(client, admin["headers"], "late2@example.com").json()["code"]
    execute(
        "UPDATE invitation_codes SET expires_at = ? WHERE email = ?",
        ("2000-01-01 00:00:00.000000", "late2@example.com"),
    )
    r = client.post(
        f"/auth/invite/{second}",
        json={"username": "Late", "password": "Password123!"},
    )
    assert r.status_code == 404


def test_max_users_counts_active_only_and_reactivation(
    client, make_console, monkeypatch
):
    from app.config import settings

    monkeypatch.setattr(settings, "MAX_USERS", 2)
    admin = make_console()
    h = admin["headers"]

    # Admin actif = 1 ; user1 créé par invitation = 2 (limite atteinte).
    code1 = _create_invite(client, h, "u1@example.com").json()["code"]
    r = client.post(
        f"/auth/invite/{code1}",
        json={"username": "user1", "password": "Password123!"},
    )
    assert r.status_code == 200, r.text
    clear_cookies(client)
    user1 = fetch_one("SELECT id FROM users WHERE username='user1'")
    user1_id = int(user1["id"])
    assert int(fetch_one("SELECT COUNT(*) AS n FROM users WHERE is_active=1")["n"]) == 2

    # Nouvelle invitation refusée : active_user_count >= MAX_USERS.
    blocked = _create_invite(client, h, "u2@example.com")
    assert blocked.status_code == 400
    assert "Limite 2 utilisateurs actifs atteinte" in blocked.json()["detail"]

    # Un compte DÉSACTIVÉ ne consomme plus de place (ADM-11).
    execute("UPDATE users SET is_active=0 WHERE id=?", (user1_id,))
    code2 = _create_invite(client, h, "u2@example.com")
    assert code2.status_code == 200, code2.text
    r = client.post(
        f"/auth/invite/{code2.json()['code']}",
        json={"username": "user2", "password": "Password123!"},
    )
    assert r.status_code == 200, r.text
    clear_cookies(client)
    user2_id = int(fetch_one("SELECT id FROM users WHERE username='user2'")["id"])
    assert int(fetch_one("SELECT COUNT(*) AS n FROM users WHERE is_active=1")["n"]) == 2

    # Réactivation refusée tant que la limite de comptes ACTIFS est atteinte.
    react = client.patch(f"/users/{user1_id}/activate", headers=h)
    assert react.status_code == 400
    assert "Limite 2 utilisateurs actifs atteinte" in react.json()["detail"]
    assert int(fetch_one("SELECT is_active FROM users WHERE id=?", (user1_id,))["is_active"]) == 0

    # Un compte désactivé ne peut plus se connecter.
    login_off = client.post(
        "/auth/login", json={"username": "user1", "password": "Password123!"}
    )
    assert login_off.status_code == 401

    # Libérer une place puis réactiver : OK.
    execute("UPDATE users SET is_active=0 WHERE id=?", (user2_id,))
    react2 = client.patch(f"/users/{user1_id}/activate", headers=h)
    assert react2.status_code == 200, react2.text
    assert int(fetch_one("SELECT is_active FROM users WHERE id=?", (user1_id,))["is_active"]) == 1
    # Réactiver un compte déjà actif est idempotent.
    assert client.patch(f"/users/{user1_id}/activate", headers=h).status_code == 200


def test_avatar_size_rejected_and_valid_upload(client, create_user, login):
    user = create_user("avatar")
    headers = login("avatar")["headers"]

    assert client.post("/users/me/avatar", content=b"x").status_code == 401

    # > 5 Mo : rejet 413 avant toute lecture complète / décodage.
    oversized = b"\x00" * (5 * 1024 * 1024 + 1)
    r = client.post("/users/me/avatar", content=oversized, headers=headers)
    assert r.status_code == 413

    # Contenu non image : 400.
    r = client.post(
        "/users/me/avatar",
        content=b"ceci-n-est-pas-une-image",
        headers={**headers, "Content-Type": "image/png"},
    )
    assert r.status_code == 400
    assert not (CACHE_DIR / f"avatar_{user['id']}.webp").exists()

    # Image PNG valide : convertie en WEBP et URL relative renvoyée.
    buf = io.BytesIO()
    Image.new("RGB", (64, 48), (20, 120, 200)).save(buf, format="PNG")
    r = client.post(
        "/users/me/avatar",
        content=buf.getvalue(),
        headers={**headers, "Content-Type": "image/png"},
    )
    assert r.status_code == 200, r.text
    avatar_url = r.json()["avatar"]
    assert avatar_url == f"/users/me/avatar/{user['id']}"
    assert str(CACHE_DIR) not in avatar_url

    profile = client.get("/users/me", headers=headers).json()
    assert profile["avatar"] == avatar_url
    assert str(CACHE_DIR) not in json.dumps(profile)

    img = client.get(avatar_url)
    assert img.status_code == 200
    assert img.headers["content-type"].startswith("image/webp")
    assert img.content[:4] == b"RIFF"
    assert (CACHE_DIR / f"avatar_{user['id']}.webp").exists()


def test_profile_model_fields_set_and_password_change_revokes_sessions(
    client, create_user, login
):
    user = create_user("profil")
    other = create_user("other")
    session = login("profil")
    headers = session["headers"]

    # Email normalisé + bio.
    r = client.patch(
        "/users/me",
        json={"email": "Mixed@Case.COM", "bio": "  hello  "},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["email"] == "mixed@case.com"
    assert data["bio"] == "hello"

    # Champ absent ≠ champ mis à null : l'email et la bio sont conservés.
    r = client.patch("/users/me", json={"bio": "updated"}, headers=headers)
    assert r.status_code == 200
    assert r.json()["email"] == "mixed@case.com"
    assert r.json()["bio"] == "updated"

    # Mise à null explicite : effacement effectif (AUTH-12).
    r = client.patch(
        "/users/me", json={"email": None, "bio": None}, headers=headers
    )
    assert r.status_code == 200
    assert r.json()["email"] is None
    assert r.json()["bio"] is None

    assert (
        client.patch(
            "/users/me", json={"email": "invalid-email"}, headers=headers
        ).status_code
        == 422
    )
    # Username déjà pris.
    assert (
        client.patch(
            "/users/me", json={"username": other["username"]}, headers=headers
        ).status_code
        == 400
    )

    # Changement de mot de passe : validations puis révocation des sessions.
    wrong = client.post(
        "/users/me/password",
        json={"current_password": "WrongPassword!", "new_password": "NewPassword1!"},
        headers=headers,
    )
    assert wrong.status_code == 400
    short = client.post(
        "/users/me/password",
        json={"current_password": "Password123!", "new_password": "short7!"},
        headers=headers,
    )
    assert short.status_code == 400
    long_pw = client.post(
        "/users/me/password",
        json={"current_password": "Password123!", "new_password": "é" * 37},
        headers=headers,
    )
    assert long_pw.status_code == 400

    changed = client.post(
        "/users/me/password",
        json={"current_password": "Password123!", "new_password": "NewPassword1!"},
        headers=headers,
    )
    assert changed.status_code == 200, changed.text
    clear_cookies(client)
    assert int(fetch_one("SELECT token_version FROM users WHERE id=?", (user["id"],))["token_version"]) == 1

    # Ancien access token et ancien refresh token révoqués.
    assert client.get("/auth/user", headers=headers).status_code == 401
    assert (
        client.post("/auth/refresh", json={"token": session["refresh"]}).status_code
        == 401
    )
    # Ancien mot de passe refusé, nouveau accepté.
    assert (
        client.post(
            "/auth/login",
            json={"username": "profil", "password": "Password123!"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/auth/login",
            json={"username": "profil", "password": "NewPassword1!"},
        ).status_code
        == 200
    )


def test_search_types_favourites_and_playlists_is_owner(
    client, create_user, login
):
    create_user("u1")
    create_user("u2")
    h1 = login("u1")["headers"]
    h2 = login("u2")["headers"]

    artist_id = insert_artist("Daft Punk")
    album_id = insert_album(
        "Discovery", hash_="1" * 32, artist_id=artist_id, year=2001
    )
    hash1 = "2" * 32
    hash2 = "3" * 32
    insert_song(
        filepath="C:/fake/one.mp3",
        title="One More Time",
        hash_=hash1,
        artist_id=artist_id,
        album_id=album_id,
    )
    insert_song(
        filepath="C:/fake/aero.mp3",
        title="Aerodynamic",
        hash_=hash2,
        artist_id=artist_id,
        album_id=album_id,
    )

    # Recherche par défaut : clé `tracks` uniquement.
    r = client.get("/search/", params={"q": "Daft"}, headers=h1)
    assert r.status_code == 200, r.text
    data = r.json()
    assert set(data.keys()) == {"tracks"}
    assert len(data["tracks"]) == 2
    assert all(t["is_favourite"] is False for t in data["tracks"])

    # itemtype=albums / artists : clé dédiée (contrat onglets).
    r = client.get("/search/", params={"q": "Discovery", "itemtype": "albums"}, headers=h1)
    assert r.status_code == 200
    assert set(r.json().keys()) == {"albums"}
    assert r.json()["albums"][0]["title"] == "Discovery"

    r = client.get("/search/", params={"q": "Daft", "itemtype": "artists"}, headers=h1)
    assert r.status_code == 200
    assert set(r.json().keys()) == {"artists"}
    assert r.json()["artists"][0]["name"] == "Daft Punk"

    # With q matching only via album/artist; limit borné.
    r = client.get("/search/", params={"q": "one", "itemtype": "tracks", "limit": 1}, headers=h1)
    assert set(r.json().keys()) == {"tracks"}
    assert len(r.json()["tracks"]) == 1

    # Favori : ajout, visibilité dans recherche/favoris, retrait immédiat.
    r = client.post("/track/favourite", json={"trackhash": hash1}, headers=h1)
    assert r.status_code == 200 and r.json()["action"] == "added"
    fav_search = client.get("/search/", params={"q": "One"}, headers=h1).json()
    assert fav_search["tracks"][0]["is_favourite"] is True
    favs = client.get("/favourites", headers=h1).json()
    assert [t["hash"] for t in favs["tracks"]] == [hash1]
    assert favs["tracks"][0]["is_favourite"] is True

    r = client.post("/track/favourite", json={"trackhash": hash1}, headers=h1)
    assert r.json()["action"] == "removed"
    assert client.get("/favourites", headers=h1).json()["tracks"] == []

    # Favori de u2 pour vérifier la personnalisation par utilisateur.
    client.post("/track/favourite", json={"trackhash": hash1}, headers=h2)

    # Playlist : is_owner pour le propriétaire, false pour les autres.
    r = client.post(
        "/playlists/new",
        json={"name": "Mix", "description": "desc", "is_public": True},
        headers=h1,
    )
    assert r.status_code == 200, r.text
    playlist = r.json()["playlist"]
    pid = playlist["id"]
    assert playlist["is_owner"] is True

    owned = client.get("/playlists", headers=h1).json()["data"]
    assert owned[0]["id"] == pid and owned[0]["is_owner"] is True

    public_for_u2 = client.get("/playlists/public", headers=h2).json()["data"]
    assert public_for_u2[0]["id"] == pid
    assert public_for_u2[0]["is_owner"] is False

    detail_u2 = client.get(f"/playlists/{pid}", headers=h2)
    assert detail_u2.status_code == 200
    assert detail_u2.json()["info"]["is_owner"] is False

    # Autrui ne peut ni modifier, ni supprimer, ni ajouter/retirer de titres.
    assert (
        client.post(f"/playlists/{pid}/update", json={"name": "Hack"}, headers=h2).status_code
        == 404
    )
    assert (
        client.post(
            f"/playlists/{pid}/add", json={"trackhashes": [hash1]}, headers=h2
        ).status_code
        == 404
    )
    assert client.post(f"/playlists/{pid}/delete", headers=h2).status_code == 404

    # Ajout de titres par le propriétaire + ordre stable.
    r = client.post(
        f"/playlists/{pid}/add", json={"trackhashes": [hash1, hash2]}, headers=h1
    )
    assert r.status_code == 200 and r.json()["added"] == 2

    detail_u2 = client.get(f"/playlists/{pid}", headers=h2).json()
    assert detail_u2["info"]["is_owner"] is False
    assert [t["hash"] for t in detail_u2["tracks"]] == [hash1, hash2]
    assert detail_u2["tracks"][0]["is_favourite"] is True
    assert detail_u2["tracks"][1]["is_favourite"] is False

    # Réordonnancement (old_index -> new_index).
    r = client.post(
        f"/playlists/{pid}/reorder",
        json={"old_index": 0, "new_index": 1},
        headers=h1,
    )
    assert r.status_code == 200, r.text
    detail = client.get(f"/playlists/{pid}", headers=h1).json()
    assert [t["hash"] for t in detail["tracks"]] == [hash2, hash1]
