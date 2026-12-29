"""Média : jetons stream, téléchargement, comptage des écoutes, paroles (SEC-01/02, API-03, LIB-06)."""
from __future__ import annotations

import json

from app.config import settings
from app.play_tracking import (
    PLAY_DEDUPE_MAX_SECONDS,
    PLAY_DEDUPE_MIN_SECONDS,
    play_dedupe_window,
)
from app.routers import extras
from support import (
    MUSIC_DIR,
    bearer,
    execute,
    fetch_one,
    insert_song,
)


def _stream_token(client, headers) -> str:
    r = client.get("/auth/stream-token", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["stream_token"]


def test_stream_download_tokens_and_permissions(client, create_user, login):
    song_bytes = bytes(range(256)) * 8  # 2048 octets
    song_path = MUSIC_DIR / "tracks" / "song.mp3"
    song_path.parent.mkdir(parents=True, exist_ok=True)
    song_path.write_bytes(song_bytes)
    song_hash = "a" * 32
    song_id = insert_song(
        filepath=song_path, title="Track", hash_=song_hash, duration=180
    )

    user = create_user("listener", "Password123!", can_download=0)
    session = login("listener")
    headers = session["headers"]
    access = session["access"]
    stream_token = _stream_token(client, headers)

    # ?token= réservé aux routes média et au jeton `stream`.
    assert client.get(f"/auth/user?token={access}").status_code == 401
    assert client.get(f"/stream/{song_id}?token={access}").status_code == 401
    assert client.get(f"/download/{song_hash}?token={access}").status_code == 401
    assert client.get(f"/stream/{song_id}").status_code == 401

    # Flux avec jeton média en query (usage <audio> Web).
    r = client.get(f"/stream/{song_id}?token={stream_token}")
    assert r.status_code == 200, r.text
    assert r.content == song_bytes
    assert r.headers["content-type"].startswith("audio/mpeg")

    # Range HTTP : 206 + portion exacte.
    r = client.get(
        f"/stream/{song_id}?token={stream_token}",
        headers={"Range": "bytes=0-99"},
    )
    assert r.status_code == 206
    assert r.content == song_bytes[:100]
    assert r.headers["content-range"] == f"bytes 0-99/{len(song_bytes)}"

    # Bearer : access accepté (API) ; stream accepté sur les routes média.
    assert client.get(f"/stream/{song_id}", headers=bearer(access)).status_code == 200
    assert (
        client.get(f"/stream/{song_id}", headers=bearer(stream_token)).status_code
        == 200
    )
    # Le jeton média n'ouvre aucune route API.
    assert client.get("/auth/user", headers=bearer(stream_token)).status_code == 401
    assert (
        client.get("/getall/songs", headers=bearer(stream_token)).status_code == 401
    )

    # Route legacy mobile : jeton stream en query accepté.
    r = client.get(f"/file/{song_hash}/legacy?token={stream_token}")
    assert r.status_code == 200
    assert r.content == song_bytes

    # Téléchargement : permission can_download requise (403 sinon).
    r = client.get(f"/download/{song_hash}?token={stream_token}")
    assert r.status_code == 403
    execute("UPDATE users SET can_download = 1 WHERE id = ?", (user["id"],))

    r = client.get(f"/download/{song_hash}?token={stream_token}")
    assert r.status_code == 200, r.text
    assert r.content == song_bytes
    assert r.headers["content-disposition"].startswith("attachment;")
    cache_control = r.headers["cache-control"].lower()
    assert "no-store" in cache_control
    assert r.headers["content-type"].startswith("audio/mpeg")

    # Bearer (jeton média) accepté aussi.
    r = client.get(f"/download/{song_hash}", headers=bearer(stream_token))
    assert r.status_code == 200
    assert r.content == song_bytes


def test_play_tracking_window_and_dedupe(client, create_user):
    # Fenêtre : durée du titre plafonnée/minorée, défaut si durée inconnue.
    assert play_dedupe_window(0) == max(
        PLAY_DEDUPE_MIN_SECONDS, int(settings.PLAY_DEDUPE_SECONDS)
    )
    assert play_dedupe_window(None) == play_dedupe_window(0)
    assert play_dedupe_window(10) == PLAY_DEDUPE_MIN_SECONDS == 15
    assert play_dedupe_window(90) == 90
    assert play_dedupe_window(9999) == PLAY_DEDUPE_MAX_SECONDS == 240

    user = create_user("player")
    file_path = MUSIC_DIR / "dedupe.mp3"
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_bytes(b"x" * 100)
    song_id = insert_song(
        filepath=file_path, title="Dedupe", hash_="c" * 32, duration=180
    )

    from app.routers.stream import _record_play

    # Dans la même boucle que l'application (portal du TestClient).
    first = client.portal.call(_record_play, song_id, user["id"], 180)
    second = client.portal.call(_record_play, song_id, user["id"], 180)
    assert first is True
    assert second is False
    assert int(fetch_one("SELECT COUNT(*) AS n FROM play_history")["n"]) == 1
    assert int(fetch_one("SELECT play_count FROM songs WHERE id=?", (song_id,))["play_count"]) == 1

    # Après la fenêtre de déduplication : une vraie réécoute est comptée.
    execute(
        "UPDATE play_history SET played_at = datetime('now', '-1 hour')"
    )
    third = client.portal.call(_record_play, song_id, user["id"], 180)
    assert third is True
    assert int(fetch_one("SELECT COUNT(*) AS n FROM play_history")["n"]) == 2
    assert int(fetch_one("SELECT play_count FROM songs WHERE id=?", (song_id,))["play_count"]) == 2

    # Le scrobble WebSocket partage la même déduplication.
    from app.routers.websocket import _scrobble

    client.portal.call(
        _scrobble,
        user["id"],
        {"song_hash": "c" * 32, "position": 90, "duration": 180},
    )
    assert int(fetch_one("SELECT COUNT(*) AS n FROM play_history")["n"]) == 2


def test_is_play_start_rules():
    from starlette.requests import Request
    from app.routers.stream import _is_play_start

    def req(query: str = "", headers: dict | None = None) -> Request:
        return Request({
            "type": "http",
            "method": "GET",
            "path": "/stream/1",
            "query_string": query.encode(),
            "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        })

    assert _is_play_start(req("play=1")) is True
    assert _is_play_start(req("")) is False
    assert _is_play_start(req("play=0")) is False
    assert _is_play_start(req("play=1", {"Range": "bytes=0-"})) is True
    assert _is_play_start(req("play=1", {"Range": "bytes=100-"})) is False
    assert _is_play_start(req("", {"Range": "bytes=0-"})) is False


def test_lyrics_refuses_outside_filepath_and_uses_db_only(
    client, create_user, login, monkeypatch
):
    user = create_user("lyricist")
    headers = login("lyricist")["headers"]

    # Titre avec un fichier .lrc valide à côté du fichier audio.
    audio = MUSIC_DIR / "lyrics" / "bonjour.mp3"
    audio.parent.mkdir(parents=True, exist_ok=True)
    audio.write_bytes(b"fake-mp3")
    (audio.with_suffix(".lrc")).write_text(
        "[00:01.00] Bonjour tout le monde\n", encoding="utf-8"
    )
    song_id = insert_song(
        filepath=audio, title="Bonjour", hash_="d" * 32, duration=120
    )
    r = client.post(
        "/lyrics", json={"trackhash": "d" * 32}, headers=headers
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["source"] == "lrc_file"
    assert data["synced"] is True
    assert data["lyrics"][0]["text"] == "Bonjour tout le monde"

    # Un filepath client hors MUSIC_DIRS est refusé avant toute lecture.
    outside = MUSIC_DIR.parent / "outside.mp3"
    r = client.post(
        "/lyrics",
        json={"trackhash": "d" * 32, "filepath": str(outside)},
        headers=headers,
    )
    assert r.status_code == 400
    assert r.json()["detail"] == "Chemin invalide"

    # Un filepath client DANS MUSIC_DIRS mais pointant vers un autre titre ne
    # doit jamais être lu : seul le chemin en base compte.
    decoy_audio = MUSIC_DIR / "lyrics" / "decoy.mp3"
    decoy_audio.write_bytes(b"fake-mp3")
    (decoy_audio.with_suffix(".lrc")).write_text(
        "[00:02.00] TOPSECRET decoy lyrics\n", encoding="utf-8"
    )
    target_audio = MUSIC_DIR / "lyrics" / "target.mp3"
    target_audio.write_bytes(b"fake-mp3")
    insert_song(filepath=target_audio, title="Target", hash_="e" * 32, duration=120)

    calls = {"n": 0}

    async def fake_lrclib(title, artist, album, duration):
        calls["n"] += 1
        return None

    monkeypatch.setattr(extras, "fetch_lrclib", fake_lrclib)

    r = client.post(
        "/lyrics",
        json={"trackhash": "e" * 32, "filepath": str(decoy_audio)},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["lyrics"] is None
    assert "TOPSECRET" not in r.text

    # Le résultat `not_found` est mis en cache : pas de nouvel appel lrclib.
    r = client.post("/lyrics", json={"trackhash": "e" * 32}, headers=headers)
    assert r.status_code == 200
    assert r.json()["lyrics"] is None
    assert calls["n"] == 1
    cached = fetch_one(
        "SELECT source FROM lyrics_cache WHERE song_id = "
        "(SELECT id FROM songs WHERE hash = ?)",
        ("e" * 32,),
    )
    assert cached["source"] == "not_found"
