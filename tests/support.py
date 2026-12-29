"""Configuration et utilitaires partagés des tests (SQLite local).

Ce module configure l'environnement AVANT tout import de l'application :
il doit être importé en premier par `conftest.py` (qui est chargé avant les
modules de test). Chaque test s'exécute sur une base SQLite temporaire neuve,
vidée entre chaque test par `conftest.clean_db`.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path

import bcrypt

ROOT = Path(__file__).resolve().parents[1]
TEST_DIR = Path(tempfile.gettempdir()) / "opencode" / "askaria_pytest"
DB_PATH = TEST_DIR / "askaria_test.db"
MUSIC_DIR = TEST_DIR / "music"
CACHE_DIR = TEST_DIR / "cache"

# Nettoyage d'une exécution précédente (base, médias, caches).
if TEST_DIR.exists():
    shutil.rmtree(TEST_DIR, ignore_errors=True)
MUSIC_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)

# ── Combinaison admin (hash PBKDF2 à 10 000 itérations pour la vitesse) ─────
ADMIN_UNLOCK_CODE = "Ctrl+Alt+1476askaria"
_ADMIN_UNLOCK_NORMALIZED = "ctrl+alt+1476askaria"
_ADMIN_SALT = bytes.fromhex("11" * 16)
_ADMIN_ITERATIONS = 10_000


def _make_unlock_hash() -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256", _ADMIN_UNLOCK_NORMALIZED.encode("utf-8"), _ADMIN_SALT,
        _ADMIN_ITERATIONS,
    )
    return (
        f"pbkdf2_sha256${_ADMIN_ITERATIONS}"
        f"${_ADMIN_SALT.hex()}${digest.hex()}"
    )


TEST_SECRET_KEY = "test-secret-key-0123456789abcdef0123456789abcdef"

os.environ.update({
    "SECRET_KEY": TEST_SECRET_KEY,
    "ALLOW_INSECURE_DEV": "false",
    "DATABASE_URL": "sqlite+aiosqlite:///" + DB_PATH.as_posix(),
    "MUSIC_DIRS": MUSIC_DIR.as_posix(),
    "CACHE_DIR": CACHE_DIR.as_posix(),
    "AUTO_SCAN_ON_START": "false",
    "SCAN_INTERVAL_HOURS": "24",
    "TRANSCODING_ENABLED": "false",
    "LYRICS_ON_SCAN": "false",
    "ALLOW_INSECURE_HTTP": "true",
    "TRUST_PROXY_HEADERS": "false",
    "TRUSTED_PROXIES": "",
    "ADMIN_UNLOCK_HASH": _make_unlock_hash(),
    "ADMIN_UNLOCK_MAX_ATTEMPTS": "5",
    "ADMIN_MFA_CHALLENGE_TTL_MINUTES": "5",
    "SMTP_HOST": "",
    "SMTP_FROM": "",
    "ALLOW_REGISTRATION": "false",
    "MAX_USERS": "10",
})

ALL_TABLES = [
    "admin_mfa_challenges",
    "play_history",
    "favourites",
    "playlist_entries",
    "playlists",
    "lyrics_cache",
    "song_artists",
    "songs",
    "albums",
    "artists",
    "invitation_codes",
    "password_reset_codes",
    "pair_codes",
    "tv_pair_codes",
    "rate_limit_hits",
    "users",
]

_BCRYPT_ROUNDS = 4  # coût minimal : les tests n'ont pas besoin de lenteur


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def execute(sql: str, params: tuple = ()) -> None:
    conn = db()
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def fetch_one(sql: str, params: tuple = ()):
    conn = db()
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def fetch_all(sql: str, params: tuple = ()):
    conn = db()
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(
        password.encode("utf-8"), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)
    ).decode("ascii")


def insert_user(
    username: str,
    password: str = "Password123!",
    *,
    role: str = "user",
    email: str | None = None,
    is_active: int = 1,
    can_download: int = 0,
    token_version: int = 0,
    console_version: int = 0,
) -> dict:
    execute(
        "INSERT INTO users (username, password, role, email, is_active,"
        " can_download, token_version, console_version)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            username, hash_password(password), role, email, is_active,
            can_download, token_version, console_version,
        ),
    )
    row = fetch_one("SELECT id FROM users WHERE username = ?", (username,))
    return {
        "id": int(row["id"]),
        "username": username,
        "password": password,
        "email": email,
        "role": role,
    }


def insert_artist(name: str = "Artist") -> int:
    execute(
        "INSERT INTO artists (name, name_sort) VALUES (?, ?)",
        (name, name.lower()),
    )
    return int(fetch_one("SELECT id FROM artists WHERE name = ?", (name,))["id"])


def insert_album(
    title: str = "Album",
    *,
    hash_: str = "a" * 32,
    artist_id: int | None = None,
    year: int | None = 2020,
) -> int:
    execute(
        "INSERT INTO albums (title, hash, artist_id, year) VALUES (?, ?, ?, ?)",
        (title, hash_, artist_id, year),
    )
    return int(fetch_one("SELECT id FROM albums WHERE hash = ?", (hash_,))["id"])


def insert_song(
    *,
    filepath: str | Path,
    title: str = "Track",
    hash_: str = "b" * 32,
    duration: int = 180,
    artist_id: int | None = None,
    album_id: int | None = None,
    fmt: str = "mp3",
) -> int:
    execute(
        "INSERT INTO songs (filepath, filename, title, duration, hash, format,"
        " artist_id, album_id, play_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
        (
            str(filepath), Path(filepath).name, title, duration, hash_, fmt,
            artist_id, album_id,
        ),
    )
    return int(fetch_one("SELECT id FROM songs WHERE hash = ?", (hash_,))["id"])


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def clear_cookies(client) -> None:
    try:
        client.cookies.clear()
    except Exception:
        pass
