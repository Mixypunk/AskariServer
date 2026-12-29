# pyrefly: ignore [missing-import]
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
# pyrefly: ignore [missing-import]
from sqlalchemy.orm import DeclarativeBase, relationship
# pyrefly: ignore [missing-import]
from sqlalchemy import (Column, Integer, String, Boolean, DateTime,
                         ForeignKey, Text, BigInteger, Index, UniqueConstraint,
                         text)
from datetime import datetime
from .config import settings

# ── Engine PostgreSQL async ───────────────────────────────────────────────────
_engine_kwargs = {
    "echo": False,
    "pool_pre_ping": True,
    "pool_recycle": 3600,
}
if not settings.DATABASE_URL.startswith("sqlite"):
    # Pool de connexions optimisé pour FastAPI/uvicorn (non supporté par SQLite,
    # utilisé uniquement pour les tests locaux).
    _engine_kwargs.update(pool_size=10, max_overflow=20)
engine = create_async_engine(settings.DATABASE_URL, **_engine_kwargs)
AsyncSessionLocal = async_sessionmaker(
    engine, expire_on_commit=False, class_=AsyncSession)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id         = Column(Integer, primary_key=True, index=True)
    username   = Column(String(50), unique=True, nullable=False, index=True)
    password   = Column(String(200), nullable=False)
    role       = Column(String(20), default="user")
    avatar     = Column(String(200), nullable=True)
    email      = Column(String(200), nullable=True, unique=True)
    birth_date = Column(String(20), nullable=True)   # format ISO: YYYY-MM-DD
    bio        = Column(String(300), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_seen  = Column(DateTime, nullable=True)
    is_active  = Column(Boolean, default=True)
    can_download = Column(Boolean, default=False)
    # Incrémenté à chaque déconnexion / réinitialisation de mot de passe :
    # invalide immédiatement tous les JWT existants (y compris multi-workers).
    token_version = Column(Integer, nullable=False, default=0,
                           server_default=text('0'))
    # MFA du panneau admin : graine aléatoire (le secret TOTP est dérivé avec
    # SECRET_KEY, voir app/admin_security.py) + état d'activation.
    mfa_seed    = Column(String(64), nullable=True)
    mfa_enabled = Column(Boolean, nullable=False, default=False,
                         server_default=text('false'))
    # Secret TOTP affiché une seule fois : marqueur d'émission + compteur TOTP
    # déjà utilisé (anti-rejeu AUTH-08).
    mfa_setup_emitted = Column(Boolean, nullable=False, default=False,
                               server_default=text('false'))
    mfa_last_totp_counter = Column(BigInteger, nullable=True)
    # Incrémenté par /auth/admin/lock : invalide tous les jetons de console.
    console_version = Column(Integer, nullable=False, default=0,
                             server_default=text('0'))


class AdminMfaChallenge(Base):
    """Challenge MFA à usage unique (AUTH-06), partagé entre workers."""
    __tablename__ = "admin_mfa_challenges"
    id         = Column(Integer, primary_key=True, index=True)
    jti        = Column(String(64), unique=True, nullable=False, index=True)
    user_id    = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False, index=True)
    used_at    = Column(DateTime, nullable=True)


class Artist(Base):
    __tablename__ = "artists"
    id        = Column(Integer, primary_key=True, index=True)
    name      = Column(String(200), unique=True, nullable=False)
    name_sort = Column(String(200), nullable=True)
    bio       = Column(Text, nullable=True)
    albums       = relationship("Album",      back_populates="artist")
    songs        = relationship("Song",       back_populates="artist")
    song_artists = relationship("SongArtist", back_populates="artist")

    __table_args__ = (Index("ix_artists_name", "name"),)


class Album(Base):
    __tablename__ = "albums"
    id          = Column(Integer, primary_key=True, index=True)
    title       = Column(String(300), nullable=False)
    artist_id   = Column(Integer, ForeignKey("artists.id"), nullable=True, index=True)
    year        = Column(Integer, nullable=True)
    genre       = Column(String(100), nullable=True)
    hash        = Column(String(32), unique=True, nullable=False, index=True)
    track_count = Column(Integer, default=0)
    duration    = Column(Integer, default=0)
    artist      = relationship("Artist", back_populates="albums")
    songs       = relationship("Song", back_populates="album")


class Song(Base):
    __tablename__ = "songs"
    id           = Column(Integer, primary_key=True, index=True)
    filepath     = Column(String(1000), unique=True, nullable=False, index=True)
    filename     = Column(String(300), nullable=True)
    title        = Column(String(300), nullable=False, index=True)
    duration     = Column(Integer, default=0)
    track_number = Column(Integer, nullable=True)
    disc_number  = Column(Integer, nullable=True)
    year         = Column(Integer, nullable=True)
    genre        = Column(String(100), nullable=True)
    bitrate      = Column(Integer, nullable=True)
    sample_rate  = Column(Integer, nullable=True)
    format       = Column(String(10), nullable=True)
    file_size    = Column(BigInteger, nullable=True)
    hash         = Column(String(32), unique=True, nullable=False, index=True)
    image        = Column(String(500), nullable=True)
    image_hash   = Column(String(32), nullable=True, index=True)
    play_count   = Column(Integer, default=0, index=True)
    last_played  = Column(DateTime, nullable=True)
    date_added   = Column(DateTime, default=datetime.utcnow, index=True)
    date_modified = Column(DateTime, nullable=True)
    artist_id    = Column(Integer, ForeignKey("artists.id"), nullable=True, index=True)
    album_id     = Column(Integer, ForeignKey("albums.id"),  nullable=True, index=True)
    artist       = relationship("Artist", back_populates="songs")
    album        = relationship("Album",  back_populates="songs")
    song_artists = relationship("SongArtist", back_populates="song",
                                cascade="all, delete-orphan")


class SongArtist(Base):
    """Table de liaison many-to-many entre Song et Artist.
    Remplace le simple artist_id sur Song pour supporter les multi-artistes.
    role : 'main' | 'featured' | 'albumartist'
    """
    __tablename__ = "song_artists"
    id        = Column(Integer, primary_key=True, index=True)
    song_id   = Column(Integer, ForeignKey("songs.id"), nullable=False, index=True)
    artist_id = Column(Integer, ForeignKey("artists.id"), nullable=False, index=True)
    role      = Column(String(20), default="main")  # main | featured | albumartist
    position  = Column(Integer, default=0)           # ordre d'affichage

    song   = relationship("Song",   back_populates="song_artists")
    artist = relationship("Artist", back_populates="song_artists")

    __table_args__ = (
        UniqueConstraint("song_id", "artist_id", "role",
                         name="uq_song_artist_role"),
    )


class Playlist(Base):
    __tablename__ = "playlists"
    id          = Column(Integer, primary_key=True, index=True)
    name        = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    owner_id    = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    is_public   = Column(Boolean, default=False)
    created_at  = Column(DateTime, default=datetime.utcnow)
    updated_at  = Column(DateTime, default=datetime.utcnow)
    entries     = relationship("PlaylistEntry", back_populates="playlist",
                               cascade="all, delete-orphan")


class PlaylistEntry(Base):
    __tablename__ = "playlist_entries"
    id          = Column(Integer, primary_key=True, index=True)
    playlist_id = Column(Integer, ForeignKey("playlists.id"), nullable=False, index=True)
    song_id     = Column(Integer, ForeignKey("songs.id"),     nullable=False)
    position    = Column(Integer, default=0)
    playlist    = relationship("Playlist", back_populates="entries")
    song        = relationship("Song")


class Favourite(Base):
    __tablename__ = "favourites"
    id      = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    song_id = Column(Integer, ForeignKey("songs.id"), nullable=False)

    __table_args__ = (
        UniqueConstraint("user_id", "song_id", name="uq_favourite_user_song"),
    )


class PlayHistory(Base):
    __tablename__ = "play_history"
    id        = Column(Integer, primary_key=True, index=True)
    song_id   = Column(Integer, ForeignKey("songs.id"), nullable=False, index=True)
    user_id   = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    played_at = Column(DateTime, default=datetime.utcnow, index=True)


class RateLimitHit(Base):
    """Tentative horodatée pour le rate limiting partagé entre workers.

    Les compteurs en mémoire ne sont pas partagés par les workers uvicorn ;
    cette table (protégée par `pg_advisory_xact_lock`) rend la limite exacte
    quel que soit le worker qui traite la requête.
    """
    __tablename__ = "rate_limit_hits"
    id         = Column(Integer, primary_key=True, autoincrement=True)
    bucket     = Column(String(120), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow,
                        index=True)

    __table_args__ = (
        Index("ix_rate_limit_hits_bucket_created", "bucket", "created_at"),
    )


class LyricsCache(Base):
    __tablename__ = "lyrics_cache"
    id        = Column(Integer, primary_key=True, index=True)
    song_id   = Column(Integer, ForeignKey("songs.id"), unique=True, index=True)
    synced    = Column(Boolean, default=False)
    content   = Column(Text, nullable=True)
    source    = Column(String(50), nullable=True)
    cached_at = Column(DateTime, default=datetime.utcnow)


class TvPairCode(Base):
    """
    Code à 6 chiffres pour connecter l'app TV via le mobile.
    Stocké en DB pour être partagé entre tous les workers uvicorn.
    Usage unique : supprimé dès validation ou expiration.
    """
    __tablename__ = "tv_pair_codes"
    id         = Column(Integer, primary_key=True, index=True)
    code       = Column(String(6), unique=True, nullable=False, index=True)
    status     = Column(String(10), default="pending")   # "pending" | "approved"
    user_id    = Column(Integer, ForeignKey("users.id"), nullable=True)
    client_ip  = Column(String(45), nullable=True)        # IPv4 ou IPv6
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)


class PairCode(Base):
    """Code de pairing QR (long, usage unique), partagé entre workers.

    Le dictionnaire en mémoire utilisé auparavant n'était pas partagé par les
    workers uvicorn : un QR généré par un worker ne pouvait pas être validé
    par un autre, et le dictionnaire grossissait sans limite.
    """
    __tablename__ = "pair_codes"
    id         = Column(Integer, primary_key=True, index=True)
    code       = Column(String(64), unique=True, nullable=False, index=True)
    user_id    = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)


class PasswordResetCode(Base):
    """
    Code à 6 chiffres pour récupérer un compte (mot de passe oublié).

    Sécurité :
      • code généré par `secrets` (CSPRNG) ;
      • stocké **haché** (HMAC-SHA256 + SECRET_KEY), jamais en clair ;
      • expiration courte, usage unique, nombre de tentatives limité ;
      • stocké en DB pour être partagé entre tous les workers uvicorn.
    """
    __tablename__ = "password_reset_codes"
    id           = Column(Integer, primary_key=True, index=True)
    user_id      = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"),
                          nullable=False, index=True)
    code_hash    = Column(String(64), nullable=False)
    attempts     = Column(Integer, nullable=False, default=0,
                          server_default=text('0'))
    used_at      = Column(DateTime, nullable=True)
    created_at   = Column(DateTime, default=datetime.utcnow, nullable=False,
                          server_default=text('CURRENT_TIMESTAMP'),
                          index=True)
    expires_at   = Column(DateTime, nullable=False)
    requested_ip = Column(String(64), nullable=True)


class InvitationCode(Base):
    """
    Invitation à créer un compte, liée à une adresse email.

    L'administrateur génère un code à 8 caractères (sans ambiguïté) envoyé par
    email. La personne ouvre `/invite/{code}` et crée elle-même son compte :
    le pseudo et le mot de passe sont choisis par elle, l'email ne peut pas
    être modifié (il vient du code).

    Sécurité :
      • code généré par `secrets` (CSPRNG) ;
      • stocké **haché** (HMAC-SHA256 + SECRET_KEY), jamais en clair ;
      • usage unique : la ligne est supprimée dès la création du compte ;
      • expiration (7 jours par défaut) et révocation possibles ;
      • partagé entre tous les workers uvicorn (stockage en DB).
    """
    __tablename__ = "invitation_codes"
    id         = Column(Integer, primary_key=True, index=True)
    email      = Column(String(200), nullable=False, index=True)
    code_hash  = Column(String(64), nullable=False, unique=True, index=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"),
                        nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False,
                        index=True)
    expires_at = Column(DateTime, nullable=False, index=True)


async def init_db():
    """Crée les tables si elles n'existent pas (idempotent).

    Sur PostgreSQL, un verrou consultatif protège l'initialisation lorsque
    plusieurs workers uvicorn démarrent en même temps (évite la course
    « duplicate table » au premier lancement d'une nouvelle version).
    """
    async with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            await conn.execute(text("SELECT pg_advisory_xact_lock(948372)"))
        await conn.run_sync(Base.metadata.create_all, checkfirst=True)
        await conn.run_sync(_ensure_user_token_version)
        await conn.run_sync(_ensure_user_mfa_columns)
        await conn.run_sync(_ensure_recovery_indexes)


def _ensure_recovery_indexes(sync_conn):
    """Complète les index de `password_reset_codes` sur une base existante.

    `create_all(checkfirst=True)` ignore entièrement une table déjà présente,
    **index compris**. Si la table a été créée à la main (ou par une version
    antérieure), les index manquent et ne seraient jamais recréés. Les
    `CREATE INDEX IF NOT EXISTS` sont idempotents et sans verrouillage long.
    """
    for stmt in (
        "CREATE INDEX IF NOT EXISTS ix_password_reset_codes_id "
        "ON password_reset_codes (id)",
        "CREATE INDEX IF NOT EXISTS ix_password_reset_codes_user_id "
        "ON password_reset_codes (user_id)",
        "CREATE INDEX IF NOT EXISTS ix_password_reset_codes_created_at "
        "ON password_reset_codes (created_at)",
    ):
        sync_conn.execute(text(stmt))


def _ensure_user_token_version(sync_conn):
    """Ajoute `users.token_version` aux bases existantes (migration légère).

    Évite un crash au démarrage si `alembic upgrade` n'a pas encore été lancé.
    """
    from sqlalchemy import inspect, text as sa_text
    columns = {c["name"] for c in inspect(sync_conn).get_columns("users")}
    if "token_version" not in columns:
        sync_conn.execute(sa_text(
            "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0"
        ))


def _ensure_user_mfa_columns(sync_conn):
    """Ajoute les colonnes MFA du panneau admin sur une base existante."""
    from sqlalchemy import inspect, text as sa_text
    columns = {c["name"] for c in inspect(sync_conn).get_columns("users")}
    if "mfa_seed" not in columns:
        sync_conn.execute(sa_text(
            "ALTER TABLE users ADD COLUMN mfa_seed VARCHAR(64)"
        ))
    if "mfa_enabled" not in columns:
        sync_conn.execute(sa_text(
            "ALTER TABLE users ADD COLUMN mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE"
        ))
    if "mfa_setup_emitted" not in columns:
        sync_conn.execute(sa_text(
            "ALTER TABLE users ADD COLUMN mfa_setup_emitted BOOLEAN NOT NULL DEFAULT FALSE"
        ))
    if "mfa_last_totp_counter" not in columns:
        sync_conn.execute(sa_text(
            "ALTER TABLE users ADD COLUMN mfa_last_totp_counter BIGINT"
        ))
    if "console_version" not in columns:
        sync_conn.execute(sa_text(
            "ALTER TABLE users ADD COLUMN console_version INTEGER NOT NULL DEFAULT 0"
        ))



async def get_db():
    async with AsyncSessionLocal() as session:
        yield session
