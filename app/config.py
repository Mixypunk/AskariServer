from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List
import secrets


class Settings(BaseSettings):
    HOST: str = "0.0.0.0"
    PORT: int = 7777

    # IMPORTANT : generez une vraie cle avec : openssl rand -hex 32
    SECRET_KEY: str = "CHANGE_ME"
    # Développement local uniquement : autorise SECRET_KEY par défaut.
    ALLOW_INSECURE_DEV: bool = False
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    # Jeton média dédié (query string / <audio>), non réutilisable comme access token.
    STREAM_TOKEN_EXPIRE_MINUTES: int = 15
    # Double mode réseau : HTTPS + cookies Secure par défaut ; HTTP hors loopback
    # n'est accepté que si ALLOW_INSECURE_HTTP=True (cookie Secure conditionnel).
    ALLOW_INSECURE_HTTP: bool = False

    # CORS : separees par des virgules, ex: "https://mon-domaine.duckdns.org,http://localhost:3000"
    # Laisser vide pour autoriser tout (non recommande en production)
    ALLOWED_ORIGINS: str = ""

    MUSIC_DIRS: str = "/music"
    AUTO_SCAN_ON_START: bool = True
    SCAN_INTERVAL_HOURS: int = 24

    DATABASE_URL: str = "postgresql+asyncpg://askaria:askaria@db:5432/askaria"

    CACHE_DIR: str = "/music/img/artwork"
    THUMB_SIZE: int = 300
    THUMB_LARGE_SIZE: int = 600

    FFMPEG_PATH: str = "ffmpeg"
    TRANSCODING_ENABLED: bool = True
    DEFAULT_QUALITY: str = "high"
    # Fenêtre de déduplication des écoutes pour les titres sans durée connue
    # (les titres avec durée utilisent la durée du titre, plafonnée à 4 min).
    PLAY_DEDUPE_SECONDS: int = 60

    # Paroles via lrclib.net (gratuit, sans API key)
    LRCLIB_BASE: str = "https://lrclib.net/api"
    LYRICS_CACHE_DAYS: int = 30
    LYRICS_ON_SCAN: bool = True

    # Last.fm scrobbling
    LASTFM_API_KEY: str = ""
    LASTFM_API_SECRET: str = ""
    LASTFM_USERNAME: str = ""
    LASTFM_PASSWORD_HASH: str = ""

    # Deemix
    DEEZER_ARL: str = ""
    DEEMIX_FORMAT: str = "FLAC"

    ALLOW_REGISTRATION: bool = False
    MAX_USERS: int = 10

    # Invitations : code à 8 caractères lié à une adresse email, usage unique.
    INVITE_CODE_TTL_HOURS: int = 168              # 7 jours
    INVITE_MIN_PASSWORD_LENGTH: int = 8

    # Authentification par email uniquement
    # False (defaut) = accepte username OU email
    # True           = accepte UNIQUEMENT l'email (activer apres migration BDD 003)
    REQUIRE_EMAIL_LOGIN: bool = False

    # Proxy : par défaut, aucune confiance aux en-têtes X-Forwarded-*.
    # Si True, seules les IP/CIDR listées dans TRUSTED_PROXIES sont crues.
    TRUST_PROXY_HEADERS: bool = False
    TRUSTED_PROXIES: str = ""

    # Rate limiting login (tentatives / fenetre secondes)
    LOGIN_RATE_LIMIT: int = 5
    LOGIN_RATE_WINDOW: int = 60

    # ── Panneau d'administration web ──────────────────────────────────────────
    # Hash PBKDF2 de la combinaison secrète (JAMAIS la combinaison en clair).
    # Générer la valeur avec :
    #   python -m app.cli hash-unlock
    # puis la coller dans .env / docker-compose et redémarrer.
    # Vide = panneau admin verrouillé (aucun déverrouillage possible).
    ADMIN_UNLOCK_HASH: str = ""
    ADMIN_UNLOCK_MAX_ATTEMPTS: int = 5
    ADMIN_UNLOCK_WINDOW_SECONDS: int = 300

    # MFA TOTP après la combinaison secrète.
    ADMIN_MFA_ISSUER: str = "Askaria"
    ADMIN_MFA_CHALLENGE_TTL_MINUTES: int = 5
    ADMIN_CONSOLE_TTL_MINUTES: int = 480          # 8 h

    # ── Récupération de compte (mot de passe / nom d'utilisateur) ─────────────
    # Envoi d'emails via SMTP. Laisser SMTP_HOST vide désactive la récupération
    # en libre-service (seul l'admin peut alors réinitialiser un mot de passe).
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    # Ex : "Askaria <no-reply@mondomaine.fr>"
    SMTP_FROM: str = ""
    SMTP_STARTTLS: bool = True      # port 587 (recommandé)
    SMTP_SSL: bool = False          # port 465 (TLS implicite)
    SMTP_TIMEOUT: int = 15

    # Code de réinitialisation : 6 chiffres, usage unique, stocké haché.
    RECOVERY_CODE_TTL_MINUTES: int = 15
    RECOVERY_CODE_MAX_ATTEMPTS: int = 5
    RECOVERY_REQUEST_COOLDOWN_SECONDS: int = 60   # 1 email / minute / compte
    RECOVERY_REQUEST_MAX_PER_HOUR: int = 5        # 5 emails / heure / compte
    RECOVERY_IP_RATE_LIMIT: int = 10              # demandes / IP / fenêtre
    RECOVERY_IP_RATE_WINDOW: int = 900            # 15 minutes
    RECOVERY_MIN_PASSWORD_LENGTH: int = 8

    @property
    def smtp_configured(self) -> bool:
        return bool(self.SMTP_HOST.strip() and self.SMTP_FROM.strip())

    @property
    def admin_unlock_configured(self) -> bool:
        return bool((self.ADMIN_UNLOCK_HASH or "").strip())

    @property
    def music_dirs_list(self) -> List[str]:
        return [d.strip() for d in self.MUSIC_DIRS.split(";") if d.strip()]

    @property
    def allowed_origins_list(self) -> List[str]:
        if not self.ALLOWED_ORIGINS.strip():
            return ["*"]
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    @property
    def trusted_proxies_list(self) -> List[str]:
        return [p.strip() for p in self.TRUSTED_PROXIES.split(",") if p.strip()]

    @property
    def lastfm_enabled(self) -> bool:
        return bool(self.LASTFM_API_KEY and self.LASTFM_API_SECRET and self.LASTFM_USERNAME)

    @property
    def secret_key_is_default(self) -> bool:
        return self.SECRET_KEY in ("CHANGE_ME", "change-this-secret-key-in-production",
                                    "CHANGEZ-MOI-openssl-rand-hex-32")

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", case_sensitive=True)


settings = Settings()
