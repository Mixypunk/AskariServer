from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update, or_
from pydantic import BaseModel
from datetime import datetime, timedelta, timezone
from typing import Optional
import bcrypt
import jwt
import secrets
import hashlib
import hmac

from ..database import get_db, User, PasswordResetCode
from ..config import settings
from ..mailer import send_recovery_email
from ..rate_limit import enforce_rate_limit, reset_rate_limit
from ..admin_security import (
    derive_totp_secret,
    mfa_seed_fingerprint,
    new_mfa_seed,
    otpauth_url,
    verify_totp,
    verify_unlock_code,
)

router = APIRouter()
security = HTTPBearer(auto_error=False)
ACCESS_COOKIE = "askaria_access"


# ── Rate limiting & Client IP (Compatible Reverse Proxy) ─────────────────────
# `last_seen` est informatif : une écriture par minute suffit largement (le
# player envoie plusieurs requêtes `Range` pour un seul titre).
_LAST_SEEN_INTERVAL = 60


def _get_client_ip(request: Request) -> str:
    """Extrait la véritable IP client en tenant compte des reverse proxies si activé."""
    if settings.TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    return request.client.host if request.client else "unknown"


async def _check_rate_limit(db: AsyncSession, ip: str) -> None:
    """Limite les tentatives de connexion, tous workers uvicorn confondus."""
    await enforce_rate_limit(
        db,
        f"login:{ip}",
        settings.LOGIN_RATE_LIMIT,
        settings.LOGIN_RATE_WINDOW,
        detail=(
            "Trop de tentatives. Reessayez dans "
            f"{settings.LOGIN_RATE_WINDOW}s."
        ),
    )


# ── Schemas ────────────────────────────────────────────────────────────────────
class LoginRequest(BaseModel):
    username: str   # peut contenir un username OU une adresse email
    password: str

class TokenResponse(BaseModel):
    accesstoken: str
    refreshtoken: str
    user: dict

class RefreshRequest(BaseModel):
    token: str


# ── JWT helpers ────────────────────────────────────────────────────────────────
def create_token(user_id: int, token_type: str = "access",
                 token_version: int = 0) -> str:
    now = datetime.utcnow()
    expire = now + (
        timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        if token_type == "access"
        else timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    )
    return jwt.encode(
        {
            "sub": str(user_id),
            "type": token_type,
            "exp": expire,
            "iat": int(now.timestamp()),
            # Permet d'invalider toutes les sessions d'un coup (reset, logout)
            "ver": int(token_version or 0),
        },
        settings.SECRET_KEY, algorithm="HS256"
    )


def _create_admin_token(
    user: User,
    token_type: str,
    minutes: int,
    extra: Optional[dict] = None,
) -> str:
    """Jetons courts réservés au panneau admin (challenge MFA / console)."""
    now = datetime.utcnow()
    payload = {
        "sub": str(user.id),
        "type": token_type,
        "exp": now + timedelta(minutes=minutes),
        "iat": int(now.timestamp()),
        "ver": int(user.token_version or 0),
        **(extra or {}),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")


def decode_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expire")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token invalide")


async def _resolve_user(
    credentials: Optional[HTTPAuthorizationCredentials],
    token: Optional[str],
    db: AsyncSession,
    allowed_types: tuple,
    request: Optional[Request] = None,
) -> User:
    raw_token = None
    if credentials:
        raw_token = credentials.credentials
    elif token:
        raw_token = token
    elif request is not None:
        # Jeton d'accès posé en cookie HttpOnly à la connexion : le JavaScript
        # ne peut pas le lire (protection XSS), mais le navigateur l'envoie.
        raw_token = (request.cookies.get(ACCESS_COOKIE) or "").strip() or None
    if not raw_token:
        raise HTTPException(status_code=401, detail="Non authentifie")

    payload = decode_token(raw_token)
    if payload.get("type") not in allowed_types:
        raise HTTPException(status_code=401, detail="Token invalide")

    user_id = int(payload["sub"])

    user = await db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Utilisateur introuvable")

    # Toute réinitialisation / déconnexion incrémente token_version :
    # les anciens JWT sont immédiatement refusés, même sur un autre worker.
    if int(payload.get("ver", 0)) != int(user.token_version or 0):
        raise HTTPException(
            status_code=401,
            detail="Session expirée. Veuillez vous reconnecter.",
        )

    # `last_seen` est informatif : inutile d'écrire en base à chaque requête
    # (le player envoie plusieurs requêtes `Range` par titre).
    now = datetime.utcnow()
    last_seen = user.last_seen
    if last_seen is not None and last_seen.tzinfo is not None:
        last_seen = last_seen.astimezone(timezone.utc).replace(tzinfo=None)
    if last_seen is None or (now - last_seen).total_seconds() >= _LAST_SEEN_INTERVAL:
        user.last_seen = now
        await db.commit()
    return user


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    token: Optional[str] = Query(default=None),
    db: AsyncSession = Depends(get_db)
) -> User:
    # Un token de type `stream` (15 min, destiné aux URLs audio) ne doit
    # JAMAIS ouvrir les routes API classiques : un lien partagé donnerait
    # sinon un accès complet au compte.
    return await _resolve_user(credentials, token, db, ("access",), request)


async def get_stream_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    token: Optional[str] = Query(default=None),
    db: AsyncSession = Depends(get_db)
) -> User:
    """Comme `get_current_user`, mais accepte aussi les tokens `stream`.

    À réserver aux routes de lecture média (/stream, /file, /download,
    /waveform) qui reçoivent le token en query string.
    """
    return await _resolve_user(credentials, token, db, ("access", "stream"), request)


# ── Administration : jeton de console uniquement ──────────────────────────────
# Toutes les routes d'administration exigent le jeton court délivré après la
# combinaison secrète + la MFA. Un jeton `access` classique (app PC, mobile…)
# ne suffit plus. Tout échec renvoie un **404 générique** : impossible de
# distinguer une route admin d'un chemin inexistant (pas d'énumération).
ADMIN_CONSOLE_COOKIE = "askaria_admin_console"


def _not_found() -> HTTPException:
    return HTTPException(status_code=404, detail="Not Found")


def _extract_console_token(request: Request) -> str:
    # Ordre volontaire :
    #   1) en-tête explicite (clients API / scripts) ;
    #   2) cookie HttpOnly posé après la MFA (panneau web) ;
    #   3) Bearer en dernier recours (jamais un jeton `access` : il ne passe
    #      pas la validation `type=admin_console`).
    raw = (request.headers.get("X-Admin-Console") or "").strip()
    if raw:
        return raw
    cookie = (request.cookies.get(ADMIN_CONSOLE_COOKIE) or "").strip()
    if cookie:
        return cookie
    authz = request.headers.get("Authorization", "")
    if authz.lower().startswith("bearer "):
        return authz[7:].strip()
    return ""


async def validate_console_token(raw_token: str, db: AsyncSession) -> Optional[User]:
    """Valide un jeton de console admin. Renvoie None au moindre échec."""
    if not raw_token:
        return None
    try:
        payload = jwt.decode(raw_token, settings.SECRET_KEY, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return None
    if payload.get("type") != "admin_console":
        return None
    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        return None
    user = await db.get(User, user_id)
    if not user or not user.is_active or user.role != "admin":
        return None
    if int(payload.get("ver", 0)) != int(user.token_version or 0):
        return None
    return user


async def require_admin_console(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> User:
    user = await validate_console_token(_extract_console_token(request), db)
    if not user:
        raise _not_found()
    return user


async def _admin_gate_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    token: Optional[str] = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Admet un jeton `access` d'admin pour le déverrouillage, sinon 404.

    `request` est transmis à `_resolve_user` pour accepter le cookie HttpOnly
    `askaria_access` : depuis le passage de la session au cookie, le lecteur
    n'a plus de jeton en mémoire après un rechargement de page.
    """
    try:
        user = await _resolve_user(credentials, token, db, ("access",), request)
    except HTTPException:
        raise _not_found()
    if user.role != "admin":
        raise _not_found()
    return user


def _is_https(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    if settings.TRUST_PROXY_HEADERS:
        proto = request.headers.get("x-forwarded-proto", "")
        return proto.split(",")[0].strip().lower() == "https"
    return False


def set_access_cookie(response: Response, request: Request, token: str) -> None:
    """Pose le jeton d'accès en cookie HttpOnly (session du lecteur).

    Utilisé par la connexion classique et par l'acceptation d'une invitation,
    pour que le lecteur reconnaisse immédiatement le nouveau compte.
    """
    response.set_cookie(
        ACCESS_COOKIE,
        token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=True,
        samesite="lax",
        secure=_is_https(request),
        path="/",
    )


def _set_console_cookie(response: Response, request: Request, token: str) -> None:
    """Pose le jeton de console en cookie HttpOnly (invisible pour le JS).

    `SameSite=Strict` empêche un site tiers de déclencher des actions admin
    (CSRF) ; `Secure` est ajouté dès que la requête est en HTTPS.
    """
    response.set_cookie(
        key=ADMIN_CONSOLE_COOKIE,
        value=token,
        max_age=settings.ADMIN_CONSOLE_TTL_MINUTES * 60,
        httponly=True,
        samesite="strict",
        secure=_is_https(request),
        path="/",
    )


def _clear_console_cookie(response: Response) -> None:
    response.delete_cookie(ADMIN_CONSOLE_COOKIE, path="/")


# ── Routes ─────────────────────────────────────────────────────────────────────
@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest, request: Request, response: Response,
                db: AsyncSession = Depends(get_db)):
    # Rate limiting par IP (compatible Reverse Proxy)
    client_ip = _get_client_ip(request)
    await _check_rate_limit(db, client_ip)

    identifier = req.username.strip()

    if settings.REQUIRE_EMAIL_LOGIN:
        # Mode final : uniquement par email
        if '@' not in identifier:
            raise HTTPException(
                status_code=400,
                detail="Veuillez utiliser votre adresse email pour vous connecter."
            )
        result = await db.execute(select(User).where(User.email == identifier))
    else:
        # Mode transition : email OU username
        result = await db.execute(
            select(User).where(
                or_(User.username == identifier, User.email == identifier)
            )
        )

    user = result.scalar_one_or_none()
    if not user or not bcrypt.checkpw(req.password.encode(), user.password.encode()):
        raise HTTPException(status_code=401, detail="Identifiants incorrects")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Compte desactive")

    # Login reussi : reinitialiser le compteur
    await reset_rate_limit(db, f"login:{client_ip}")

    access_token = create_token(user.id, "access", user.token_version)
    # Le lecteur web s'appuie sur ce cookie HttpOnly : le jeton n'est plus
    # stocké dans localStorage, donc illisible par un script injecté (XSS).
    set_access_cookie(response, request, access_token)

    return TokenResponse(
        accesstoken=access_token,
        refreshtoken=create_token(user.id, "refresh", user.token_version),
        user={"id": user.id, "username": user.username, "role": user.role, "can_download": user.can_download}
    )


@router.post("/refresh")
async def refresh_token(req: RefreshRequest, db: AsyncSession = Depends(get_db)):
    payload = decode_token(req.token)
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Token de refresh invalide")
    user_id = int(payload["sub"])

    user = await db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Utilisateur introuvable")
    if int(payload.get("ver", 0)) != int(user.token_version or 0):
        raise HTTPException(
            status_code=401,
            detail="Session expirée. Veuillez vous reconnecter.",
        )
    return {
        "accesstoken":  create_token(user.id, "access", user.token_version),
        "refreshtoken": create_token(user.id, "refresh", user.token_version),
    }


@router.get("/user")
async def get_user_info(user: User = Depends(get_current_user)):
    return {"id": user.id, "username": user.username, "role": user.role, "can_download": user.can_download}


@router.get("/users")
async def list_users_public(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Liste les utilisateurs actifs (authentification requise pour éviter l'énumération publique)."""
    result = await db.execute(select(User).where(User.is_active == True))
    users = result.scalars().all()
    return {"users": [{"username": u.username} for u in users]}


# ── Panneau d'administration web : combinaison secrète + MFA ──────────────────
#
# Flux :
#   1. L'utilisateur se connecte normalement (JWT `access`).
#   2. POST /auth/admin/unlock avec la combinaison secrète.
#      • compte non-admin → 404 (aucune information, aucun effet) ;
#      • combinaison fausse → 404 générique, rate-limité ;
#      • combinaison correcte → challenge MFA (5 min).
#        - si la MFA n'est pas encore configurée, le secret TOTP à scanner est
#          renvoyé une seule fois (enrôlement) ;
#   3. POST /auth/admin/mfa avec le challenge + le code à 6 chiffres.
#      → jeton de console admin (8 h) posé en cookie HttpOnly, jamais renvoyé
#        au JavaScript ; il est distinct du jeton `access`.
#
# La combinaison n'est jamais stockée en clair : seul son hash PBKDF2 figure
# dans `ADMIN_UNLOCK_HASH` (voir app/admin_security.py et la CLI).

class AdminUnlockRequest(BaseModel):
    code: str


class AdminMfaRequest(BaseModel):
    challenge: str
    code: str


def _admin_mfa_error() -> HTTPException:
    """Réponse volontairement générique (pas d'énumération / d'oracle)."""
    return _not_found()


async def _check_admin_mfa_rate(db: AsyncSession, user_id: int) -> None:
    await enforce_rate_limit(
        db,
        f"admin-mfa:{user_id}",
        settings.ADMIN_UNLOCK_MAX_ATTEMPTS,
        settings.ADMIN_UNLOCK_WINDOW_SECONDS,
        detail="Trop de tentatives MFA. Réessayez dans quelques minutes.",
    )


@router.get("/admin/status")
async def admin_gate_status(user: User = Depends(_admin_gate_user)):
    """État du verrou admin — 404 pour tout compte non-admin."""
    return {
        "configured": settings.admin_unlock_configured,
        "mfa_enabled": bool(user.mfa_enabled),
    }


@router.post("/admin/unlock")
async def admin_unlock(
    req: AdminUnlockRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(_admin_gate_user),
):
    """Vérifie la combinaison secrète, puis prépare le challenge MFA.

    Un compte non-admin est arrêté par `_admin_gate_user` (404) avant même
    d'atteindre cette fonction : aucun secret MFA n'est généré pour lui.
    """
    if not settings.admin_unlock_configured:
        raise HTTPException(
            status_code=503,
            detail=(
                "Le déverrouillage administrateur n'est pas configuré sur ce "
                "serveur (ADMIN_UNLOCK_HASH manquant)."
            ),
        )

    await enforce_rate_limit(
        db,
        f"admin-unlock:{user.id}",
        settings.ADMIN_UNLOCK_MAX_ATTEMPTS,
        settings.ADMIN_UNLOCK_WINDOW_SECONDS,
        detail="Trop de tentatives. Réessayez dans quelques minutes.",
    )

    if not verify_unlock_code(req.code or ""):
        # 404 et non 403 : on ne confirme jamais qu'une combinaison est
        # « proche » ou que la route existe réellement.
        raise _not_found()

    # Succès : le compteur de combinaison est remis à zéro.
    await reset_rate_limit(db, f"admin-unlock:{user.id}")

    if user.mfa_enabled:
        if not user.mfa_seed:
            raise HTTPException(
                status_code=503,
                detail=(
                    "MFA activée mais secret absent. Réinitialisez-la avec : "
                    "python -m app.cli reset-mfa <username>"
                ),
            )
        challenge = _create_admin_token(
            user,
            "admin_mfa",
            settings.ADMIN_MFA_CHALLENGE_TTL_MINUTES,
            {
                "setup": False,
                "seed_fp": mfa_seed_fingerprint(user.id, user.mfa_seed),
            },
        )
        return {
            "mfa_required": True,
            "challenge": challenge,
            "expires_in": settings.ADMIN_MFA_CHALLENGE_TTL_MINUTES * 60,
        }

    # Premier déverrouillage : enrôlement TOTP. La graine est conservée si un
    # enrôlement précédent a été interrompu (le même QR code reste valable).
    if not user.mfa_seed:
        user.mfa_seed = new_mfa_seed()
        await db.commit()
        await db.refresh(user)

    secret = derive_totp_secret(user.id, user.mfa_seed)
    challenge = _create_admin_token(
        user,
        "admin_mfa",
        settings.ADMIN_MFA_CHALLENGE_TTL_MINUTES,
        {
            "setup": True,
            "seed_fp": mfa_seed_fingerprint(user.id, user.mfa_seed),
        },
    )
    return {
        "mfa_setup_required": True,
        "challenge": challenge,
        "secret": secret,
        "otpauth_url": otpauth_url(
            secret, user.username, settings.ADMIN_MFA_ISSUER
        ),
        "expires_in": settings.ADMIN_MFA_CHALLENGE_TTL_MINUTES * 60,
    }


@router.post("/admin/mfa")
async def admin_mfa(
    req: AdminMfaRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Valide le code TOTP et ouvre la session de console admin.

    Le jeton n'est pas renvoyé au JavaScript : il est posé en cookie
    HttpOnly, ce qui interdit son vol par une faille XSS côté page.
    """
    # `decode_token` lève 401 sur un challenge expiré/invalide : on le
    # convertit en 404 générique pour ne jamais révéler l'existence de la route.
    try:
        payload = decode_token(req.challenge or "")
    except HTTPException:
        raise _admin_mfa_error()
    if payload.get("type") != "admin_mfa":
        raise _admin_mfa_error()

    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        raise _admin_mfa_error()

    user = await db.get(User, user_id)
    if not user or not user.is_active or user.role != "admin":
        raise _admin_mfa_error()
    if int(payload.get("ver", 0)) != int(user.token_version or 0):
        raise _admin_mfa_error()
    if not user.mfa_seed:
        raise _admin_mfa_error()
    if not hmac.compare_digest(
        str(payload.get("seed_fp", "")),
        mfa_seed_fingerprint(user.id, user.mfa_seed),
    ):
        raise _admin_mfa_error()

    await _check_admin_mfa_rate(db, user.id)

    secret = derive_totp_secret(user.id, user.mfa_seed)
    if not verify_totp(secret, req.code or ""):
        raise _admin_mfa_error()

    is_setup = bool(payload.get("setup"))
    if is_setup:
        if not user.mfa_enabled:
            user.mfa_enabled = True
            await db.commit()
    elif not user.mfa_enabled:
        # Le challenge de connexion n'est valable que si la MFA est active.
        raise _admin_mfa_error()

    await reset_rate_limit(db, f"admin-mfa:{user.id}")

    console_token = _create_admin_token(
        user,
        "admin_console",
        settings.ADMIN_CONSOLE_TTL_MINUTES,
        {"scope": "admin_console"},
    )
    _set_console_cookie(response, request, console_token)
    return {
        "ok": True,
        "expires_in": settings.ADMIN_CONSOLE_TTL_MINUTES * 60,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
        },
    }


@router.get("/admin/console")
async def admin_console_info(
    request: Request,
    user: User = Depends(require_admin_console),
):
    """Vérifie la session de console (cookie) et la prolonge visuellement."""
    payload: dict = {}
    try:
        payload = jwt.decode(
            _extract_console_token(request),
            settings.SECRET_KEY,
            algorithms=["HS256"],
        )
    except jwt.InvalidTokenError:
        # `require_admin_console` a déjà validé le jeton : cas théorique.
        pass

    return {
        "ok": True,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
        },
        "expires_in": max(
            0, int(payload.get("exp", 0) - datetime.utcnow().timestamp())
        ),
    }


@router.post("/admin/lock")
async def admin_lock(response: Response):
    """Ferme la session de console en effaçant le cookie HttpOnly."""
    _clear_console_cookie(response)
    return {"ok": True}


class AdminPasswordChange(BaseModel):
    current_password: str
    new_password: str


@router.post("/admin/password")
async def admin_change_password(
    req: AdminPasswordChange,
    response: Response,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin_console),
):
    """Change le mot de passe de l'admin connecté (console uniquement)."""
    if not bcrypt.checkpw(req.current_password.encode(), user.password.encode()):
        raise HTTPException(status_code=400, detail="Mot de passe actuel incorrect")
    if len(req.new_password) < 6:
        raise HTTPException(
            status_code=400,
            detail="Le nouveau mot de passe doit contenir au moins 6 caractères",
        )
    user.password = bcrypt.hashpw(req.new_password.encode(), bcrypt.gensalt()).decode()
    # Invalide toutes les sessions, y compris ce cookie de console : l'admin
    # devra se reconnecter avec son nouveau mot de passe.
    user.token_version = (user.token_version or 0) + 1
    await db.commit()
    response.delete_cookie(ACCESS_COOKIE, path="/")
    return {"ok": True, "message": "Mot de passe modifié. Reconnectez-vous."}


@router.get("/users/no-email")
async def list_users_without_email(
    user: User = Depends(require_admin_console),
    db: AsyncSession = Depends(get_db)
):
    """[Admin] Liste les utilisateurs sans email — suivi de la migration."""
    result = await db.execute(
        select(User).where(User.email == None, User.is_active == True)  # noqa: E711
    )
    users = result.scalars().all()
    return {
        "count": len(users),
        "ready_for_migration": len(users) == 0,
        "users": [
            {"id": u.id, "username": u.username, "created_at": u.created_at}
            for u in users
        ],
    }


@router.get("/recover/status")
async def recovery_status():
    """Indique si la récupération par email est disponible sur ce serveur."""
    return {
        "enabled": settings.smtp_configured,
        "code_ttl_minutes": settings.RECOVERY_CODE_TTL_MINUTES,
        "min_password_length": settings.RECOVERY_MIN_PASSWORD_LENGTH,
        "request_cooldown_seconds": settings.RECOVERY_REQUEST_COOLDOWN_SECONDS,
    }


# ── Récupération de compte (mot de passe / nom d'utilisateur) ─────────────────
#
# Sécurité :
#   • réponse TOUJOURS identique → pas d'énumération des comptes ;
#   • code 6 chiffres CSPRNG, stocké haché (HMAC-SHA256), expiration courte ;
#   • usage unique + 5 tentatives maximum ;
#   • throttling par IP et par compte (anti-spam / anti-bruteforce) ;
#   • le mot de passe n'est JAMAIS envoyé par email ;
#   • après réinitialisation, toutes les sessions existantes sont révoquées.

_RECOVER_GENERIC_MESSAGE = (
    "Si un compte est associé à cette adresse, un email contenant votre nom "
    "d'utilisateur et un code de réinitialisation vient d'être envoyé."
)

async def _check_recover_ip_rate(
    db: AsyncSession, ip: str, bucket: str = "recover",
) -> None:
    """Limite les demandes de récupération par IP (partagé entre workers)."""
    await enforce_rate_limit(
        db,
        f"{bucket}:{ip}",
        settings.RECOVERY_IP_RATE_LIMIT,
        settings.RECOVERY_IP_RATE_WINDOW,
        detail="Trop de demandes. Réessayez dans quelques minutes.",
    )


def _hash_recovery_code(user_id: int, code: str) -> str:
    """HMAC déterministe : permet de retrouver le code sans le stocker en clair."""
    return hmac.new(
        settings.SECRET_KEY.encode(),
        f"{user_id}:{code}".encode(),
        hashlib.sha256,
    ).hexdigest()


def _normalize_email(value: str) -> str:
    return (value or "").strip().lower()


def _valid_email(value: str) -> bool:
    if not value or len(value) > 200 or value.count("@") != 1:
        return False
    local, domain = value.split("@", 1)
    return bool(local) and "." in domain and not domain.startswith(".")


class RecoverRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    email: str
    code: str
    new_password: str


class AdminResetPasswordRequest(BaseModel):
    username: str   # nom d'utilisateur OU email
    new_password: str


@router.post("/recover")
async def recover_account(
    req: RecoverRequest,
    request: Request,
    background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    """Envoie le nom d'utilisateur + un code de réinitialisation par email.

    La réponse est volontairement générique, que le compte existe ou non.
    """
    if not settings.smtp_configured:
        raise HTTPException(
            status_code=503,
            detail=(
                "La récupération par email n'est pas configurée sur ce serveur. "
                "Contactez l'administrateur pour réinitialiser votre mot de passe."
            ),
        )

    email = _normalize_email(req.email)
    if not _valid_email(email):
        raise HTTPException(status_code=400, detail="Adresse email invalide.")

    await _check_recover_ip_rate(db, _get_client_ip(request), "recover")

    user = (await db.execute(
        select(User).where(func.lower(User.email) == email)
    )).scalar_one_or_none()

    if user and user.is_active and user.email:
        now = datetime.utcnow()
        latest = (await db.execute(
            select(PasswordResetCode)
            .where(PasswordResetCode.user_id == user.id)
            .order_by(PasswordResetCode.created_at.desc())
            .limit(1)
        )).scalars().first()
        count_hour = (await db.execute(
            select(func.count(PasswordResetCode.id)).where(
                PasswordResetCode.user_id == user.id,
                PasswordResetCode.created_at >= now - timedelta(hours=1),
            )
        )).scalar() or 0

        cooldown_ok = (
            latest is None
            or (now - latest.created_at).total_seconds()
            >= settings.RECOVERY_REQUEST_COOLDOWN_SECONDS
        )

        if cooldown_ok and count_hour < settings.RECOVERY_REQUEST_MAX_PER_HOUR:
            # Un seul code valide à la fois.
            await db.execute(
                update(PasswordResetCode)
                .where(
                    PasswordResetCode.user_id == user.id,
                    PasswordResetCode.used_at.is_(None),
                )
                .values(used_at=now)
            )
            code = f"{secrets.randbelow(1_000_000):06d}"
            db.add(PasswordResetCode(
                user_id=user.id,
                code_hash=_hash_recovery_code(user.id, code),
                expires_at=now + timedelta(
                    minutes=settings.RECOVERY_CODE_TTL_MINUTES
                ),
                requested_ip=_get_client_ip(request),
            ))
            await db.commit()

            # Envoi après la réponse : la latence (parfois plusieurs
            # secondes) du serveur SMTP ne permet pas de déduire si
            # l'adresse existe.
            background.add_task(
                send_recovery_email,
                user.email,
                user.username,
                code,
                settings.RECOVERY_CODE_TTL_MINUTES,
            )

    return {"message": _RECOVER_GENERIC_MESSAGE}


@router.post("/reset-password")
async def reset_password_with_code(
    req: ResetPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Vérifie le code reçu par email et définit le nouveau mot de passe."""
    await _check_recover_ip_rate(db, _get_client_ip(request), "reset")

    email = _normalize_email(req.email)
    code = (req.code or "").strip().replace(" ", "")
    new_password = req.new_password or ""

    if len(new_password) < settings.RECOVERY_MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=(
                "Le nouveau mot de passe doit contenir au moins "
                f"{settings.RECOVERY_MIN_PASSWORD_LENGTH} caractères."
            ),
        )
    if len(new_password) > 200:
        raise HTTPException(status_code=400, detail="Mot de passe trop long.")
    if len(code) != 6 or not code.isdigit():
        raise HTTPException(
            status_code=400,
            detail="Code invalide ou expiré.",
        )

    generic_error = HTTPException(
        status_code=400,
        detail="Code invalide ou expiré. Demandez un nouveau code.",
    )

    if not _valid_email(email):
        raise generic_error

    user = (await db.execute(
        select(User).where(func.lower(User.email) == email)
    )).scalar_one_or_none()
    if not user or not user.is_active:
        raise generic_error

    now = datetime.utcnow()
    entry = (await db.execute(
        select(PasswordResetCode)
        .where(
            PasswordResetCode.user_id == user.id,
            PasswordResetCode.used_at.is_(None),
            PasswordResetCode.expires_at > now,
        )
        .order_by(PasswordResetCode.created_at.desc())
        .limit(1)
    )).scalars().first()

    if entry is None:
        raise generic_error

    if entry.attempts >= settings.RECOVERY_CODE_MAX_ATTEMPTS:
        entry.used_at = now
        await db.commit()
        raise generic_error

    expected = _hash_recovery_code(user.id, code)
    if not hmac.compare_digest(entry.code_hash, expected):
        entry.attempts = (entry.attempts or 0) + 1
        if entry.attempts >= settings.RECOVERY_CODE_MAX_ATTEMPTS:
            entry.used_at = now
        await db.commit()
        raise generic_error

    # Succès : code consommé, mot de passe remplacé, sessions révoquées.
    entry.used_at = now
    await db.execute(
        update(PasswordResetCode)
        .where(
            PasswordResetCode.user_id == user.id,
            PasswordResetCode.used_at.is_(None),
        )
        .values(used_at=now)
    )
    user.password = bcrypt.hashpw(
        new_password.encode(), bcrypt.gensalt()
    ).decode()
    user.token_version = (user.token_version or 0) + 1
    await db.commit()

    # Connexion immédiate avec les nouveaux identifiants.
    return TokenResponse(
        accesstoken=create_token(user.id, "access", user.token_version),
        refreshtoken=create_token(user.id, "refresh", user.token_version),
        user={
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "can_download": user.can_download,
        },
    )


@router.post("/admin/reset-password")
async def admin_reset_password(
    req: AdminResetPasswordRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin_console),
):
    """[Admin] Réinitialise le mot de passe d'un utilisateur (secours).

    Utile pour les comptes sans email ou si le SMTP n'est pas configuré.
    """
    identifier = (req.username or "").strip()
    if not identifier:
        raise HTTPException(status_code=400, detail="Nom d'utilisateur requis.")
    if len(req.new_password or "") < settings.RECOVERY_MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=(
                "Le nouveau mot de passe doit contenir au moins "
                f"{settings.RECOVERY_MIN_PASSWORD_LENGTH} caractères."
            ),
        )

    user = (await db.execute(
        select(User).where(or_(
            User.username == identifier,
            func.lower(User.email) == identifier.lower(),
        ))
    )).scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur introuvable.")

    user.password = bcrypt.hashpw(
        req.new_password.encode(), bcrypt.gensalt()
    ).decode()
    user.token_version = (user.token_version or 0) + 1
    await db.commit()

    return {
        "ok": True,
        "username": user.username,
        "message": f"Mot de passe de '{user.username}' réinitialisé.",
    }


@router.post("/logout")
async def logout(
    response: Response,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Invalide immédiatement tous les tokens actifs de l'utilisateur."""
    user.token_version = (user.token_version or 0) + 1
    await db.commit()
    response.delete_cookie(ACCESS_COOKIE, path="/")
    return {"message": "Deconnecte"}


class SetupRequest(BaseModel):
    username: str
    password: str

@router.post("/setup")
async def setup(req: SetupRequest, db: AsyncSession = Depends(get_db)):
    count = await db.execute(select(User))
    if count.scalars().first():
        raise HTTPException(status_code=400, detail="Setup deja effectue")
    hashed = bcrypt.hashpw(req.password.encode(), bcrypt.gensalt()).decode()
    user = User(username=req.username, password=hashed, role="admin")
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return {
        "message":      f"Admin '{req.username}' cree",
        "accesstoken":  create_token(user.id, "access", user.token_version),
        "refreshtoken": create_token(user.id, "refresh", user.token_version),
    }


# ── QR Code pairing ────────────────────────────────────────────────────────────
# Le code est stocké en base (comme les codes TV) : un dictionnaire en mémoire
# n'est ni partagé entre workers uvicorn ni borné dans le temps.

@router.get("/pair/code")
async def generate_pair_code(
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    from ..database import PairCode

    now = datetime.utcnow()
    # Purger les codes expirés (toutes sessions confondues).
    expired = await db.execute(select(PairCode).where(PairCode.expires_at < now))
    for old in expired.scalars().all():
        await db.delete(old)

    for _ in range(5):
        code = secrets.token_urlsafe(16)
        exists = await db.execute(select(PairCode.id).where(PairCode.code == code))
        if exists.scalar_one_or_none() is None:
            break
    else:
        raise HTTPException(status_code=503, detail="Impossible de générer un code.")

    db.add(PairCode(code=code, user_id=user.id,
                    expires_at=now + timedelta(minutes=5)))
    await db.commit()

    if settings.ALLOWED_ORIGINS.strip() and "*" not in settings.ALLOWED_ORIGINS:
        server_url = settings.ALLOWED_ORIGINS.split(",")[0].strip().rstrip("/")
    else:
        # Fallback dynamique sur l'URL réelle de la requête pour garantir une URL QR valide
        server_url = str(request.base_url).rstrip("/")

    return {
        "code": code,
        "expires_in": 300,
        "qr_data": f"{server_url} {code}",
    }


@router.get("/stream-token")
async def get_stream_token(user: User = Depends(get_current_user)):
    """
    Retourne un token de courte duree (15min) uniquement pour le streaming audio.
    Utilise dans l'URL ?token= pour les requetes <audio> qui ne peuvent pas
    envoyer de header Authorization.
    Separe du access token principal pour limiter l'exposition.
    """
    import datetime as dt
    token = jwt.encode(
        {
            "sub": str(user.id),
            "type": "stream",
            "exp": dt.datetime.utcnow() + dt.timedelta(minutes=15),
            "ver": int(user.token_version or 0),
        },
        settings.SECRET_KEY,
        algorithm="HS256",
    )
    return {"stream_token": token, "expires_in": 900}


@router.get("/pair")
async def pair_with_code(code: str, db: AsyncSession = Depends(get_db)):
    from ..database import PairCode

    now = datetime.utcnow()
    result = await db.execute(select(PairCode).where(PairCode.code == code))
    entry = result.scalar_one_or_none()
    if entry is None:
        raise HTTPException(status_code=400, detail="Code invalide")
    if now > entry.expires_at:
        await db.delete(entry)
        await db.commit()
        raise HTTPException(status_code=400, detail="Code expire")
    user = await db.get(User, entry.user_id)
    if not user or not user.is_active:
        await db.delete(entry)
        await db.commit()
        raise HTTPException(status_code=400, detail="Utilisateur introuvable")
    await db.delete(entry)   # usage unique
    await db.commit()
    return {
        "accesstoken":  create_token(user.id, "access", user.token_version),
        "refreshtoken": create_token(user.id, "refresh", user.token_version),
        "user": {"id": user.id, "username": user.username, "role": user.role, "can_download": user.can_download},
    }


# ── TV Pairing (code 6 chiffres, usage unique, stocké en DB) ──────────────────
#
# ⚠️  Le dict en mémoire ne fonctionne PAS avec --workers > 1 (uvicorn multi-process).
#     Les codes sont donc stockés en PostgreSQL, partagé entre tous les workers.
#
# Flux :
#   1. TV (non auth)  → POST /auth/tv/code    → génère et stocke un code en DB
#   2. TV             → GET  /auth/tv/poll    → poll toutes les ~2.5s
#   3. Mobile (auth)  → POST /auth/tv/confirm → marque le code "approved" en DB
#   4. TV             → poll retourne les tokens → connectée
#
# Sécurité :
#   • Code généré via secrets (CSPRNG), usage unique
#   • Expire après 5 minutes (nettoyage automatique à chaque POST)
#   • Rate-limiting 5 codes/min/IP, partagé entre workers (table rate_limit_hits)

async def _check_tv_rate(db: AsyncSession, ip: str) -> None:
    """5 générations de code max par minute et par IP (tous workers)."""
    await enforce_rate_limit(
        db,
        f"tv-code:{ip}",
        5,
        60,
        detail="Trop de demandes de code. Attendez 60s.",
    )


class TvConfirmRequest(BaseModel):
    code: str


@router.post("/tv/code")
async def create_tv_pair_code(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    [TV — sans auth] Génère un code à 6 chiffres stocké en DB.
    Nettoie les codes expirés à chaque appel.
    """
    from ..database import TvPairCode

    client_ip = _get_client_ip(request)
    await _check_tv_rate(db, client_ip)

    now = datetime.utcnow()

    # Nettoyer les codes expirés
    expired = await db.execute(
        select(TvPairCode).where(TvPairCode.expires_at < now)
    )
    for old in expired.scalars().all():
        await db.delete(old)

    # Générer un code unique
    for _ in range(20):
        code = f"{secrets.randbelow(1_000_000):06d}"
        existing = await db.execute(
            select(TvPairCode).where(TvPairCode.code == code)
        )
        if existing.scalar_one_or_none() is None:
            break
    else:
        raise HTTPException(status_code=503, detail="Impossible de générer un code unique.")

    entry = TvPairCode(
        code=code,
        status="pending",
        user_id=None,
        client_ip=client_ip,
        expires_at=now + timedelta(minutes=5),
    )
    db.add(entry)
    await db.commit()

    return {"code": code, "expires_in": 300}


@router.get("/tv/poll")
async def poll_tv_pair(code: str, db: AsyncSession = Depends(get_db)):
    """
    [TV — sans auth] Poll l'état du code.
    Retourne {status: "pending"} ou {status: "approved", accesstoken, ...}
    """
    from ..database import TvPairCode

    now = datetime.utcnow()
    result = await db.execute(
        select(TvPairCode).where(TvPairCode.code == code)
    )
    entry = result.scalar_one_or_none()

    if entry is None:
        raise HTTPException(status_code=410, detail="Code invalide ou expiré.")

    if now > entry.expires_at:
        await db.delete(entry)
        await db.commit()
        raise HTTPException(status_code=410, detail="Code expiré. Générez-en un nouveau.")

    if entry.status == "approved":
        user_id = entry.user_id
        await db.delete(entry)   # usage unique
        await db.commit()
        user = await db.get(User, user_id)
        if not user or not user.is_active:
            raise HTTPException(status_code=400, detail="Utilisateur introuvable.")
        return {
            "status":       "approved",
            "accesstoken":  create_token(user.id, "access", user.token_version),
            "refreshtoken": create_token(user.id, "refresh", user.token_version),
            "user": {
                "id":           user.id,
                "username":     user.username,
                "role":         user.role,
                "can_download": user.can_download,
            },
        }

    return {"status": "pending"}


@router.post("/tv/confirm")
async def confirm_tv_pair(
    req: TvConfirmRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    [Mobile — auth requise] Valide un code TV depuis le mobile connecté.
    """
    from ..database import TvPairCode

    code = req.code.strip().replace(" ", "")   # accepte "482 619" ou "482619"
    now  = datetime.utcnow()

    result = await db.execute(
        select(TvPairCode).where(TvPairCode.code == code)
    )
    entry = result.scalar_one_or_none()

    if entry is None:
        raise HTTPException(status_code=404, detail="Code introuvable. Vérifiez le code affiché sur la TV.")
    if now > entry.expires_at:
        await db.delete(entry)
        await db.commit()
        raise HTTPException(status_code=410, detail="Code expiré. La TV doit en générer un nouveau.")
    if entry.status == "approved":
        raise HTTPException(status_code=409, detail="Ce code a déjà été utilisé.")

    entry.status  = "approved"
    entry.user_id = user.id
    await db.commit()

    return {
        "message":  f"TV connectée avec le compte '{user.username}' ✓",
        "username": user.username,
    }

