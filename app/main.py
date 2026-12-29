"""
Askaria Server — Serveur de streaming musical
"""
import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, Request, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from .database import init_db, get_db
from .config import settings
from .database import User
from .background import spawn, cancel_all

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # ── Validation SECRET_KEY ──────────────────────────────────────────────
    if settings.secret_key_is_default:
        if not settings.ALLOW_INSECURE_DEV:
            logger.critical(
                "SECRET_KEY par defaut detectee ! "
                "Generez une vraie cle : openssl rand -hex 32 "
                "et ajoutez-la dans le docker-compose sous SECRET_KEY."
            )
            raise RuntimeError(
                "SECRET_KEY non configuree — arret du serveur. "
                "Ajoutez une cle generee avec : openssl rand -hex 32 "
                "(ou ALLOW_INSECURE_DEV=true pour un developpement local uniquement)."
            )
        logger.warning(
            "SECRET_KEY par defaut acceptee uniquement car ALLOW_INSECURE_DEV=true."
        )

    if not settings.admin_unlock_configured:
        logger.warning(
            "ADMIN_UNLOCK_HASH absent : le deverrouillage administrateur restera "
            "impossible (/admin renverra 404). Generez la combinaison avec : "
            "python -m app.cli hash-unlock --generate"
        )

    logger.info("Askaria Server demarrage...")
    await asyncio.to_thread(os.makedirs, settings.CACHE_DIR, exist_ok=True)
    await init_db()

    if settings.AUTO_SCAN_ON_START:
        from .scanner import scanner
        spawn(scanner.scan_all(), name="scan-demarrage")

    spawn(_pregenerate_artist_avatars(), name="avatars-artistes")
    yield
    await cancel_all()
    logger.info("Askaria Server arret propre")


app = FastAPI(
    title="Askaria Server",
    version="1.1.0",
    description="Serveur de streaming musical personnel",
    lifespan=lifespan,
    # Documentation interactive désactivée : /docs et /openapi.json exposaient
    # la liste complète des routes (dont celles d'administration), ce qui
    # annulait le 404 générique. Aucune surface d'énumération ne doit rester.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# ── Réseau : double mode explicite (SEC-10 / SEC-11) ──────────────────────────
@app.middleware("http")
async def _transport_and_headers(request: Request, call_next):
    """Exige HTTPS hors loopback sauf ALLOW_INSECURE_HTTP, pose les en-têtes."""
    from .routers.auth import _is_https, _is_loopback_host
    peer = request.client.host if request.client else ""
    is_https = _is_https(request)
    path = request.url.path
    if (
        not is_https
        and not _is_loopback_host(peer)
        and not settings.ALLOW_INSECURE_HTTP
        and path not in ("/health", "/ping")
    ):
        return JSONResponse(
            {"detail": (
                "HTTPS requis. Configurez un reverse proxy TLS, ou activez "
                "explicitement ALLOW_INSECURE_HTTP=true pour un reseau LAN isole."
            )},
            status_code=403,
        )
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), camera=(), microphone=()"
    )
    # CSP (SEC-06 / SEC-07) : tout est servi localement (QR et polices
    # auto-hébergés). `unsafe-inline` reste requis tant que les gestionnaires
    # onclick et les scripts/styles inline des pages ne sont pas externalisés.
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob: https:; "
        "media-src 'self' blob: https:; "
        "font-src 'self'; "
        "connect-src 'self' ws: wss:; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'",
    )
    if is_https:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


# ── CORS ───────────────────────────────────────────────────────────────────────
if "*" in settings.allowed_origins_list:
    # Origines ouvertes : désactivation des credentials pour interdire le vol de données cross-origin (CSRF / data theft)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
else:
    # Origines explicites : credentials autorisés pour les domaines déclarés de confiance
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# ── Protection du panneau admin ────────────────────────────────────────────────
class _AdminHiddenStaticFiles(StaticFiles):
    """Montage statique qui refuse de servir `admin.html` directement.

    Le panneau vit dans `app/static` ; sans ce garde-fou, n'importe qui
    pourrait le lire via `/static/admin.html` et découvrir les routes
    d'administration. La seule voie d'accès reste `GET /admin`, protégée par
    le cookie de console. Starlette normalise déjà `./`, `..` et les octets
    encodés avant d'appeler `get_response`, d'où le contrôle sur `path`.
    """

    async def get_response(self, path: str, scope):
        if "admin.html" in path.lower().replace("\\", "/"):
            raise HTTPException(status_code=404, detail="Not Found")
        return await super().get_response(path, scope)


# ── Routes publiques (avant les routers — pas d'auth requise) ──────────────────
@app.get("/health", tags=["System"])
async def health():
    return {"status": "ok", "version": "1.1.0", "name": "Askaria"}

@app.get("/ping", tags=["System"])
async def ping():
    return "pong"

# ── Routers ───────────────────────────────────────────────────────────────────
from .routers.auth    import router as auth_router, require_admin_console
from .routers.library import (songs_router, albums_router, artists_router,
                               search_router, playlists_router)
from .routers.extras  import (lyrics_router, stats_router, scan_router,
                               users_router, favourites_router, lastfm_router,
                               radio_router)
from .routers.stream  import router as stream_router, root_router as stream_root_router
from .routers.compat  import compat_router
from .routers.websocket import router as ws_router
from .routers.downloader import router as downloader_router
from .routers.invites import router as invites_router

app.include_router(auth_router,       prefix="/auth",   tags=["Auth"])
app.include_router(invites_router,                      tags=["Invitations"])
app.include_router(users_router,                        tags=["Users"])
app.include_router(songs_router,                        tags=["Songs"])
app.include_router(albums_router,                       tags=["Albums"])
app.include_router(artists_router,                      tags=["Artists"])
app.include_router(playlists_router,                    tags=["Playlists"])
app.include_router(search_router,                       tags=["Search"])
app.include_router(lyrics_router,                       tags=["Lyrics"])
app.include_router(stats_router,                        tags=["Stats"])
app.include_router(scan_router,                         tags=["Scan"])
app.include_router(favourites_router,                   tags=["Favourites"])
app.include_router(radio_router,                        tags=["Radio"])
app.include_router(downloader_router,                   tags=["Downloader"])
app.include_router(stream_router,    prefix="/stream",  tags=["Stream"])
# Routes download et waveform accessibles sans prefix (compatibilité app mobile).
# On n'inclut PAS tout le routeur stream à la racine : sa route `/{song_id}`
# masquerait `/admin`, `/index.html` et les futures routes d'un seul segment.
app.include_router(stream_root_router, tags=["Stream"], include_in_schema=False)
app.include_router(compat_router,                       tags=["Compat"])
app.include_router(ws_router,                           tags=["WebSocket"])
app.include_router(lastfm_router,                       tags=["LastFM"])

# ── Route compat stream sans prefix (app mobile) ──────────────────────────────
from .routers.stream import stream_by_hash as _stream_by_hash
from sqlalchemy.ext.asyncio import AsyncSession
from .routers.auth import get_stream_user

@app.get("/file/{song_hash}/legacy", tags=["Stream"])
async def stream_compat(
    song_hash: str, request: Request, bitrate: str = "0",
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_stream_user),
):
    return await _stream_by_hash(
        song_hash=song_hash, request=request,
        bitrate=bitrate, db=db, user=user)

# ── Fichiers statiques ────────────────────────────────────────────────────────
static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    app.mount(
        "/static",
        _AdminHiddenStaticFiles(directory=static_dir),
        name="static",
    )

@app.get("/admin", include_in_schema=False)
async def admin_ui(_: User = Depends(require_admin_console)):
    # Sans cookie de console valide, la route est indiscernable d'un chemin
    # inexistant : réponse 404 générique (aucun écran de connexion exposé).
    p = os.path.join(static_dir, "admin.html")
    if not os.path.exists(p):
        raise HTTPException(status_code=404, detail="Not Found")
    return FileResponse(p, headers={"Cache-Control": "no-store"})

@app.get("/invite/{code}", include_in_schema=False)
async def invite_ui(code: str):
    # Page publique de création de compte : le code est vérifié côté API,
    # puis le formulaire demande un pseudo et un mot de passe.
    p = os.path.join(static_dir, "invite.html")
    if not os.path.exists(p):
        raise HTTPException(status_code=404, detail="Not Found")
    return FileResponse(p, headers={"Cache-Control": "no-store"})


@app.get("/sw.js", include_in_schema=False)
async def service_worker():
    """Service worker servi à la racine pour contrôler tout le site (PWA-01)."""
    p = os.path.join(static_dir, "sw.js")
    if not os.path.exists(p):
        raise HTTPException(status_code=404, detail="Not Found")
    return FileResponse(
        p,
        media_type="application/javascript",
        headers={
            "Service-Worker-Allowed": "/",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
    )

@app.get("/", include_in_schema=False)
async def web_player():
    p = os.path.join(static_dir, "index.html")
    return FileResponse(p) if os.path.exists(p) else JSONResponse({"name": "Askaria", "version": "1.1.0"})

@app.get("/index.html", include_in_schema=False)
async def web_player_index():
    # Alias : certains favoris, raccourcis PWA ou proxys inverses demandent
    # encore `/index.html`. Sans cette route, `/{song_id}` (avant correctif)
    # renvoyait une erreur 422 « int_parsing » illisible.
    return await web_player()


async def _pregenerate_artist_avatars():
    """Pre-genere les avatars pour tous les artistes sans image"""
    await asyncio.sleep(8)  # Attendre que le scan demarre
    try:
        from .database import AsyncSessionLocal, Artist
        from .scanner import make_artist_hash
        from .routers.compat import _generate_artist_image
        from sqlalchemy import select

        async with AsyncSessionLocal() as db:
            result = await db.stream_scalars(select(Artist))
            count = 0
            async for artist in result:
                h = make_artist_hash(artist.name)
                path = os.path.join(settings.CACHE_DIR, f"artist_{h}.webp")
                exists = await asyncio.to_thread(os.path.exists, path)
                if not exists:
                    await _generate_artist_image(h, path)
                    await asyncio.sleep(0.05)
                    count += 1

        if count:
            logger.info(f"Avatars pre-generes : {count} artistes")
    except Exception as e:
        logger.debug(f"pregenerate avatars error: {e}")


@app.exception_handler(404)
async def not_found(request, exc):
    # Préserver le détail des HTTPException 404 (invitation expirée, compte
    # absent…) ; le message générique reste réservé aux routes inexistantes et
    # aux chemins statiques (ADM-09).
    detail = getattr(exc, "detail", None)
    if detail and detail != "Not Found":
        return JSONResponse({"detail": detail}, status_code=404)
    if request.url.path.startswith("/static"):
        return JSONResponse({"error": "Fichier non trouve"}, status_code=404)
    return JSONResponse({"error": "Non trouve"}, status_code=404)
