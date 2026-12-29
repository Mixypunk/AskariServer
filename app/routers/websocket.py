"""
WebSocket — stats temps réel, paroles live, activité utilisateurs
"""
import asyncio
import logging
from datetime import datetime, timedelta
from typing import Dict, Set

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select, update

from ..config import settings
from ..database import PlayHistory, Song
from ..play_tracking import play_dedupe_window
from ..rate_limit import advisory_lock

router = APIRouter()
logger = logging.getLogger(__name__)

ACCESS_COOKIE = "askaria_access"


# ── Gestionnaire de connexions WebSocket ──────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        # user_id → set de websockets actives
        self._connections: Dict[int, Set[WebSocket]] = {}

    async def connect(self, ws: WebSocket, user_id: int):
        await ws.accept()
        if user_id not in self._connections:
            self._connections[user_id] = set()
        self._connections[user_id].add(ws)
        logger.info(f"WS connecté: user {user_id} ({len(self._connections)} users actifs)")

    def disconnect(self, ws: WebSocket, user_id: int):
        if user_id in self._connections:
            self._connections[user_id].discard(ws)
            if not self._connections[user_id]:
                del self._connections[user_id]

    async def send(self, user_id: int, data: dict):
        """Envoyer un message à toutes les connexions d'un user"""
        if user_id in self._connections:
            dead = set()
            for ws in self._connections[user_id].copy():
                try:
                    await ws.send_json(data)
                except Exception:
                    dead.add(ws)
            for ws in dead:
                self._connections[user_id].discard(ws)

    async def broadcast(self, data: dict, exclude_user: int = None):
        """Envoyer à tous les users connectés"""
        for user_id in list(self._connections.keys()):
            if user_id != exclude_user:
                await self.send(user_id, data)

    @property
    def active_users(self) -> int:
        return len(self._connections)


manager = ConnectionManager()


# ── Authentification WebSocket ────────────────────────────────────────────────
async def _ws_user_from_token(raw_token: str):
    """Valide un jeton `access` et retourne (user_id, is_admin) ou None."""
    if not raw_token:
        return None
    try:
        import jwt
        payload = jwt.decode(raw_token, settings.SECRET_KEY, algorithms=["HS256"])
        user_id = int(payload["sub"])
    except Exception:
        return None

    # Un token `stream` (15 min, destiné aux URLs audio) ne doit pas ouvrir
    # une session WebSocket persistante.
    if payload.get("type", "access") != "access":
        return None

    # Vérifier que le compte est actif et que le token n'a pas été révoqué
    # (déconnexion ou réinitialisation de mot de passe → token_version++).
    try:
        from ..database import AsyncSessionLocal, User as UserModel
        async with AsyncSessionLocal() as db:
            db_user = await db.get(UserModel, user_id)
            if not db_user or not getattr(db_user, "is_active", True):
                return None
            if int(payload.get("ver", 0)) != int(db_user.token_version or 0):
                return None
            is_admin = (db_user.role == "admin")
    except Exception as e:
        logger.warning(f"WS: impossible de vérifier le compte user {user_id}: {e}")
        return None
    return user_id, is_admin


# ── Endpoint WebSocket principal (cookie same-origin ou Bearer) ───────────────
@router.websocket("/ws")
async def websocket_cookie_endpoint(ws: WebSocket):
    """WebSocket du lecteur web : authentifié par le cookie HttpOnly.

    Aucun jeton dans l'URL (RT-01) : le navigateur envoie automatiquement le
    cookie `askaria_access` lors de la poignée de main same-origin.
    """
    raw = (ws.cookies.get(ACCESS_COOKIE) or "").strip()
    if not raw:
        authz = ws.headers.get("authorization", "")
        if authz.lower().startswith("bearer "):
            raw = authz[7:].strip()
    auth = await _ws_user_from_token(raw)
    if auth is None:
        await ws.close(code=4001, reason="Token invalide")
        return
    await _run_websocket(ws, *auth)


@router.websocket("/ws/{token}")
async def websocket_endpoint(ws: WebSocket, token: str):
    """
    WebSocket authentifié par token JWT dans l'URL (clients natifs).
    Messages entrants :
      {"type": "scrobble", "song_hash": "...", "position": 120, "duration": 240}
      {"type": "ping"}
    Messages sortants :
      {"type": "pong"}
      {"type": "scrobble_ok"}
      {"type": "scan_progress", "done": 50, "total": 200, "current": "song.mp3"}
      {"type": "lyrics_update", "song_hash": "...", "line": 3}
    """
    auth = await _ws_user_from_token(token)
    if auth is None:
        await ws.close(code=4001, reason="Token invalide")
        return
    await _run_websocket(ws, *auth)


async def _run_websocket(ws: WebSocket, user_id: int, is_admin: bool):
    await manager.connect(ws, user_id)

    try:
        # Message de bienvenue
        await ws.send_json({
            "type": "connected",
            "user_id": user_id,
            "active_users": manager.active_users,
        })

        while True:
            try:
                data = await asyncio.wait_for(ws.receive_json(), timeout=60.0)
                await _handle_message(ws, user_id, data, is_admin)
            except asyncio.TimeoutError:
                # Ping keepalive
                await ws.send_json({"type": "ping"})

    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug(f"WS error user {user_id}: {e}")
    finally:
        manager.disconnect(ws, user_id)


async def _handle_message(ws: WebSocket, user_id: int, data, is_admin: bool):
    """Traiter les messages entrants"""
    if not isinstance(data, dict):
        return
    msg_type = data.get("type", "")

    if msg_type == "ping":
        await ws.send_json({"type": "pong"})

    elif msg_type == "scrobble":
        # Enregistrer la lecture côté serveur
        await _scrobble(user_id, data)
        await ws.send_json({"type": "scrobble_ok"})

    elif msg_type == "now_playing":
        # Activité partagée uniquement depuis un compte admin (vie privée).
        if is_admin:
            await manager.broadcast({
                "type": "user_activity",
                "user_id": user_id,
                "song_hash": data.get("song_hash"),
                "song_title": data.get("title"),
            }, exclude_user=user_id)


async def _scrobble(user_id: int, data: dict):
    """Enregistrer un scrobble dans l'historique (au plus un par lecture)."""
    try:
        from ..database import AsyncSessionLocal

        song_hash = str(data.get("song_hash") or "")
        if not song_hash:
            return
        try:
            # Validation stricte : un message malformé ne doit pas être compté.
            max(0, int(data.get("position", 0)))
            max(0, int(data.get("duration", 0)))
        except (TypeError, ValueError):
            return

        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Song).where(Song.hash == song_hash))
            song = result.scalar_one_or_none()
            if not song:
                return

            # Même verrou que /stream : le démarrage et le scrobble d'un même
            # titre ne peuvent pas être enregistrés deux fois.
            await advisory_lock(db, f"play:{user_id}:{song.id}")

            # Même fenêtre que /stream : absorbe le double comptage entre le
            # démarrage (?play=1) et ce scrobble à 50 %, tout en autorisant une
            # vraie réécoute à la fin du titre (API-03).
            window = play_dedupe_window(song.duration)
            cutoff = datetime.utcnow() - timedelta(seconds=window)
            already = (await db.execute(
                select(PlayHistory.id).where(
                    PlayHistory.song_id == song.id,
                    PlayHistory.user_id == user_id,
                    PlayHistory.played_at >= cutoff,
                ).limit(1)
            )).scalar_one_or_none()
            if already is not None:
                return

            # Même incrément que `_record_play` : un scrobble isolé (sans
            # requête /stream, par exemple reprise après coupure réseau) reste
            # une écoute. Le verrou et la fenêtre ci-dessus garantissent qu'un
            # même titre n'est compté qu'une fois, quel que soit l'ordre
            # d'arrivée du stream et du scrobble.
            db.add(PlayHistory(user_id=user_id, song_id=song.id))
            await db.execute(
                update(Song)
                .where(Song.id == song.id)
                .values(
                    play_count=Song.play_count + 1,
                    last_played=datetime.utcnow()
                )
            )
            await db.commit()

    except Exception as e:
        logger.debug(f"Scrobble error: {e}")


# ── Notifier les clients du scan en cours ─────────────────────────────────────
async def broadcast_scan_progress(done: int, total: int, current: str):
    """Appelé par le scanner pour notifier tous les clients"""
    await manager.broadcast({
        "type": "scan_progress",
        "done": done,
        "total": total,
        "current": current,
        "percent": round(done / total * 100) if total > 0 else 0,
    })
