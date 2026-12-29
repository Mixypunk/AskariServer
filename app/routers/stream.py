import asyncio
import os
import re
import logging
import unicodedata
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update

from ..background import spawn
from ..database import get_db, Song, PlayHistory, User, AsyncSessionLocal
from ..play_tracking import play_dedupe_window
from ..rate_limit import advisory_lock
from sqlalchemy.orm import selectinload
from ..routers.auth import get_stream_user
from ..config import settings

router = APIRouter()
# Certaines routes doivent rester accessibles à la racine (compatibilité apps
# mobiles/TV/PC : `/download/{hash}` et `/waveform/{hash}`). On les isole dans
# un routeur dédié : inclure tout `router` sans préfixe exposerait aussi
# `/{song_id}`, qui capturerait `/admin`, `/index.html` et toute autre route
# d'un seul segment avant qu'elles ne soient déclarées.
root_router = APIRouter()
logger = logging.getLogger(__name__)

QUALITY_PRESETS = {
    "low":      {"codec": "libmp3lame", "bitrate": "128k", "ext": "mp3"},
    "medium":   {"codec": "libmp3lame", "bitrate": "192k", "ext": "mp3"},
    "high":     {"codec": "libmp3lame", "bitrate": "320k", "ext": "mp3"},
    "lossless": None,
}

def _is_play_start(request: Request) -> bool:
    """Vrai uniquement pour une lecture explicitement démarrée (PLAY-01).

    Le client ajoute `?play=1` au chargement initial d'une piste réellement
    lancée par l'utilisateur ; la restauration de file, le préchargement et
    les requêtes `Range` de seek ne l'envoient pas (ou commencent au milieu du
    fichier). Le comptage WebSocket (`scrobble` à 50 %) reste une seconde voie.
    """
    if request.query_params.get("play") != "1":
        return False
    range_header = request.headers.get("range")
    if not range_header:
        return True
    match = re.match(r"\s*bytes\s*=\s*(\d+)\s*-", range_header)
    return bool(match) and int(match.group(1)) == 0


def _validate_filepath(filepath: str) -> None:
    """
    Protection contre le path traversal.
    Verifie que le fichier demande est bien dans un des dossiers musique autorises.
    Leve HTTPException 403 sinon.
    """
    try:
        resolved = Path(filepath).resolve()
        allowed = False
        for music_dir in settings.music_dirs_list:
            try:
                resolved.relative_to(Path(music_dir).resolve())
                allowed = True
                break
            except ValueError:
                continue
        if not allowed:
            logger.warning(f"Path traversal bloque : {filepath}")
            raise HTTPException(status_code=403, detail="Acces refuse")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=403, detail="Chemin invalide")


@router.get("/{song_id}")
async def stream_song(
    song_id: int,
    request: Request,
    quality: str = "lossless",
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_stream_user),
):
    song = await db.get(Song, song_id)
    if not song:
        raise HTTPException(status_code=404, detail="Titre introuvable")
    _validate_filepath(song.filepath)
    if not os.path.exists(song.filepath):
        raise HTTPException(status_code=404, detail="Fichier audio introuvable")

    if _is_play_start(request):
        spawn(_record_play(song.id, user.id, song.duration), name="record-play")
    preset = QUALITY_PRESETS.get(quality, None)
    if preset is None or not settings.TRANSCODING_ENABLED:
        return await _stream_file(request, song.filepath)
    return await _stream_transcoded(request, song, preset)


@router.get("/file/{song_hash}/legacy")
async def stream_by_hash(
    song_hash: str,
    request: Request,
    bitrate: str = "0",
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_stream_user),
):
    result = await db.execute(select(Song).where(Song.hash == song_hash))
    song = result.scalar_one_or_none()
    if not song:
        raise HTTPException(status_code=404, detail="Titre introuvable")

    _validate_filepath(song.filepath)
    if not os.path.exists(song.filepath):
        raise HTTPException(status_code=404, detail="Fichier audio introuvable")

    if _is_play_start(request):
        spawn(_record_play(song.id, user.id, song.duration), name="record-play")

    br = int(bitrate) if bitrate.isdigit() else 0
    if br == 0 or not settings.TRANSCODING_ENABLED:
        return await _stream_file(request, song.filepath)
    quality = "low" if br <= 128 else "medium" if br <= 192 else "high"
    return await _stream_transcoded(request, song, QUALITY_PRESETS[quality])


async def _stream_file(request: Request, filepath: str) -> Response:
    file_size = os.path.getsize(filepath)
    content_type = _mime_for(filepath)
    range_header = request.headers.get("range")

    if range_header:
        range_val = range_header.replace("bytes=", "").split(",")[0].strip()
        parts = range_val.split("-")
        try:
            if parts[0] == "" and len(parts) > 1 and parts[1]:
                # Suffix range : `bytes=-500` = 500 derniers octets.
                suffix = int(parts[1])
                start = max(file_size - suffix, 0)
                end = file_size - 1
            else:
                start = int(parts[0]) if parts[0] else 0
                end = int(parts[1]) if len(parts) > 1 and parts[1] else file_size - 1
        except (ValueError, IndexError):
            # Range malformé → 416 plutôt qu'une 500.
            return Response(
                status_code=416,
                headers={"Content-Range": f"bytes */{file_size}"},
            )
        end = min(end, file_size - 1)
        if start < 0 or start > end:
            return Response(
                status_code=416,
                headers={"Content-Range": f"bytes */{file_size}"},
            )
        length = end - start + 1

        def iterfile():
            with open(filepath, "rb") as f:
                f.seek(start)
                remaining = length
                while remaining > 0:
                    data = f.read(min(65536, remaining))
                    if not data:
                        break
                    remaining -= len(data)
                    yield data

        return StreamingResponse(
            iterfile(),
            status_code=206,
            media_type=content_type,
            headers={
                "Content-Range": f"bytes {start}-{end}/{file_size}",
                "Accept-Ranges": "bytes",
                "Content-Length": str(length),
                # Réponse authentifiée (jeton dans l'URL) : jamais de cache
                # partagé, sous peine de fuite du média entre utilisateurs.
                "Cache-Control": "private, max-age=3600",
            },
        )
    else:
        def iterfile():
            with open(filepath, "rb") as f:
                while chunk := f.read(65536):
                    yield chunk

        return StreamingResponse(
            iterfile(),
            media_type=content_type,
            headers={
                "Accept-Ranges": "bytes",
                "Content-Length": str(file_size),
                "Cache-Control": "private, max-age=3600",
            },
        )


async def _stream_transcoded(request: Request, song: Song, preset: dict) -> StreamingResponse:
    """Transcode à la volée, avec un vrai support des requêtes `Range`.

    Le débit étant constant (mp3 CBR), la taille totale est estimée à partir
    de la durée : c'est suffisant pour que le navigateur puisse seeker, et le
    ffmpeg est relancé avec `-ss` pour démarrer au bon endroit. On renvoie
    donc un vrai `206 Partial Content` au lieu d'annoncer `Accept-Ranges`
    sans jamais l'honorer.
    """
    bitrate_bps = int(str(preset["bitrate"]).rstrip("kK")) * 1000
    bytes_per_sec = bitrate_bps / 8
    duration = float(song.duration or 0)
    total = int(duration * bytes_per_sec) if duration > 0 else 0

    start, end, partial = 0, None, False
    range_header = request.headers.get("range")
    if range_header and total > 0 and "bytes=" in range_header:
        raw = range_header.replace("bytes=", "").split(",")[0].strip()
        first, _, last = raw.partition("-")
        try:
            if first == "" and last:
                start = max(total - int(last), 0)
            else:
                start = int(first or 0)
            if last:
                end = min(int(last), total - 1)
            if start >= total:
                return Response(
                    status_code=416,
                    headers={"Content-Range": f"bytes */{total}"},
                )
            if end is None:
                end = total - 1
            if end < start:
                return Response(
                    status_code=416,
                    headers={"Content-Range": f"bytes */{total}"},
                )
            partial = True
        except (ValueError, IndexError):
            return Response(
                status_code=416,
                headers={"Content-Range": f"bytes */{total}"},
            )

    cmd = [
        settings.FFMPEG_PATH, "-i", song.filepath,
        "-vn", "-acodec", preset["codec"],
        "-ab", preset["bitrate"], "-f", preset["ext"],
        "-loglevel", "error", "pipe:1",
    ]
    seek_seconds = start / bytes_per_sec if start and bytes_per_sec else 0
    if seek_seconds > 0:
        # `-ss` avant `-i` = seek rapide sur l'entrée.
        cmd = [settings.FFMPEG_PATH, "-ss", f"{seek_seconds:.3f}"] + cmd[1:]

    max_bytes = (end - start + 1) if partial else None

    async def stream_ffmpeg():
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            remaining = max_bytes
            while True:
                size = 65536 if remaining is None else min(65536, remaining)
                if size <= 0:
                    break
                chunk = await proc.stdout.read(size)
                if not chunk:
                    break
                yield chunk
                if remaining is not None:
                    remaining -= len(chunk)
        finally:
            try:
                proc.kill()
            except Exception:
                pass
            await proc.wait()

    headers = {
        "Cache-Control": "no-cache",
        "X-Transcoded": "true",
    }
    if total > 0:
        headers["Accept-Ranges"] = "bytes"
    media_type = _TRANSCODE_MIME.get(preset["ext"], "audio/mpeg")
    if partial:
        headers["Content-Range"] = f"bytes {start}-{end}/{total}"
        # Content-Length estimé (MP3 CBR) : indispensable à la progression et
        # au seek sur les navigateurs qui n'estiment pas la durée d'un flux
        # chunked (PLAY-05).
        headers["Content-Length"] = str(end - start + 1)
        return StreamingResponse(
            stream_ffmpeg(),
            status_code=206,
            media_type=media_type,
            headers=headers,
        )
    if total > 0:
        headers["Content-Length"] = str(total)
    return StreamingResponse(
        stream_ffmpeg(),
        media_type=media_type,
        headers=headers,
    )


async def _record_play(song_id: int, user_id: int, duration=None) -> bool:
    """Enregistre la lecture (au plus une fois par fenêtre) et scrobble.

    Retourne True si une nouvelle écoute a réellement été enregistrée.
    """
    try:
        async with AsyncSessionLocal() as db:
            # Sérialise les vérifications concurrentes (2 workers, plusieurs
            # requêtes de démarrage) : impossible de compter deux fois.
            await advisory_lock(db, f"play:{user_id}:{song_id}")
            window = play_dedupe_window(duration)
            cutoff = datetime.utcnow() - timedelta(seconds=window)
            already = (await db.execute(
                select(PlayHistory.id).where(
                    PlayHistory.song_id == song_id,
                    PlayHistory.user_id == user_id,
                    PlayHistory.played_at >= cutoff,
                ).limit(1)
            )).scalar_one_or_none()
            if already is not None:
                return False

            db.add(PlayHistory(song_id=song_id, user_id=user_id))
            await db.execute(
                update(Song)
                .where(Song.id == song_id)
                .values(play_count=Song.play_count + 1,
                        last_played=datetime.utcnow())
            )
            await db.commit()
        # Scrobble Last.fm uniquement pour une écoute réellement enregistrée
        if settings.lastfm_enabled:
            spawn(_scrobble(song_id), name="scrobble-lastfm")
        return True
    except Exception as e:
        logger.debug(f"Erreur historique: {e}")
        return False


async def _scrobble(song_id: int):
    """Scrobble sur Last.fm"""
    try:
        from ..routers.extras import scrobble_track
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Song)
                .options(selectinload(Song.artist), selectinload(Song.album))
                .where(Song.id == song_id))
            song = result.scalar_one_or_none()
            if song:
                await scrobble_track(song)
    except Exception as e:
        logger.debug(f"Scrobble error: {e}")


def _mime_for(filepath: str) -> str:
    ext = os.path.splitext(filepath)[1].lower()
    return {
        ".mp3":  "audio/mpeg",
        ".flac": "audio/flac",
        ".wav":  "audio/wav",
        ".aiff": "audio/aiff",
        ".aif":  "audio/aiff",
        ".m4a":  "audio/mp4",
        ".aac":  "audio/aac",
        ".ogg":  "audio/ogg",
        ".opus": "audio/opus",
    }.get(ext, "audio/mpeg")


# Type MIME normalisé des sorties transcodées (API-01 : `audio/mp3` invalide).
_TRANSCODE_MIME = {
    "mp3": "audio/mpeg",
    "ogg": "audio/ogg",
    "opus": "audio/opus",
}


def _content_disposition(filename: str) -> str:
    """Construit un Content-Disposition sûr pour tout type de titre.

    Les en-têtes HTTP n'acceptent que du latin-1 : un titre contenant des
    caractères hors latin-1 (cyrillique, CJK, emoji, apostrophe typographique,
    œ, …) faisait lever ``UnicodeEncodeError`` à Starlette et donc échouer
    tout le téléchargement. On fournit :
      • un ``filename=`` ASCII pur (translittéré, sans caractère interdit) ;
      • un ``filename*=UTF-8''…`` RFC 5987 avec le vrai nom.
    """
    ascii_map = str.maketrans({
        "œ": "oe", "Œ": "OE", "æ": "ae", "Æ": "AE", "ß": "ss",
        "ø": "o", "Ø": "O", "ł": "l", "Ł": "L", "đ": "d", "Đ": "D",
        "ð": "d", "Ð": "D", "þ": "th", "Þ": "Th",
    })

    def _to_ascii(value: str) -> str:
        normalized = unicodedata.normalize("NFKD", value.translate(ascii_map))
        value = normalized.encode("ascii", "ignore").decode("ascii")
        return "".join(
            ch if (ch.isalnum() or ch in " ._-()[]") else "_"
            for ch in value
        ).strip()

    stem, dot, ext = filename.rpartition(".")
    if not dot:
        stem, ext = filename, ""

    ascii_stem = _to_ascii(stem)
    if not any(ch.isalnum() for ch in ascii_stem):
        ascii_stem = "track"
    ascii_ext = "".join(ch for ch in _to_ascii(ext) if ch.isalnum()).lower()
    ascii_name = f"{ascii_stem}.{ascii_ext}" if ascii_ext else ascii_stem

    return (
        f'attachment; filename="{ascii_name}"; '
        f"filename*=UTF-8''{quote(filename, safe='')}"
    )


@router.get("/download/{song_hash}")
@root_router.get("/download/{song_hash}")
async def download_track(
    song_hash: str,
    db:   AsyncSession = Depends(get_db),
    user: User = Depends(get_stream_user),
):
    """Téléchargement complet du fichier audio (pour lecture offline)."""
    if not user.can_download:
        raise HTTPException(status_code=403, detail="Vous n'avez pas l'autorisation de télécharger de la musique.")
        
    from fastapi.responses import FileResponse
    from sqlalchemy.orm import selectinload
    result = await db.execute(
        select(Song)
        .options(selectinload(Song.artist))
        .where(Song.hash == song_hash)
    )
    song = result.scalar_one_or_none()
    if not song:
        raise HTTPException(404, "Titre introuvable")

    _validate_filepath(song.filepath)

    if not os.path.exists(song.filepath):
        raise HTTPException(404, "Fichier audio introuvable sur le disque")

    filename = os.path.basename(song.filepath)
    # Nom propre : "Artiste - Titre.ext" (artist déjà chargé via selectinload)
    ext = os.path.splitext(filename)[1]
    artist_name = song.artist.name if song.artist else ""
    if artist_name and song.title:
        safe_name = f"{artist_name} - {song.title}{ext}".replace("/", "_")
    else:
        safe_name = filename

    return FileResponse(
        path=song.filepath,
        media_type=_mime_for(song.filepath),
        headers={
            "Content-Disposition": _content_disposition(safe_name),
            "Cache-Control": "private, no-store",
        },
    )

@router.get("/waveform/{song_hash}")
@root_router.get("/waveform/{song_hash}")
async def get_waveform(
    song_hash: str,
    db:   AsyncSession = Depends(get_db),
    _:    User = Depends(get_stream_user),
    settings_cfg = Depends(lambda: None),
):
    """Retourne les peaks audio normalisés (100 points) pour la seekbar."""
    from fastapi.responses import JSONResponse
    import json as _json

    result = await db.execute(select(Song).where(Song.hash == song_hash))
    song = result.scalar_one_or_none()
    if not song:
        raise HTTPException(404, "Titre introuvable")

    # Chercher en cache
    from ..config import settings as cfg
    cache_path = os.path.join(cfg.CACHE_DIR, f"waveform_{song_hash}.json")
    if os.path.exists(cache_path):
        with open(cache_path) as f:
            return JSONResponse(_json.load(f))

    # Générer avec ffmpeg
    _validate_filepath(song.filepath)
    peaks = await _generate_waveform(song.filepath, cache_path)
    return JSONResponse({"peaks": peaks})


async def _generate_waveform(filepath: str, cache_path: str) -> list:
    """Génère 100 peaks normalisés via ffmpeg."""
    import asyncio, json as _json
    try:
        cmd = [
            "ffmpeg", "-i", filepath,
            "-af", "aresample=8000,asetnsamples=n=8000:p=0",
            "-ac", "1", "-f", "data", "-",
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        raw, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
        if not raw:
            return [0.0] * 100

        import struct
        samples = struct.unpack(f"{len(raw)}b", raw)
        # Découper en 100 chunks et prendre le max absolu
        n     = len(samples)
        chunk = max(1, n // 100)
        peaks = []
        for i in range(100):
            start = i * chunk
            end   = min(start + chunk, n)
            chunk_max = max(abs(s) for s in samples[start:end]) if start < n else 0
            peaks.append(round(chunk_max / 128, 3))

        # Sauvegarder en cache
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        with open(cache_path, "w") as f:
            _json.dump({"peaks": peaks}, f)

        return peaks
    except Exception as e:
        import logging; logging.getLogger(__name__).debug(f"waveform error: {e}")
        return [0.0] * 100
