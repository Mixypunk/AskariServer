from fastapi import APIRouter, HTTPException, Depends, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession
from ..database import get_db, User
from ..config import settings
from .auth import get_current_user
import asyncio
import logging
import os
import httpx

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/downloader", tags=["Downloader"])

def download_track_sync(track_id: str, download_folder: str, arl: str, format: str):
    try:
        try:
            from deemix.api.deezer import Deezer
        except ImportError:
            try:
                from deemix.plugins.deezer import Deezer
            except ImportError:
                from deezer import Deezer
            
        try:
            from deemix.itemgen import generateItem
        except ImportError:
            import deemix
            generateItem = deemix.generateDownloadObject

        from deemix.downloader import Downloader
        import deemix.settings as settings
        
        dz = Deezer()
        if arl:
            dz.login_via_arl(arl)
        else:
            raise Exception("Aucun jeton ARL (DEEZER_ARL) configuré.")
            
        deemix_settings = getattr(settings, "DEFAULTS", {}).copy()
        if not deemix_settings:
            # Fallback for older versions
            deemix_settings = settings.load() if hasattr(settings, "load") else {}
            
        # S'assurer que le dossier de téléchargement existe
        deemix_settings['downloadLocation'] = download_folder
        os.makedirs(download_folder, exist_ok=True)
        
        link = f"https://www.deezer.com/track/{track_id}"
        
        # Map Format -> Bitrate: 9=FLAC, 3=320, 1=128
        b_map = {"FLAC": 9, "MP3_320": 3, "MP3_128": 1}
        bitrate = b_map.get(format, 1)
        
        def get_all_files():
            res = set()
            for root, _, files in os.walk(download_folder):
                for f in files:
                    res.add(os.path.join(root, f))
            return res

        before_files = get_all_files()
        
        item = generateItem(dz, link, bitrate)
        dl = Downloader(dz, item, deemix_settings)
        dl.start()
        
        after_files = get_all_files()
        new_files = after_files - before_files
        
        if not new_files:
            logger.warning(f"Aucun fichier créé (silencieux) en {format} pour {track_id}. Repli MP3_128...")
            item_fallback = generateItem(dz, link, 1)
            dl_fallback = Downloader(dz, item_fallback, deemix_settings)
            dl_fallback.start()
            
            final_files = get_all_files() - before_files
            if not final_files:
                raise Exception("Le téléchargement a échoué (Vérifiez la validité de l'ARL gratuit/premium).")
            else:
                logger.info(f"Téléchargement du morceau {track_id} réussi en MP3_128 (repli).")
        else:
            logger.info(f"Téléchargement du morceau {track_id} réussi en {format}.")
            
    except Exception as e:
        logger.error(f"Erreur globale downloader (track {track_id}): {e}")
        raise

@router.post("/deezer/{track_id}")
async def download_deezer_track(
    track_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user)
):
    if not settings.DEEZER_ARL:
        raise HTTPException(status_code=500, detail="DEEZER_ARL non configuré sur le serveur.")

    # L'identifiant est inséré dans une URL Deezer : uniquement des chiffres.
    track_id = track_id.strip()
    if not track_id.isdigit() or len(track_id) > 20:
        raise HTTPException(status_code=400, detail="Identifiant Deezer invalide.")

    # Vérification des droits : seuls les admins et les users avec can_download=True peuvent télécharger
    if not getattr(user, "can_download", False) and getattr(user, "role", "") != "admin":
        raise HTTPException(status_code=403, detail="Vous n'avez pas l'autorisation de télécharger via Deezer.")
        
    download_folder = settings.music_dirs_list[0] if settings.music_dirs_list else "/music"
    
    # 1. Obtenir l'ID max actuel pour identifier la nouveauté
    from sqlalchemy import func, select
    from ..database import Song
    max_id_result = await db.execute(select(func.max(Song.id)))
    max_id = max_id_result.scalar() or 0

    # 2. Téléchargement bloquant (mais dans un thread pour ne pas bloquer l'Event Loop)
    try:
        await asyncio.to_thread(
            download_track_sync,
            track_id,
            download_folder,
            settings.DEEZER_ARL,
            settings.DEEMIX_FORMAT
        )
    except Exception as e:
        # Le message de deemix peut contenir l'URL interne / le jeton ARL :
        # on journalise le détail mais on ne le renvoie jamais au client.
        logger.error(f"Téléchargement Deezer {track_id} échoué: {e}")
        raise HTTPException(
            status_code=500,
            detail="Le téléchargement Deezer a échoué. Consultez les logs du serveur.",
        )
    
    # 3. Lancer un scan incrémental pour ajouter le fichier à la BDD
    from ..scanner import scanner
    await scanner.scan_all(incremental=True)
    
    # 4. Retrouver le morceau qui vient d'être ajouté
    new_song_result = await db.execute(select(Song).where(Song.id > max_id).order_by(Song.id.desc()))
    new_songs = new_song_result.scalars().all()
    
    if not new_songs:
        # Fallback au cas où le scan a raté ou le fichier existait déjà
        # On renvoie juste un message de succès sans hash
        return {"message": "Téléchargement terminé, mais morceau non identifié.", "hash": None}
        
    # Le premier de la liste est notre morceau
    song_hash = new_songs[0].hash
    
    return {
        "message": f"Téléchargement du morceau {track_id} terminé.", 
        "folder": download_folder,
        "hash": song_hash
    }

@router.get("/deezer/search")
async def search_deezer(
    q: str,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """
    Search tracks on Deezer.
    Matches the user's query against track titles, artists, and albums.
    """
    q = (q or "").strip()
    if not q:
        return {"data": []}
    if len(q) > 200:
        raise HTTPException(status_code=400, detail="Recherche trop longue.")
    limit = max(1, min(limit, 100))
    
    # 1. Fetch local songs that match the query
    from sqlalchemy import select, or_
    from sqlalchemy.orm import selectinload
    from ..database import Song, Artist
    
    local_songs_query = select(Song).join(Artist, isouter=True).options(selectinload(Song.artist)).where(
        or_(
            Song.title.ilike(f"%{q}%"),
            Artist.name.ilike(f"%{q}%")
        )
    )
    result = await db.execute(local_songs_query)
    local_songs = result.scalars().all()
    
    def is_already_local(deezer_track):
        dt = deezer_track.get("title", "").lower().strip()
        da = deezer_track.get("artist", {}).get("name", "").lower().strip()
        
        for s in local_songs:
            lt = s.title.lower().strip() if s.title else ""
            la = s.artist.name.lower().strip() if s.artist and s.artist.name else ""
            # Correspondance souple sur le titre et l'artiste
            if (dt in lt or lt in dt) and (da in la or la in da):
                return True
        return False
    
    async with httpx.AsyncClient(timeout=10) as client:
        try:
            response = await client.get(
                "https://api.deezer.com/search",
                params={"q": q, "limit": limit},
            )
            response.raise_for_status()
            data = response.json()
            
            # 2. Filtrer les résultats
            if "data" in data:
                filtered_data = [t for t in data["data"] if not is_already_local(t)]
                data["data"] = filtered_data
                
            return data
        except Exception as e:
            logger.error(f"Erreur lors de la recherche Deezer avec '{q}': {e}")
            raise HTTPException(status_code=500, detail="Erreur lors de la recherche sur Deezer")
