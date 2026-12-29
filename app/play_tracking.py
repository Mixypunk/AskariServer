"""Règles partagées de comptage des écoutes (API-03).

Une écoute est enregistrée au plus une fois par fenêtre glissante pour un
couple (utilisateur, titre). La fenêtre suit la durée du titre (plafonnée à
4 minutes) afin qu'une réécoute réelle — y compris un extrait Deezer de 30 s
en repeat-one — soit bien comptée, tout en absorbant les requêtes `Range`
multiples et le scrobble WebSocket d'une même lecture.
"""
from __future__ import annotations

from .config import settings

PLAY_DEDUPE_MIN_SECONDS = 15
PLAY_DEDUPE_MAX_SECONDS = 240


def play_dedupe_window(duration) -> int:
    try:
        seconds = int(float(duration or 0))
    except (TypeError, ValueError):
        seconds = 0
    if seconds > 0:
        return max(PLAY_DEDUPE_MIN_SECONDS, min(seconds, PLAY_DEDUPE_MAX_SECONDS))
    return max(PLAY_DEDUPE_MIN_SECONDS, int(settings.PLAY_DEDUPE_SECONDS))
