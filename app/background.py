"""Suivi des tâches asyncio « fire-and-forget ».

`asyncio.create_task()` ne conserve qu'une référence faible : une tâche dont le
résultat n'est jamais stocké peut être ramassée par le GC avant la fin (scan de
la bibliothèque, scrobble Last.fm, paroles…). Toutes les tâches détachées de
l'application passent par `spawn()`, qui garde une référence forte jusqu'à leur
terminaison et journalise les exceptions au lieu de les perdre.
"""
import asyncio
import logging
from typing import Optional

logger = logging.getLogger(__name__)

_tasks: set[asyncio.Task] = set()


def spawn(coro, *, name: Optional[str] = None) -> asyncio.Task:
    """Démarre `coro` en tâche de fond et la garde référencée."""
    task = asyncio.create_task(coro, name=name)
    _tasks.add(task)

    def _on_done(finished: asyncio.Task) -> None:
        _tasks.discard(finished)
        if finished.cancelled():
            return
        error = finished.exception()
        if error is not None:
            logger.warning(
                "Tâche asyncio %s terminée en erreur : %r",
                finished.get_name(), error,
            )

    task.add_done_callback(_on_done)
    return task


async def cancel_all(timeout: float = 5.0) -> None:
    """Annule les tâches encore actives (arrêt propre du serveur)."""
    pending = [task for task in _tasks if not task.done()]
    if not pending:
        return
    for task in pending:
        task.cancel()
    try:
        await asyncio.wait_for(
            asyncio.gather(*pending, return_exceptions=True),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        logger.warning("Arrêt : %d tâche(s) de fond n'ont pas répondu", len(pending))
