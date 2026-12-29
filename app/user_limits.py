"""Plafond MAX_USERS atomique, comptes actifs uniquement (ADM-11).

Les comptes désactivés ne consomment pas de place : l'admin peut en réactiver
un ou en inviter un nouveau tant que le nombre de comptes actifs reste sous la
limite. Le verrou est un verrou consultatif PostgreSQL (partagé entre les
workers uvicorn) ou un verrou asyncio en développement/test SQLite.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import settings
from .database import User, engine
from .rate_limit import advisory_lock

_local_lock = asyncio.Lock()


@asynccontextmanager
async def user_slot_guard(db: AsyncSession):
    """Sérialise les vérifications/insertions soumises à MAX_USERS."""
    if engine.dialect.name == "postgresql":
        await advisory_lock(db, "max-users")
        yield
    else:
        async with _local_lock:
            yield


async def active_user_count(db: AsyncSession) -> int:
    return int(
        (await db.execute(
            select(func.count(User.id)).where(User.is_active == True)  # noqa: E712
        )).scalar()
        or 0
    )
