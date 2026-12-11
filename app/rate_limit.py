"""Limitation de débit partagée entre les workers uvicorn.

Un dictionnaire en mémoire n'est ni partagé ni cohérent quand uvicorn tourne
avec plusieurs workers (cf. Dockerfile : `--workers 2`) : un attaquant
bénéficiait de N fois la limite et les compteurs divergeaient. Les tentatives
sont donc stockées en base et protégées par un verrou consultatif PostgreSQL,
ce qui rend la limite exacte quel que soit le worker qui traite la requête.
"""
from datetime import datetime, timedelta
from typing import Optional

from fastapi import HTTPException
from sqlalchemy import and_, delete, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .database import RateLimitHit, engine

# Les lignes d'un bucket inutilisé sont supprimées au bout d'un jour.
_GLOBAL_RETENTION = timedelta(days=1)


async def advisory_lock(session: AsyncSession, key: str) -> None:
    """Verrou transactionnel PostgreSQL partagé entre workers (no-op ailleurs)."""
    if engine.dialect.name == "postgresql":
        await session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
            {"key": key},
        )


async def _lock_bucket(session: AsyncSession, bucket: str) -> None:
    """Sérialise les lectures/écritures d'un même bucket."""
    await advisory_lock(session, bucket)


async def enforce_rate_limit(
    session: AsyncSession,
    bucket: str,
    limit: int,
    window_seconds: int,
    *,
    detail: str,
    retry_after: Optional[int] = None,
) -> None:
    """Compte une tentative et lève 429 si la limite est atteinte.

    ``session.commit()`` est appelé : à n'utiliser qu'en début de requête,
    avant toute modification ORM non liée au rate limiting.
    """
    now = datetime.utcnow()
    cutoff = now - timedelta(seconds=window_seconds)

    await _lock_bucket(session, bucket)
    await session.execute(
        delete(RateLimitHit).where(
            or_(
                and_(RateLimitHit.bucket == bucket,
                     RateLimitHit.created_at < cutoff),
                RateLimitHit.created_at < now - _GLOBAL_RETENTION,
            )
        )
    )
    attempts = (await session.execute(
        select(func.count(RateLimitHit.id)).where(
            RateLimitHit.bucket == bucket,
            RateLimitHit.created_at >= cutoff,
        )
    )).scalar() or 0

    if attempts >= limit:
        await session.commit()
        raise HTTPException(
            status_code=429,
            detail=detail,
            headers={"Retry-After": str(retry_after or window_seconds)},
        )

    session.add(RateLimitHit(bucket=bucket, created_at=now))
    await session.commit()


async def reset_rate_limit(session: AsyncSession, bucket: str) -> None:
    """Oublie les tentatives d'un bucket (connexion réussie, par exemple)."""
    await session.execute(
        delete(RateLimitHit).where(RateLimitHit.bucket == bucket)
    )
    await session.commit()
