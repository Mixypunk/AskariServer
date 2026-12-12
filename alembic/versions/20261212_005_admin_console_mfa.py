"""admin console MFA — colonnes users.mfa_seed / mfa_enabled

Revision ID: 005_admin_console_mfa
Revises: 004_password_recovery
Create Date: 2026-12-12

Ajoute les colonnes nécessaires à la MFA du panneau d'administration web :
  • users.mfa_seed    : graine aléatoire (le secret TOTP est dérivé avec
                        SECRET_KEY, voir app/admin_security.py) ;
  • users.mfa_enabled : indique si l'enrôlement TOTP est terminé.

Migration purement additive et **idempotente** : `init_db()` crée déjà ces
colonnes au démarrage si elles manquent. Aucune donnée n'est supprimée.
"""
from alembic import op
import sqlalchemy as sa


revision = '005_admin_console_mfa'
down_revision = '004_password_recovery'
branch_labels = None
depends_on = None


def _column_names(bind, table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(bind).get_columns(table)}


def upgrade() -> None:
    bind = op.get_bind()
    columns = _column_names(bind, "users")

    if "mfa_seed" not in columns:
        op.add_column('users', sa.Column('mfa_seed', sa.String(64), nullable=True))

    if "mfa_enabled" not in columns:
        op.add_column(
            'users',
            sa.Column('mfa_enabled', sa.Boolean(), nullable=False,
                      server_default=sa.text('false')),
        )


def downgrade() -> None:
    bind = op.get_bind()
    columns = _column_names(bind, "users")

    if "mfa_enabled" in columns:
        op.drop_column('users', 'mfa_enabled')
    if "mfa_seed" in columns:
        op.drop_column('users', 'mfa_seed')
