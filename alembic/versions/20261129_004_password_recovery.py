"""password recovery — token_version + codes de réinitialisation

Revision ID: 004_password_recovery
Revises: 003_require_email
Create Date: 2026-11-29

Ajoute :
  • users.token_version : invalide tous les JWT d'un utilisateur d'un coup
    (déconnexion, réinitialisation de mot de passe) ;
  • password_reset_codes : codes à 6 chiffres hachés, usage unique.

La migration est **idempotente** : elle ne casse rien si `init_db` a déjà
créé la colonne ou la table au démarrage du serveur. Aucune donnée n'est
supprimée ; `token_version` est initialisée à 0 pour les comptes existants.
"""
from alembic import op
import sqlalchemy as sa

revision = '004_password_recovery'
down_revision = '003_require_email'
branch_labels = None
depends_on = None


def _column_names(bind, table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(bind).get_columns(table)}


def _index_names(bind, table: str) -> set[str]:
    return {i["name"] for i in sa.inspect(bind).get_indexes(table)}


def upgrade() -> None:
    bind = op.get_bind()

    # 1. users.token_version (idempotent)
    if "token_version" not in _column_names(bind, "users"):
        op.add_column(
            'users',
            sa.Column('token_version', sa.Integer(), nullable=False,
                      server_default=sa.text('0')),
        )

    # 2. Table des codes (idempotent)
    if "password_reset_codes" not in set(sa.inspect(bind).get_table_names()):
        op.create_table(
            'password_reset_codes',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('user_id', sa.Integer(),
                      sa.ForeignKey('users.id', ondelete='CASCADE'),
                      nullable=False),
            sa.Column('code_hash', sa.String(64), nullable=False),
            sa.Column('attempts', sa.Integer(), nullable=False,
                      server_default=sa.text('0')),
            sa.Column('used_at', sa.DateTime(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=False,
                      server_default=sa.text('CURRENT_TIMESTAMP')),
            sa.Column('expires_at', sa.DateTime(), nullable=False),
            sa.Column('requested_ip', sa.String(64), nullable=True),
        )

    # 3. Index (créés seulement s'ils manquent)
    existing = _index_names(bind, "password_reset_codes")
    for name, cols in (
        ('ix_password_reset_codes_id', ['id']),
        ('ix_password_reset_codes_user_id', ['user_id']),
        ('ix_password_reset_codes_created_at', ['created_at']),
    ):
        if name not in existing:
            op.create_index(name, 'password_reset_codes', cols)


def downgrade() -> None:
    bind = op.get_bind()

    if "password_reset_codes" in set(sa.inspect(bind).get_table_names()):
        existing = _index_names(bind, "password_reset_codes")
        for name in (
            'ix_password_reset_codes_created_at',
            'ix_password_reset_codes_user_id',
            'ix_password_reset_codes_id',
        ):
            if name in existing:
                op.drop_index(name, table_name='password_reset_codes')
        op.drop_table('password_reset_codes')

    if "token_version" in _column_names(bind, "users"):
        op.drop_column('users', 'token_version')
