"""Encrypt users.email at rest: replace it with an envelope-encrypted ciphertext and a blind index.

Existing rows are encrypted in place, which needs PII_MASTER_KEY and BLIND_INDEX_KEY. The migration
refuses to run with ephemeral keys when there is data, because those keys would be lost on exit and
the emails with them. Downgrade decrypts back to plaintext with the same keys.

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op

from app.config import Settings
from app.security.pii import PiiVault, email_context, normalize_email

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

users = sa.table(
    "users",
    sa.column("id", sa.Uuid()),
    sa.column("email", sa.String()),
    sa.column("email_ciphertext", sa.Text()),
    sa.column("email_index", sa.String()),
)


def _vault(conn) -> PiiVault:
    has_rows = conn.execute(sa.select(sa.func.count()).select_from(users)).scalar_one() > 0
    return PiiVault.from_settings(Settings(), allow_ephemeral=not has_rows)


def upgrade() -> None:
    conn = op.get_bind()
    vault = _vault(conn)  # before any schema change, so a missing key leaves the database untouched

    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("email_ciphertext", sa.Text(), nullable=True))
        batch.add_column(sa.Column("email_index", sa.String(64), nullable=True))

    for user_id, email in conn.execute(sa.select(users.c.id, users.c.email)).all():
        conn.execute(
            users.update()
            .where(users.c.id == user_id)
            .values(
                email_ciphertext=vault.encrypt(normalize_email(email), email_context(user_id)),
                email_index=vault.blind_index(email),
            )
        )

    with op.batch_alter_table("users") as batch:
        batch.alter_column("email_ciphertext", nullable=False)
        batch.alter_column("email_index", nullable=False)
        batch.create_unique_constraint("uq_users_email_index", ["email_index"])
        batch.drop_column("email")


def downgrade() -> None:
    conn = op.get_bind()
    vault = _vault(conn)

    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("email", sa.String(254), nullable=True))

    for user_id, ciphertext in conn.execute(sa.select(users.c.id, users.c.email_ciphertext)).all():
        conn.execute(
            users.update()
            .where(users.c.id == user_id)
            .values(email=vault.decrypt(ciphertext, email_context(user_id)))
        )

    with op.batch_alter_table("users") as batch:
        batch.alter_column("email", nullable=False)
        batch.create_unique_constraint("uq_users_email", ["email"])
        batch.drop_constraint("uq_users_email_index", type_="unique")
        batch.drop_column("email_index")
        batch.drop_column("email_ciphertext")
