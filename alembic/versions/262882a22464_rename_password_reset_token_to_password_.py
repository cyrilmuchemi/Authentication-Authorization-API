"""rename password_reset_token to password_reset_tokens

Revision ID: 262882a22464
Revises: 366105105814
Create Date: 2026-12-10 12:03:32.083901

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "262882a22464"
down_revision: Union[str, Sequence[str], None] = "366105105814"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = inspector.get_table_names()

    if "password_reset_token" in tables and "password_reset_tokens" not in tables:
        op.rename_table("password_reset_token", "password_reset_tokens")

    if "password_reset_tokens" in sa.inspect(bind).get_table_names():
        op.alter_column(
            "password_reset_tokens",
            "created_at",
            server_default=sa.text("now()"),
            existing_nullable=False,
        )


def downgrade() -> None:
    bind = op.get_bind()
    if "password_reset_tokens" in sa.inspect(bind).get_table_names():
        op.alter_column(
            "password_reset_tokens",
            "created_at",
            server_default=None,
            existing_nullable=False,
        )
        if "password_reset_token" not in sa.inspect(bind).get_table_names():
            op.rename_table("password_reset_tokens", "password_reset_token")