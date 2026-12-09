"""add server default to user role

Revision ID: f2efe12a33df
Revises: 0a06287af448
Create Date: 2026-12-09 08:52:09.272798

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f2efe12a33df'
down_revision: Union[str, Sequence[str], None] = '0a06287af448'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.alter_column(
        "users",
        "role",
        existing_type=sa.VARCHAR(length=20),
        server_default=sa.text("'user'::character varying"),
        existing_nullable=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.alter_column(
        "users",
        "role",
        existing_type=sa.VARCHAR(length=20),
        server_default=None,
        existing_nullable=False,
    )

