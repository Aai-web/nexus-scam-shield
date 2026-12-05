"""Add role column on users table for strict Admin-ID backend access control.

Revision ID: d4f1c9a2e801
Revises: c9e2a41b7f10
Create Date: 2026-11-26 22:12:00
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "d4f1c9a2e801"
down_revision: Union[str, None] = "c9e2a41b7f10"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column("role", sa.String(length=20), nullable=False, server_default="user")
        )


def downgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("role")
