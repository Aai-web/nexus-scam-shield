"""Enforce non-null scan_history.user_id and PostgreSQL Row-Level Security (RLS) policies.

Revision ID: c9e2a41b7f10
Revises: b21d8fa0115a
Create Date: 2026-11-26 21:40:00
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "c9e2a41b7f10"
down_revision: Union[str, None] = "b21d8fa0115a"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RLS_TABLES = (
    ("scan_history", "user_id"),
    ("family_members", "owner_user_id"),
    ("family_alerts", "sender_user_id"),
    ("push_subscriptions", "user_id"),
)


def upgrade() -> None:
    # Remove any orphan/unowned scan rows before making user_id NOT NULL
    op.execute(sa.text("DELETE FROM scan_history WHERE user_id IS NULL"))
    with op.batch_alter_table("scan_history") as batch_op:
        batch_op.alter_column("user_id", existing_type=sa.Integer(), nullable=False)

    # Enable database-enforced Row-Level Security when running on PostgreSQL
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table_name, owner_col in RLS_TABLES:
            op.execute(sa.text(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY"))
            op.execute(sa.text(f"DROP POLICY IF EXISTS {table_name}_owner_isolation ON {table_name}"))
            op.execute(
                sa.text(
                    f"""
                    CREATE POLICY {table_name}_owner_isolation ON {table_name}
                    USING ({owner_col} = NULLIF(current_setting('app.current_user_id', true), '')::integer)
                    WITH CHECK ({owner_col} = NULLIF(current_setting('app.current_user_id', true), '')::integer)
                    """
                )
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table_name, _owner_col in RLS_TABLES:
            op.execute(sa.text(f"DROP POLICY IF EXISTS {table_name}_owner_isolation ON {table_name}"))
            op.execute(sa.text(f"ALTER TABLE {table_name} DISABLE ROW LEVEL SECURITY"))

    with op.batch_alter_table("scan_history") as batch_op:
        batch_op.alter_column("user_id", existing_type=sa.Integer(), nullable=True)
