"""scan report metadata + finding remediation

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-03 04:40:00
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("scan_reports", schema=None) as b:
        b.add_column(sa.Column("meta", sa.JSON(), nullable=False, server_default="{}"))
    with op.batch_alter_table("findings", schema=None) as b:
        b.add_column(sa.Column("remediation", sa.Text(), nullable=False, server_default=""))


def downgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as b:
        b.drop_column("remediation")
    with op.batch_alter_table("scan_reports", schema=None) as b:
        b.drop_column("meta")
