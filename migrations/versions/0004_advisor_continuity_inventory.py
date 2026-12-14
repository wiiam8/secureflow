"""AI advisories, business-continuity profile, technology inventory, upload scans

Revision ID: 0004
Revises: 0003
"""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("projects") as b:
        b.add_column(sa.Column("criticality", sa.Integer(), nullable=False, server_default="2"))
        b.add_column(sa.Column("rto_hours", sa.Integer(), nullable=False, server_default="24"))
        b.add_column(sa.Column("rpo_hours", sa.Integer(), nullable=False, server_default="4"))
        b.add_column(sa.Column("business_owner", sa.String(120), nullable=False, server_default=""))
        b.add_column(sa.Column("bcp_reviewed_at", sa.Date(), nullable=True))
    with op.batch_alter_table("pipeline_runs") as b:
        b.add_column(sa.Column("inventory", sa.JSON(), nullable=False, server_default="{}"))
    with op.batch_alter_table("web_scan_jobs") as b:
        b.add_column(sa.Column("source", sa.String(10), nullable=False, server_default="git"))
        b.add_column(sa.Column("archive_name", sa.String(200), nullable=False, server_default=""))
    op.create_table(
        "advisories",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("run_id", sa.Integer(), sa.ForeignKey("pipeline_runs.id"), nullable=False),
        sa.Column("provider", sa.String(40), nullable=False, server_default="expert-system"),
        sa.Column("model", sa.String(80), nullable=False, server_default=""),
        sa.Column("content", sa.JSON(), nullable=False),
        sa.Column("error", sa.String(300), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_advisories_run_id", "advisories", ["run_id"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_advisories_run_id", "advisories")
    op.drop_table("advisories")
    with op.batch_alter_table("web_scan_jobs") as b:
        b.drop_column("archive_name")
        b.drop_column("source")
    with op.batch_alter_table("pipeline_runs") as b:
        b.drop_column("inventory")
    with op.batch_alter_table("projects") as b:
        for c in ("bcp_reviewed_at", "business_owner", "rpo_hours", "rto_hours", "criticality"):
            b.drop_column(c)
