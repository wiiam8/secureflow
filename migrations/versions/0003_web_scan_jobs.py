"""Add queued web repository scans."""
from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "web_scan_jobs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("requested_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("repository_url", sa.String(255), nullable=False),
        sa.Column("branch", sa.String(255), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="queued"),
        sa.Column("progress", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("message", sa.String(300), nullable=False, server_default="Waiting for a scanner worker"),
        sa.Column("error", sa.Text(), nullable=False, server_default=""),
        sa.Column("private_token_enc", sa.Text(), nullable=True),
        sa.Column("commit_sha", sa.String(64), nullable=False, server_default=""),
        sa.Column("run_id", sa.Integer(), sa.ForeignKey("pipeline_runs.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_web_scan_jobs_project_id", "web_scan_jobs", ["project_id"])
    op.create_index("ix_web_scan_jobs_requested_by", "web_scan_jobs", ["requested_by"])
    op.create_index("ix_web_scan_jobs_status_created", "web_scan_jobs", ["status", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_web_scan_jobs_status_created", table_name="web_scan_jobs")
    op.drop_index("ix_web_scan_jobs_requested_by", table_name="web_scan_jobs")
    op.drop_index("ix_web_scan_jobs_project_id", table_name="web_scan_jobs")
    op.drop_table("web_scan_jobs")
