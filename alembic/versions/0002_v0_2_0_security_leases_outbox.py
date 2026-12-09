"""v0.2.0 security, leases, and transactional outbox

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-10
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TYPE event_status ADD VALUE IF NOT EXISTS 'PROCESSING'")

    op.add_column(
        "endpoints",
        sa.Column("owner_id", sa.String(128), nullable=False, server_default="default"),
    )
    op.add_column("endpoints", sa.Column("inbound_secret", sa.String(128), nullable=True))
    op.add_column("endpoints", sa.Column("rate_limit_rps", sa.Integer(), nullable=True))
    op.create_index("ix_endpoints_owner_id", "endpoints", ["owner_id"])

    op.add_column(
        "webhook_events",
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "webhook_events",
        sa.Column("worker_id", sa.String(128), nullable=True),
    )
    op.create_index("ix_webhook_events_locked_until", "webhook_events", ["locked_until"])

    op.create_table(
        "stream_outbox",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "endpoint_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("endpoints.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "event_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("webhook_events.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column("envelope", postgresql.JSONB(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_stream_outbox_endpoint_id", "stream_outbox", ["endpoint_id"])
    op.create_index("ix_stream_outbox_published_at", "stream_outbox", ["published_at"])


def downgrade() -> None:
    op.drop_table("stream_outbox")
    op.drop_index("ix_webhook_events_locked_until", table_name="webhook_events")
    op.drop_column("webhook_events", "worker_id")
    op.drop_column("webhook_events", "locked_until")
    op.drop_index("ix_endpoints_owner_id", table_name="endpoints")
    op.drop_column("endpoints", "rate_limit_rps")
    op.drop_column("endpoints", "inbound_secret")
    op.drop_column("endpoints", "owner_id")
