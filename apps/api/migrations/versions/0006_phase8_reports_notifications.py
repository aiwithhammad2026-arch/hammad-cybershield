"""phase 8 reports and notifications

Revision ID: 0006_phase8_reports_notifications
Revises: 0005_phase7_findings_indexes
Create Date: 2026-12-05 00:00:00

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0006_phase8_reports_notifications"
down_revision: str | Sequence[str] | None = "0005_phase7_findings_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE reports (
          id TEXT PRIMARY KEY,
          scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
          file_name TEXT NOT NULL UNIQUE,
          snapshot TEXT NOT NULL,
          size_bytes INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        )
        """
    )
    op.execute("CREATE INDEX reports_scan_created ON reports(scan_id, created_at)")

    op.execute(
        """
        CREATE TABLE notifications (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          type TEXT NOT NULL CHECK (
            type IN ('scan_completed','scan_failed','new_findings','security')
          ),
          payload TEXT NOT NULL,
          read_at TEXT,
          created_at TEXT NOT NULL
        )
        """
    )
    op.execute("CREATE INDEX notifications_user_created ON notifications(user_id, created_at)")
    op.execute("CREATE INDEX notifications_user_read ON notifications(user_id, read_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS notifications_user_read")
    op.execute("DROP INDEX IF EXISTS notifications_user_created")
    op.execute("DROP TABLE IF EXISTS notifications")
    op.execute("DROP INDEX IF EXISTS reports_scan_created")
    op.execute("DROP TABLE IF EXISTS reports")
