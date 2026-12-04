"""phase 6 scanner tables

Revision ID: 0004_phase6_scanner
Revises: 0003_phase5_projects
Create Date: 2026-12-02 00:00:00

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004_phase6_scanner"
down_revision: str | Sequence[str] | None = "0003_phase5_projects"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE scans (
          id TEXT PRIMARY KEY,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          path TEXT NOT NULL DEFAULT '/',
          status TEXT NOT NULL
            CHECK (status IN ('queued','running','completed','failed','cancelled')),
          progress INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
          cancel_requested INTEGER NOT NULL DEFAULT 0,
          authorized_at TEXT NOT NULL,
          error_code TEXT,
          created_at TEXT NOT NULL,
          started_at TEXT,
          heartbeat_at TEXT,
          finished_at TEXT
        )
        """
    )
    op.execute(
        "CREATE UNIQUE INDEX one_active_scan ON scans(project_id) "
        "WHERE status IN ('queued','running')"
    )
    op.execute("CREATE INDEX scans_queue ON scans(status, created_at)")

    op.execute(
        """
        CREATE TABLE scan_checks (
          scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
          check_id TEXT NOT NULL,
          outcome TEXT NOT NULL CHECK (outcome IN ('passed','failed','skipped','error')),
          PRIMARY KEY (scan_id, check_id)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE findings (
          id TEXT PRIMARY KEY,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          check_id TEXT NOT NULL,
          endpoint TEXT NOT NULL,
          subject TEXT NOT NULL DEFAULT '',
          category TEXT NOT NULL CHECK (category IN ('tls','headers','cookies','disclosure')),
          severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
          confidence TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
          status TEXT NOT NULL DEFAULT 'open'
            CHECK (status IN ('open','resolved','false_positive','accepted_risk')),
          status_reason TEXT,
          first_seen_at TEXT NOT NULL,
          last_seen_at TEXT NOT NULL,
          UNIQUE (project_id, check_id, endpoint, subject)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE finding_occurrences (
          finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
          scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
          evidence TEXT NOT NULL,
          PRIMARY KEY (finding_id, scan_id)
        )
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS finding_occurrences")
    op.execute("DROP TABLE IF EXISTS findings")
    op.execute("DROP TABLE IF EXISTS scan_checks")
    op.execute("DROP INDEX IF EXISTS scans_queue")
    op.execute("DROP INDEX IF EXISTS one_active_scan")
    op.execute("DROP TABLE IF EXISTS scans")
