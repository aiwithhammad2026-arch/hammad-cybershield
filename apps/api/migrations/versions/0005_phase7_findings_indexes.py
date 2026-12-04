"""phase 7 findings indexes

Revision ID: 0005_phase7_findings_indexes
Revises: 0004_phase6_scanner
Create Date: 2026-12-04 00:00:00

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0005_phase7_findings_indexes"
down_revision: str | Sequence[str] | None = "0004_phase6_scanner"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE INDEX findings_project_status ON findings(project_id, status)")
    op.execute("CREATE INDEX findings_project_severity ON findings(project_id, severity)")
    op.execute("CREATE INDEX findings_project_check ON findings(project_id, check_id)")
    op.execute("CREATE INDEX findings_project_last_seen ON findings(project_id, last_seen_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS findings_project_last_seen")
    op.execute("DROP INDEX IF EXISTS findings_project_check")
    op.execute("DROP INDEX IF EXISTS findings_project_severity")
    op.execute("DROP INDEX IF EXISTS findings_project_status")
