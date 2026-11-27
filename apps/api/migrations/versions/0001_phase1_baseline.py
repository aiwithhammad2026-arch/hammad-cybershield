"""phase 1 baseline

Revision ID: 0001_phase1_baseline
Revises:
Create Date: 2026-11-27 00:00:00

"""

from collections.abc import Sequence

# revision identifiers, used by Alembic.
revision: str = "0001_phase1_baseline"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Phase 1 baseline: schema tables are added in later phases.
    pass


def downgrade() -> None:
    pass
