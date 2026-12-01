"""phase 5 projects

Revision ID: 0003_phase5_projects
Revises: 0002_phase4_auth_security
Create Date: 2026-11-30 00:00:00

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0003_phase5_projects"
down_revision: str | Sequence[str] | None = "0002_phase4_auth_security"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE projects (
          id TEXT PRIMARY KEY,
          owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          domain TEXT NOT NULL,
          verification_token TEXT NOT NULL,
          verified_at TEXT,
          created_at TEXT NOT NULL,
          UNIQUE (owner_id, domain)
        )
        """
    )
    op.execute("CREATE INDEX projects_owner_id_idx ON projects(owner_id)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS projects_owner_id_idx")
    op.execute("DROP TABLE IF EXISTS projects")
