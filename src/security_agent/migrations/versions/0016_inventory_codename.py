"""Add the optional Ubuntu distribution codename to Inventory components.

ADD COLUMN keeps the existing table in place: the immutability triggers and
the per-type CHECK constraints stay untouched, and existing rows keep NULL.
Usage is OS-only; that boundary is enforced by the Inventory store builders
(`_os_component` accepts a codename, `_nginx_component` never sets one),
because tightening the CHECK constraints would require a table rebuild that
collides with the immutability triggers.
"""

from alembic import op
import sqlalchemy as sa


revision = "0016_inventory_codename"
down_revision = "0015_ubuntu_oval_source"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "inventory_component",
        sa.Column("distribution_codename", sa.String(length=128), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("inventory_component", "distribution_codename")