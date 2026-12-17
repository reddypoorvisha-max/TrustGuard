from alembic import op
import sqlalchemy as sa

revision = "20261217_01"
down_revision = None
branch_labels = None
depends_on = None


def _tables(bind):
    return set(sa.inspect(bind).get_table_names())


def _columns(bind, table_name):
    return {column["name"] for column in sa.inspect(bind).get_columns(table_name)}


def upgrade():
    bind = op.get_bind()
    tables = _tables(bind)

    if "safe_alternatives" not in tables:
        op.create_table(
            "safe_alternatives",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("category", sa.String(), nullable=False),
            sa.Column("service_name", sa.String(), nullable=False),
            sa.Column("domain", sa.String(), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False, server_default=""),
            sa.Column("source_name", sa.String(), nullable=False),
            sa.Column("source_url", sa.String(), nullable=False),
            sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("approval_status", sa.String(), nullable=False, server_default="proposed"),
            sa.Column("reviewer_subject", sa.Text(), nullable=True),
        )
        tables.add("safe_alternatives")
    else:
        columns = _columns(bind, "safe_alternatives")
        with op.batch_alter_table("safe_alternatives") as batch:
            if "reason" not in columns:
                batch.add_column(sa.Column("reason", sa.Text(), nullable=False, server_default=""))
            if "approval_status" not in columns:
                batch.add_column(
                    sa.Column("approval_status", sa.String(), nullable=False, server_default="proposed")
                )
            if "reviewer_subject" not in columns:
                batch.add_column(sa.Column("reviewer_subject", sa.Text(), nullable=True))

    unique_names = {
        constraint.get("name")
        for constraint in sa.inspect(bind).get_unique_constraints("safe_alternatives")
    }
    index_names = {index.get("name") for index in sa.inspect(bind).get_indexes("safe_alternatives")}
    if (
        "uq_safe_alternative_category_domain" not in unique_names
        and "uq_safe_alternative_category_domain" not in index_names
    ):
        op.create_index(
            "uq_safe_alternative_category_domain",
            "safe_alternatives",
            ["category", "domain"],
            unique=True,
        )

    tables = _tables(bind)
    if "safe_alternative_proposals" not in tables:
        op.create_table(
            "safe_alternative_proposals",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column(
                "safe_alternative_id",
                sa.Integer(),
                sa.ForeignKey("safe_alternatives.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("status", sa.String(), nullable=False, server_default="pending"),
            sa.Column("category", sa.String(), nullable=False),
            sa.Column("service_name", sa.String(), nullable=False),
            sa.Column("domain", sa.String(), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("source_name", sa.String(), nullable=False),
            sa.Column("source_url", sa.String(), nullable=False),
            sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("proposed_by", sa.Text(), nullable=False),
            sa.Column("proposed_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("reviewed_by", sa.Text(), nullable=True),
            sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("review_note", sa.Text(), nullable=True),
        )
        op.create_index(
            "ix_safe_alternative_proposals_status",
            "safe_alternative_proposals",
            ["status"],
        )
        op.create_index(
            "ix_safe_alternative_proposals_safe_alternative_id",
            "safe_alternative_proposals",
            ["safe_alternative_id"],
        )

    tables = _tables(bind)
    if "safe_alternative_audit_log" not in tables:
        op.create_table(
            "safe_alternative_audit_log",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column(
                "safe_alternative_id",
                sa.Integer(),
                sa.ForeignKey("safe_alternatives.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column(
                "proposal_id",
                sa.Integer(),
                sa.ForeignKey("safe_alternative_proposals.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("action", sa.String(), nullable=False),
            sa.Column("actor_subject", sa.Text(), nullable=False),
            sa.Column("detail", sa.Text(), nullable=False),
            sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index(
            "ix_safe_alternative_audit_log_action",
            "safe_alternative_audit_log",
            ["action"],
        )
        op.create_index(
            "ix_safe_alternative_audit_log_safe_alternative_id",
            "safe_alternative_audit_log",
            ["safe_alternative_id"],
        )
        op.create_index(
            "ix_safe_alternative_audit_log_proposal_id",
            "safe_alternative_audit_log",
            ["proposal_id"],
        )
        op.create_index(
            "ix_safe_alternative_audit_log_occurred_at",
            "safe_alternative_audit_log",
            ["occurred_at"],
        )


def downgrade():
    bind = op.get_bind()
    tables = _tables(bind)
    if "safe_alternative_audit_log" in tables:
        op.drop_table("safe_alternative_audit_log")
    if "safe_alternative_proposals" in tables:
        op.drop_table("safe_alternative_proposals")
    if "safe_alternatives" in tables:
        indexes = {index.get("name") for index in sa.inspect(bind).get_indexes("safe_alternatives")}
        if "uq_safe_alternative_category_domain" in indexes:
            op.drop_index("uq_safe_alternative_category_domain", table_name="safe_alternatives")
        columns = _columns(bind, "safe_alternatives")
        with op.batch_alter_table("safe_alternatives") as batch:
            for column in ("reviewer_subject", "approval_status", "reason"):
                if column in columns:
                    batch.drop_column(column)
