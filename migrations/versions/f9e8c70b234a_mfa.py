"""Company-scoped MFA accounts, passkeys and single-use challenges."""

from alembic import op
import sqlalchemy as sa

revision = "f9e8c70b234a"
down_revision = "7e2a47052486"
branch_labels = None
depends_on = None


def upgrade():
    tables = sa.inspect(op.get_bind()).get_table_names()
    if "mfa_accounts" not in tables:
        op.create_table(
            "mfa_accounts",
            sa.Column(
                "id",
                sa.Integer,
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                primary_key=True,
                autoincrement=False,
            ),
            sa.Column("totp_enc", sa.String(512)),
            sa.Column("last_step", sa.BigInteger),
            sa.Column("recovery_hash", sa.String(64)),
            sa.Column("failures", sa.Integer, nullable=False),
            sa.Column("retry_at", sa.BigInteger, nullable=False),
        )
    if "passkeys" not in tables:
        op.create_table(
            "passkeys",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column(
                "user_id",
                sa.Integer,
                sa.ForeignKey("mfa_accounts.id", ondelete="CASCADE"),
                nullable=False,
                index=True,
            ),
            sa.Column("label", sa.String(80), nullable=False),
            sa.Column("credential_id", sa.LargeBinary, unique=True, nullable=False),
            sa.Column("credential", sa.LargeBinary, nullable=False),
            sa.Column("user_handle", sa.LargeBinary, nullable=False),
            sa.Column("counter", sa.BigInteger, nullable=False),
            sa.Column("backup_eligible", sa.Boolean, nullable=False),
        )
    if "mfa_challenges" not in tables:
        op.create_table(
            "mfa_challenges",
            sa.Column("token_hash", sa.String(64), primary_key=True),
            sa.Column("expires", sa.BigInteger, nullable=False, index=True),
            sa.Column("state", sa.JSON, nullable=False),
        )


def downgrade():
    for table in ("mfa_challenges", "passkeys", "mfa_accounts"):
        op.drop_table(table)
