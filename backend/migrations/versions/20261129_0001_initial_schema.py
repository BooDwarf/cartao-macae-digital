"""Initial schema creating the 7 core tables for Cartao Macae Digital.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-29 08:50:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. residents
    op.create_table(
        "residents",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("cpf_hash", sa.String(length=64), nullable=False),
        sa.Column("cpf_encrypted", sa.Text(), nullable=False),
        sa.Column("full_name", sa.String(length=150), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "PENDING_APPROVAL",
                "ACTIVE",
                "SUSPENDED",
                name="resident_status_enum",
            ),
            server_default="PENDING_APPROVAL",
            nullable=False,
        ),
        sa.Column(
            "sanction_status",
            sa.Enum(
                "NONE",
                "WARNING",
                "SUSPENDED",
                "PERMANENTLY_BANNED",
                name="sanction_status_enum",
            ),
            server_default="NONE",
            nullable=False,
        ),
        sa.Column("residence_proof_issued_at", sa.Date(), nullable=False),
        sa.Column("last_benefit_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_residents")),
    )
    op.create_index(op.f("ix_residents_cpf_hash"), "residents", ["cpf_hash"], unique=True)
    op.create_index(op.f("ix_residents_status"), "residents", ["status"], unique=False)
    op.create_index(
        op.f("ix_residents_last_benefit_used_at"),
        "residents",
        ["last_benefit_used_at"],
        unique=False,
    )

    # 2. bus_lines
    op.create_table(
        "bus_lines",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(length=20), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("full_fare_brl", sa.Numeric(precision=10, scale=2), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "full_fare_brl >= 0",
            name=op.f("ck_bus_lines_full_fare_non_negative"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_bus_lines")),
    )
    op.create_index(op.f("ix_bus_lines_code"), "bus_lines", ["code"], unique=True)

    # 3. cards
    op.create_table(
        "cards",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("resident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("card_public_id", sa.String(length=32), nullable=False),
        sa.Column(
            "card_type",
            sa.Enum("PHYSICAL", "DIGITAL", name="card_type_enum"),
            nullable=False,
        ),
        sa.Column("public_key_pem", sa.Text(), nullable=True),
        sa.Column("device_model", sa.String(length=120), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "ACTIVE",
                "INACTIVE_LOCKED",
                "REVOKED",
                name="card_status_enum",
            ),
            server_default="ACTIVE",
            nullable=False,
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["resident_id"],
            ["residents.id"],
            name=op.f("fk_cards_resident_id_residents"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cards")),
    )
    op.create_index(op.f("ix_cards_resident_id"), "cards", ["resident_id"], unique=False)
    op.create_index(op.f("ix_cards_card_public_id"), "cards", ["card_public_id"], unique=True)
    op.create_index(op.f("ix_cards_status"), "cards", ["status"], unique=False)
    op.create_index(op.f("ix_cards_revoked_at"), "cards", ["revoked_at"], unique=False)
    op.create_index(
        "uq_cards_one_active_digital_per_resident",
        "cards",
        ["resident_id"],
        unique=True,
        postgresql_where=sa.text("card_type = 'DIGITAL' AND status = 'ACTIVE'"),
    )

    # 4. validators
    op.create_table(
        "validators",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("device_code", sa.String(length=64), nullable=False),
        sa.Column(
            "hardware_model",
            sa.String(length=80),
            server_default="APD Prodata",
            nullable=False,
        ),
        sa.Column("bus_line_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("fleet_vehicle_code", sa.String(length=32), nullable=True),
        sa.Column("api_key_hash", sa.String(length=64), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "ACTIVE",
                "MAINTENANCE",
                "DECOMMISSIONED",
                name="validator_status_enum",
            ),
            server_default="ACTIVE",
            nullable=False,
        ),
        sa.Column("last_hotlist_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["bus_line_id"],
            ["bus_lines.id"],
            name=op.f("fk_validators_bus_line_id_bus_lines"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_validators")),
    )
    op.create_index(op.f("ix_validators_device_code"), "validators", ["device_code"], unique=True)
    op.create_index(op.f("ix_validators_bus_line_id"), "validators", ["bus_line_id"], unique=False)
    op.create_index(op.f("ix_validators_status"), "validators", ["status"], unique=False)

    # 5. validations
    op.create_table(
        "validations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("resident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("card_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("bus_line_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("validator_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("idempotency_key", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("challenge_nonce", sa.String(length=64), nullable=False),
        sa.Column(
            "state",
            sa.Enum(
                "AWAITING_DRIVER_RELEASE",
                "COMPLETED",
                "CANCELLED_BY_DRIVER",
                "EXPIRED",
                "DENIED",
                name="validation_state_enum",
            ),
            server_default="AWAITING_DRIVER_RELEASE",
            nullable=False,
        ),
        sa.Column("denial_reason", sa.String(length=100), nullable=True),
        sa.Column("full_fare_snapshot_brl", sa.Numeric(precision=10, scale=2), nullable=False),
        sa.Column(
            "passenger_paid_brl",
            sa.Numeric(precision=10, scale=2),
            server_default=sa.text("0.00"),
            nullable=False,
        ),
        sa.Column(
            "municipal_subsidy_brl",
            sa.Numeric(precision=10, scale=2),
            server_default=sa.text("0.00"),
            nullable=False,
        ),
        sa.Column(
            "sync_status",
            sa.Enum("ONLINE", "OFFLINE_SYNCED", name="sync_status_enum"),
            server_default="ONLINE",
            nullable=False,
        ),
        sa.Column("fraud_flag", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("tapped_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "full_fare_snapshot_brl >= 0",
            name=op.f("ck_validations_full_fare_snapshot_non_negative"),
        ),
        sa.CheckConstraint(
            "passenger_paid_brl >= 0",
            name=op.f("ck_validations_passenger_paid_non_negative"),
        ),
        sa.CheckConstraint(
            "municipal_subsidy_brl >= 0",
            name=op.f("ck_validations_municipal_subsidy_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["bus_line_id"],
            ["bus_lines.id"],
            name=op.f("fk_validations_bus_line_id_bus_lines"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["card_id"],
            ["cards.id"],
            name=op.f("fk_validations_card_id_cards"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["resident_id"],
            ["residents.id"],
            name=op.f("fk_validations_resident_id_residents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["validator_id"],
            ["validators.id"],
            name=op.f("fk_validations_validator_id_validators"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_validations")),
        sa.UniqueConstraint(
            "card_id",
            "challenge_nonce",
            name="uq_validations_card_id_challenge_nonce",
        ),
    )
    op.create_index(op.f("ix_validations_resident_id"), "validations", ["resident_id"], unique=False)
    op.create_index(op.f("ix_validations_card_id"), "validations", ["card_id"], unique=False)
    op.create_index(op.f("ix_validations_bus_line_id"), "validations", ["bus_line_id"], unique=False)
    op.create_index(op.f("ix_validations_validator_id"), "validations", ["validator_id"], unique=False)
    op.create_index(
        op.f("ix_validations_idempotency_key"),
        "validations",
        ["idempotency_key"],
        unique=True,
    )
    op.create_index(op.f("ix_validations_state"), "validations", ["state"], unique=False)
    op.create_index(op.f("ix_validations_fraud_flag"), "validations", ["fraud_flag"], unique=False)
    op.create_index(op.f("ix_validations_tapped_at"), "validations", ["tapped_at"], unique=False)
    op.create_index(
        "ix_validations_antipassback",
        "validations",
        ["resident_id", "bus_line_id", "tapped_at"],
        unique=False,
    )

    # 6. reactivation_requests
    op.create_table(
        "reactivation_requests",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("resident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("card_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("new_proof_issued_at", sa.Date(), nullable=False),
        sa.Column("proof_document_url", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "PENDING_REVIEW",
                "APPROVED",
                "REJECTED",
                name="reactivation_status_enum",
            ),
            server_default="PENDING_REVIEW",
            nullable=False,
        ),
        sa.Column("reviewed_by_operator", sa.String(length=120), nullable=True),
        sa.Column("review_notes", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["card_id"],
            ["cards.id"],
            name=op.f("fk_reactivation_requests_card_id_cards"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["resident_id"],
            ["residents.id"],
            name=op.f("fk_reactivation_requests_resident_id_residents"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reactivation_requests")),
    )
    op.create_index(
        op.f("ix_reactivation_requests_resident_id"),
        "reactivation_requests",
        ["resident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_reactivation_requests_card_id"),
        "reactivation_requests",
        ["card_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_reactivation_requests_status"),
        "reactivation_requests",
        ["status"],
        unique=False,
    )

    # 7. audit_logs
    op.create_table(
        "audit_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "actor_type",
            sa.Enum(
                "RESIDENT",
                "OPERATOR",
                "VALIDATOR",
                "SYSTEM",
                name="audit_actor_type_enum",
            ),
            nullable=False,
        ),
        sa.Column("actor_id", sa.String(length=120), nullable=True),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("ip_address", sa.String(length=45), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_logs")),
    )
    op.create_index(op.f("ix_audit_logs_actor_type"), "audit_logs", ["actor_type"], unique=False)
    op.create_index(op.f("ix_audit_logs_actor_id"), "audit_logs", ["actor_id"], unique=False)
    op.create_index(op.f("ix_audit_logs_action"), "audit_logs", ["action"], unique=False)
    op.create_index(op.f("ix_audit_logs_entity_type"), "audit_logs", ["entity_type"], unique=False)
    op.create_index(op.f("ix_audit_logs_entity_id"), "audit_logs", ["entity_id"], unique=False)
    op.create_index(op.f("ix_audit_logs_created_at"), "audit_logs", ["created_at"], unique=False)
    op.create_index(
        "ix_audit_logs_entity",
        "audit_logs",
        ["entity_type", "entity_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_audit_logs_entity", table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_created_at"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_entity_id"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_entity_type"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_action"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_actor_id"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_actor_type"), table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index(op.f("ix_reactivation_requests_status"), table_name="reactivation_requests")
    op.drop_index(op.f("ix_reactivation_requests_card_id"), table_name="reactivation_requests")
    op.drop_index(op.f("ix_reactivation_requests_resident_id"), table_name="reactivation_requests")
    op.drop_table("reactivation_requests")

    op.drop_index("ix_validations_antipassback", table_name="validations")
    op.drop_index(op.f("ix_validations_tapped_at"), table_name="validations")
    op.drop_index(op.f("ix_validations_fraud_flag"), table_name="validations")
    op.drop_index(op.f("ix_validations_state"), table_name="validations")
    op.drop_index(op.f("ix_validations_idempotency_key"), table_name="validations")
    op.drop_index(op.f("ix_validations_validator_id"), table_name="validations")
    op.drop_index(op.f("ix_validations_bus_line_id"), table_name="validations")
    op.drop_index(op.f("ix_validations_card_id"), table_name="validations")
    op.drop_index(op.f("ix_validations_resident_id"), table_name="validations")
    op.drop_table("validations")

    op.drop_index(op.f("ix_validators_status"), table_name="validators")
    op.drop_index(op.f("ix_validators_bus_line_id"), table_name="validators")
    op.drop_index(op.f("ix_validators_device_code"), table_name="validators")
    op.drop_table("validators")

    op.drop_index(
        "uq_cards_one_active_digital_per_resident",
        table_name="cards",
        postgresql_where=sa.text("card_type = 'DIGITAL' AND status = 'ACTIVE'"),
    )
    op.drop_index(op.f("ix_cards_revoked_at"), table_name="cards")
    op.drop_index(op.f("ix_cards_status"), table_name="cards")
    op.drop_index(op.f("ix_cards_card_public_id"), table_name="cards")
    op.drop_index(op.f("ix_cards_resident_id"), table_name="cards")
    op.drop_table("cards")

    op.drop_index(op.f("ix_bus_lines_code"), table_name="bus_lines")
    op.drop_table("bus_lines")

    op.drop_index(op.f("ix_residents_last_benefit_used_at"), table_name="residents")
    op.drop_index(op.f("ix_residents_status"), table_name="residents")
    op.drop_index(op.f("ix_residents_cpf_hash"), table_name="residents")
    op.drop_table("residents")

    bind = op.get_bind()
    for enum_name in (
        "audit_actor_type_enum",
        "reactivation_status_enum",
        "sync_status_enum",
        "validation_state_enum",
        "validator_status_enum",
        "card_status_enum",
        "card_type_enum",
        "sanction_status_enum",
        "resident_status_enum",
    ):
        sa.Enum(name=enum_name).drop(bind, checkfirst=True)
