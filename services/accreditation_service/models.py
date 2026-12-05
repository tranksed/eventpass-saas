"""SQLAlchemy models for accreditation_db (isolated from auth_db and registration_db)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from shared_kernel.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class AccreditedCompany(Base):
    """Represented company receiving a private accreditation link with expandable staff quota."""

    __tablename__ = "accredited_companies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    company_name: Mapped[str] = mapped_column(String(160), nullable=False)
    contact_email_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    invite_token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    invite_token_encrypted: Mapped[str | None] = mapped_column(String(512), nullable=True)
    staff_quota: Mapped[int] = mapped_column(Integer, default=6, nullable=False)
    staff_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    link_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class StaffMember(Base):
    """Staff member registered by an accredited company through its private invite link."""

    __tablename__ = "staff_members"
    __table_args__ = (
        UniqueConstraint("company_id", "dni_blind_index", name="uq_staff_company_dni"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    company_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("accredited_companies.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dni_blind_index: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dni_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    dni_last4: Mapped[str] = mapped_column(String(8), nullable=False)
    full_name_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    role_title: Mapped[str] = mapped_column(String(100), nullable=False)
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Credential(Base):
    """Ed25519-signed QR credential for both paying participants and accredited company staff."""

    __tablename__ = "credentials"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    order_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    company_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    holder_type: Mapped[str] = mapped_column(String(20), nullable=False)  # PARTICIPANT | STAFF | PROVIDER
    holder_ref_id: Mapped[str] = mapped_column(String(36), nullable=False)
    display_name: Mapped[str] = mapped_column(String(150), nullable=False)
    company_label: Mapped[str | None] = mapped_column(String(160), nullable=True)
    dni_last4: Mapped[str] = mapped_column(String(8), nullable=False)
    dni_blind_index: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    valid_day_scope: Mapped[str | None] = mapped_column(String(160), nullable=True)
    short_code: Mapped[str | None] = mapped_column(String(24), nullable=True, index=True)
    entitlements_json: Mapped[str] = mapped_column(Text, nullable=False)
    redeemed_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="ACTIVE", nullable=False, index=True)
    qr_token: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class CheckInLog(Base):
    """Immutable check-in & offline sync log with idempotent client_scan_id."""

    __tablename__ = "checkin_logs"
    __table_args__ = (
        UniqueConstraint("event_id", "client_scan_id", name="uq_checkin_event_client_scan"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    credential_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    entitlement_code: Mapped[str] = mapped_column(String(40), nullable=False)
    mode: Mapped[str] = mapped_column(String(20), nullable=False)  # ONLINE | OFFLINE_SYNC
    outcome: Mapped[str] = mapped_column(String(40), nullable=False)
    gate_id: Mapped[str] = mapped_column(String(64), nullable=False)
    device_id: Mapped[str] = mapped_column(String(120), nullable=False)
    validator_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    client_scan_id: Mapped[str] = mapped_column(String(120), nullable=False)
    scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ProviderSheetConfig(Base):
    """Per-event Google Sheets sync configuration for Production & Providers."""

    __tablename__ = "provider_sheet_configs"
    __table_args__ = (
        UniqueConstraint("event_id", name="uq_provider_sheet_event"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    sheet_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    sheet_id: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    gid: Mapped[str] = mapped_column(String(40), default="0", nullable=False)
    timezone_name: Mapped[str] = mapped_column(String(64), default="America/Lima", nullable=False)
    strict_date_check: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    allow_reentry_same_day: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_sync_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    guests_sheet_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    guests_sheet_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    guests_gid: Mapped[str | None] = mapped_column(String(40), nullable=True)
    guests_last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    guests_last_sync_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    guests_last_sync_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class ProviderAccreditation(Base):
    """Production/provider personnel synced from Google Sheets with date-based entry control."""

    __tablename__ = "provider_accreditations"
    __table_args__ = (
        UniqueConstraint("event_id", "dni_blind_index", name="uq_provider_event_dni"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    dni_blind_index: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dni_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    dni_last4: Mapped[str] = mapped_column(String(8), nullable=False)
    first_name: Mapped[str] = mapped_column(String(120), nullable=False)
    paternal_surname: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    maternal_surname: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    full_name: Mapped[str] = mapped_column(String(240), nullable=False)
    sheet_category: Mapped[str] = mapped_column(String(32), default="PROVEEDORES", nullable=False)
    company_name: Mapped[str] = mapped_column(String(160), default="PROVEEDOR", nullable=False)
    location_area: Mapped[str | None] = mapped_column(String(120), nullable=True)
    responsible_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    authorized_dates_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    authorized_phases_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    valid_day_scope: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
