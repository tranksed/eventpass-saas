"""SQLAlchemy models for registration_db (isolated per Database-per-Service)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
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


class Event(Base):
    """Tenant-owned event with configurable DNI purchase limit (1..10) and branding."""

    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "slug", name="uq_events_tenant_slug"),
        CheckConstraint(
            "max_purchases_per_dni >= 1 AND max_purchases_per_dni <= 10",
            name="ck_event_max_dni_range",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False)
    venue: Mapped[str] = mapped_column(String(180), default="Centro de Convenciones, Lima", nullable=False)
    venue_address: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    description: Mapped[Text] = mapped_column(Text, default="", nullable=False)
    brand_color: Mapped[str] = mapped_column(String(20), default="#8b5cf6", nullable=False)
    timezone_name: Mapped[str] = mapped_column(String(60), default="America/Lima", nullable=False)
    banner_image_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    logo_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    map_coordinates: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ends_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    max_purchases_per_dni: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class CatalogItem(Base):
    """Purchasable ticket or interaction (ENTRY, PHOTO, SIGNATURE, MERCH, etc.)."""

    __tablename__ = "catalog_items"
    __table_args__ = (UniqueConstraint("event_id", "code", name="uq_catalog_event_code"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    code: Mapped[str] = mapped_column(String(40), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    item_type: Mapped[str] = mapped_column(String(30), nullable=False)  # ENTRY | INTERACTION
    artist_name: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    interaction_type: Mapped[str] = mapped_column(String(40), default="", nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    valid_date: Mapped[str] = mapped_column(String(20), default="", nullable=False)
    price_cents: Mapped[int] = mapped_column(Integer, nullable=False)
    stock_total: Mapped[int] = mapped_column(Integer, nullable=False)
    stock_reserved: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    stock_sold: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Participant(Base):
    """Registered buyer/participant with AES-256-GCM encrypted PII and blind-indexed DNI."""

    __tablename__ = "participants"
    __table_args__ = (
        UniqueConstraint("event_id", "dni_blind_index", name="uq_participant_event_dni"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dni_blind_index: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dni_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    dni_last4: Mapped[str] = mapped_column(String(8), nullable=False)
    full_name_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    email_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Order(Base):
    """Idempotent purchase order linking participant DNI to payment gateway & issued QR."""

    __tablename__ = "orders"
    __table_args__ = (
        UniqueConstraint("event_id", "idempotency_key", name="uq_order_event_idempotency"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    participant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("participants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dni_blind_index: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="PENDING", nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(30), default="ONLINE", nullable=False)  # ONLINE | CODE | GUESTLIST | BULK
    promoter_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    total_cents: Mapped[int] = mapped_column(Integer, nullable=False)
    payment_method: Mapped[str] = mapped_column(String(40), default="MERCADOPAGO", nullable=False)
    payment_reference: Mapped[str | None] = mapped_column(String(120), nullable=True)
    valid_day_scope: Mapped[str | None] = mapped_column(String(60), nullable=True)
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    qr_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    checkout_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    gateway_response_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class OrderItem(Base):
    """Line items within a participant order."""

    __tablename__ = "order_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    order_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("orders.id", ondelete="CASCADE"), nullable=False, index=True
    )
    catalog_item_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("catalog_items.id", ondelete="RESTRICT"), nullable=False
    )
    item_code: Mapped[str] = mapped_column(String(40), nullable=False)
    quantity: Mapped[int] = mapped_column(Integer, nullable=False)
    unit_price_cents: Mapped[int] = mapped_column(Integer, nullable=False)


class Promoter(Base):
    """RR.PP. promoter linked to an event for attribution, courtesy codes, and metrics."""

    __tablename__ = "promoters"
    __table_args__ = (UniqueConstraint("event_id", "code_prefix", name="uq_promoter_event_prefix"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    code_prefix: Mapped[str] = mapped_column(String(20), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class CourtesyCode(Base):
    """Single-use courtesy / RR.PP. code redeemable into a nominative DNI-linked QR."""

    __tablename__ = "courtesy_codes"
    __table_args__ = (UniqueConstraint("event_id", "code", name="uq_courtesy_event_code"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    catalog_item_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("catalog_items.id", ondelete="CASCADE"), nullable=False
    )
    promoter_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("promoters.id", ondelete="SET NULL"), nullable=True, index=True
    )
    code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="AVAILABLE", nullable=False, index=True)
    redeemed_by_dni_idx: Mapped[str | None] = mapped_column(String(64), nullable=True)
    order_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_day: Mapped[str | None] = mapped_column(String(40), nullable=True)
    redeemed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class GuestListEntry(Base):
    """Public Guest List request approved in one click by Admin/Supervisor."""

    __tablename__ = "guest_list_entries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    catalog_item_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("catalog_items.id", ondelete="CASCADE"), nullable=False
    )
    promoter_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    dni_blind_index: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dni_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    dni_last4: Mapped[str] = mapped_column(String(8), nullable=False)
    full_name_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    display_name: Mapped[str] = mapped_column(String(150), nullable=False)
    email_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    note: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="PENDING", nullable=False, index=True)
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    qr_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class BulkDispatchJob(Base):
    """Background bulk Excel/CSV import job with completion report."""

    __tablename__ = "bulk_dispatch_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(200), nullable=False)
    total_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    processed_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    succeeded_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="QUEUED", nullable=False)
    report_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ComplaintRecord(Base):
    """Virtual Libro de Reclamaciones (Peru compliance) with tracking code."""

    __tablename__ = "complaint_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    complaint_code: Mapped[str] = mapped_column(String(30), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    dni_last4: Mapped[str] = mapped_column(String(8), nullable=False)
    full_name_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    email_encrypted: Mapped[str] = mapped_column(String(512), nullable=False)
    claim_type: Mapped[str] = mapped_column(String(20), nullable=False)  # RECLAMO | QUEJA
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="OPEN", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class OutboxEvent(Base):
    """Transactional Outbox table for reliable asynchronous delivery to accreditation & workers."""

    __tablename__ = "outbox_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    published: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PaymentGatewayConfig(Base):
    """Payment Gateway credentials & preferences per Tenant and optional per Event."""

    __tablename__ = "payment_gateway_configs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)

    # Mercado Pago (Peru)
    mp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mp_public_key: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    mp_access_token: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    mp_webhook_secret: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    mp_sandbox: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Izipay (Peru)
    izipay_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    izipay_merchant_id: Mapped[str] = mapped_column(String(100), default="", nullable=False)  # Shop / Merchant ID
    izipay_public_key: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    izipay_sha256_key: Mapped[str] = mapped_column(String(255), default="", nullable=False)  # HMAC / Secret key
    izipay_sandbox: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Yape (Peru)
    yape_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    yape_provider: Mapped[str] = mapped_column(String(40), default="IZIPAY", nullable=False)  # IZIPAY | MERCADOPAGO | DIRECT_QR
    yape_phone_number: Mapped[str] = mapped_column(String(30), default="", nullable=False)
    yape_recipient_name: Mapped[str] = mapped_column(String(120), default="", nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class TenantEmailConfig(Base):
    """Custom multi-provider email credentials (Graph API, Gmail API, OAuth2 SMTP, Custom API, SMTP) per Tenant."""

    __tablename__ = "tenant_email_configs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, unique=True, index=True)
    smtp_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    email_provider: Mapped[str] = mapped_column(String(32), default="OTHER", nullable=False)  # MICROSOFT_365 | GOOGLE_WORKSPACE | OTHER
    connection_mode: Mapped[str] = mapped_column(String(32), default="SMTP_BASIC", nullable=False)  # GRAPH_API | GMAIL_API | SMTP_OAUTH2 | CUSTOM_API | SMTP_BASIC
    smtp_host: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    smtp_port: Mapped[int] = mapped_column(Integer, default=587, nullable=False)
    smtp_user: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    smtp_password_encrypted: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    smtp_from_email: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    smtp_from_name: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    smtp_use_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    smtp_use_ssl: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    oauth_tenant_id: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    oauth_client_id: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    oauth_client_secret_encrypted: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    oauth_refresh_token_encrypted: Mapped[str] = mapped_column(Text, default="", nullable=False)
    api_provider_preset: Mapped[str] = mapped_column(String(32), default="RESEND", nullable=False)
    api_endpoint_url: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    api_key_encrypted: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class PhysicalTicketBatch(Base):
    """Batch of pre-issued numbered tickets intended for physical POS / thermal printing."""

    __tablename__ = "physical_ticket_batches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    catalog_item_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("catalog_items.id", ondelete="CASCADE"), nullable=False
    )
    batch_name: Mapped[str] = mapped_column(String(120), nullable=False)
    quantity: Mapped[int] = mapped_column(Integer, nullable=False)
    prefix: Mapped[str] = mapped_column(String(20), default="TICK", nullable=False)
    start_sequence: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    end_sequence: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    paper_width: Mapped[str] = mapped_column(String(10), default="80mm", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PhysicalTicket(Base):
    """Individual serialized physical ticket with valid door-scannable Ed25519 QR."""

    __tablename__ = "physical_tickets"
    __table_args__ = (UniqueConstraint("batch_id", "sequence_number", name="uq_physical_batch_seq"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    batch_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("physical_ticket_batches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    catalog_item_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("catalog_items.id", ondelete="CASCADE"), nullable=False
    )
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False)
    ticket_number: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    security_code: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    credential_id: Mapped[str] = mapped_column(String(36), nullable=False)
    qr_token: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="ISSUED", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
