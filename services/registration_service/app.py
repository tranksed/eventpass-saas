"""FastAPI application for registration-service.

Handles:
- Multi-tenant Events, branding, Peru timezone & DNI limits (1..10).
- Atomic stock reservations, idempotent orders, and HMAC-verified payment webhooks.
- RR.PP. Promoters & Courtesy Code batches (nominative DNI-linked QR redemption).
- Public Guest List with 1-click Admin/Supervisor approval -> QR issuance.
- Background Bulk Excel/CSV imports + real Excel (.xlsx) metrics export.
- Peru Libro de Reclamaciones virtual endpoint.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import secrets
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Callable

import httpx
import openpyxl
from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    File,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from services.registration_service.config import RegistrationSettings
from services.registration_service.gateways import IzipayGateway, MercadoPagoGateway, YapeGateway
from services.registration_service.models import (
    BulkDispatchJob,
    CatalogItem,
    ComplaintRecord,
    CourtesyCode,
    Event,
    GuestListEntry,
    Order,
    OrderItem,
    OutboxEvent,
    Participant,
    PaymentGatewayConfig,
    PhysicalTicket,
    PhysicalTicketBatch,
    Promoter,
    TenantEmailConfig,
)
from services.registration_service.schemas import (
    CatalogItemResponse,
    ComplaintCreateRequest,
    CourtesyCodeResponse,
    CreateCatalogItemRequest,
    CreateCodeBatchRequest,
    CreateEventRequest,
    CreateOrderRequest,
    CreatePhysicalBatchRequest,
    CreatePromoterRequest,
    EventResponse,
    GuestListDecisionRequest,
    GuestListEntryResponse,
    GuestListSubmitRequest,
    InitiatePaymentRequest,
    InitiatePaymentResponse,
    ItemType,
    OrderResponse,
    PaymentGatewayConfigResponse,
    PaymentWebhookPayload,
    PhysicalBatchDetailResponse,
    PhysicalBatchResponse,
    PhysicalTicketResponse,
    PromoterStatsResponse,
    PublicPaymentMethodsResponse,
    RedeemCodeRequest,
    TenantEmailConfigRequest,
    TenantEmailConfigResponse,
    TestEmailRequest,
    UpdateCatalogItemRequest,
    UpdateCourtesyCodeRequest,
    UpdateEventDetailsRequest,
    UpdateEventLimitRequest,
    UpdateOrderRequest,
    UpdatePaymentGatewayConfigRequest,
    UpdatePromoterRequest,
    YapeConfirmRequest,
)
from shared_kernel.audit_client import AuditClient
from shared_kernel.crypto import (
    PIIEncryptor,
    load_ed25519_public_key,
    mask_dni,
    normalize_dni,
    verify_webhook_signature,
)
from shared_kernel.database import Base, create_service_db, get_db_session, init_db_schema
from shared_kernel.email_service import (
    generate_qr_with_logo,
    render_ticket_email_html,
    send_email_async,
)
from shared_kernel.security import (
    CurrentActor,
    Role,
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiterMiddleware,
    make_internal_service_dependency,
    make_role_dependency,
)


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _resolve_public_base_url(request: Request) -> str:
    """Resolve the public-facing scheme+host behind nginx reverse proxy."""
    fwd_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
    fwd_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    if fwd_host and "registration-service" not in fwd_host:
        proto = fwd_proto or request.url.scheme or "https"
        return f"{proto}://{fwd_host}".rstrip("/")
    return str(request.base_url).rstrip("/")


def _event_to_response(e: Event) -> EventResponse:
    return EventResponse(
        id=e.id,
        tenant_id=e.tenant_id,
        name=e.name,
        slug=e.slug,
        venue=e.venue,
        venue_address=getattr(e, "venue_address", "") or "",
        description=e.description,
        brand_color=e.brand_color,
        timezone_name=e.timezone_name,
        banner_image_url=getattr(e, "banner_image_url", "") or "",
        logo_url=getattr(e, "logo_url", "") or "",
        map_coordinates=getattr(e, "map_coordinates", "") or "",
        starts_at=e.starts_at,
        ends_at=e.ends_at,
        max_purchases_per_dni=e.max_purchases_per_dni,
        is_active=e.is_active,
    )


def _item_to_response(i: CatalogItem) -> CatalogItemResponse:
    return CatalogItemResponse(
        id=i.id,
        event_id=i.event_id,
        code=i.code,
        name=i.name,
        item_type=ItemType(i.item_type),
        artist_name=getattr(i, "artist_name", "") or "",
        interaction_type=getattr(i, "interaction_type", "") or "",
        description=getattr(i, "description", "") or "",
        valid_date=getattr(i, "valid_date", "") or "",
        price_cents=i.price_cents,
        stock_total=i.stock_total,
        stock_sold=i.stock_sold,
        stock_reserved=i.stock_reserved,
        stock_available=max(0, i.stock_total - i.stock_reserved - i.stock_sold),
    )


async def _ensure_schema_columns(conn) -> None:
    """Safely add newly introduced columns on existing dev SQLite/Postgres databases."""
    is_pg = conn.dialect.name == "postgresql"
    alter_columns = [
        ("events", "venue", "VARCHAR(180) NOT NULL DEFAULT 'Centro de Convenciones, Lima'"),
        ("events", "venue_address", "VARCHAR(255) NOT NULL DEFAULT ''"),
        ("events", "description", "TEXT NOT NULL DEFAULT ''"),
        ("events", "brand_color", "VARCHAR(20) NOT NULL DEFAULT '#8b5cf6'"),
        ("events", "timezone_name", "VARCHAR(60) NOT NULL DEFAULT 'America/Lima'"),
        ("events", "banner_image_url", "TEXT NOT NULL DEFAULT ''"),
        ("events", "logo_url", "TEXT NOT NULL DEFAULT ''"),
        ("events", "map_coordinates", "VARCHAR(255) NOT NULL DEFAULT ''"),
        ("orders", "source", "VARCHAR(30) NOT NULL DEFAULT 'ONLINE'"),
        ("orders", "promoter_id", "VARCHAR(36)"),
        ("orders", "payment_method", "VARCHAR(40) NOT NULL DEFAULT 'MERCADOPAGO'"),
        ("orders", "checkout_url", "TEXT"),
        ("orders", "gateway_response_json", "TEXT"),
        ("orders", "valid_day_scope", "VARCHAR(60)"),
        ("catalog_items", "artist_name", "VARCHAR(120) NOT NULL DEFAULT ''"),
        ("catalog_items", "interaction_type", "VARCHAR(40) NOT NULL DEFAULT ''"),
        ("catalog_items", "description", "VARCHAR(255) NOT NULL DEFAULT ''"),
        ("catalog_items", "valid_date", "VARCHAR(20) NOT NULL DEFAULT ''"),
        ("courtesy_codes", "expires_at", "TIMESTAMP WITH TIME ZONE" if is_pg else "DATETIME"),
        ("courtesy_codes", "valid_day", "VARCHAR(40) NOT NULL DEFAULT ''"),
        ("promoters", "is_active", "BOOLEAN NOT NULL DEFAULT TRUE" if is_pg else "BOOLEAN NOT NULL DEFAULT 1"),
        ("physical_tickets", "security_code", "VARCHAR(32)"),
        ("tenant_email_configs", "email_provider", "VARCHAR(32) NOT NULL DEFAULT 'OTHER'"),
        ("tenant_email_configs", "connection_mode", "VARCHAR(32) NOT NULL DEFAULT 'SMTP_BASIC'"),
        ("tenant_email_configs", "oauth_tenant_id", "VARCHAR(120) NOT NULL DEFAULT ''"),
        ("tenant_email_configs", "oauth_client_id", "VARCHAR(255) NOT NULL DEFAULT ''"),
        ("tenant_email_configs", "oauth_client_secret_encrypted", "VARCHAR(512) NOT NULL DEFAULT ''"),
        ("tenant_email_configs", "oauth_refresh_token_encrypted", "TEXT NOT NULL DEFAULT ''"),
        ("tenant_email_configs", "api_provider_preset", "VARCHAR(32) NOT NULL DEFAULT 'RESEND'"),
        ("tenant_email_configs", "api_endpoint_url", "VARCHAR(512) NOT NULL DEFAULT ''"),
        ("tenant_email_configs", "api_key_encrypted", "VARCHAR(512) NOT NULL DEFAULT ''"),
    ]
    for table, col, col_def in alter_columns:
        try:
            if is_pg:
                await conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col} {col_def}"))
            else:
                async with conn.begin_nested():
                    await conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}"))
        except Exception:
            pass

    # Synchronize tenant_id on sub-entities to match their parent event's tenant_id
    sync_tables = [
        "physical_ticket_batches",
        "courtesy_codes",
        "guest_list_entries",
        "promoters",
        "orders",
    ]
    for tbl in sync_tables:
        try:
            if is_pg:
                await conn.execute(
                    text(
                        f"UPDATE {tbl} SET tenant_id = events.tenant_id "
                        f"FROM events WHERE {tbl}.event_id = events.id AND {tbl}.tenant_id != events.tenant_id"
                    )
                )
            else:
                await conn.execute(
                    text(
                        f"UPDATE {tbl} SET tenant_id = (SELECT tenant_id FROM events WHERE events.id = {tbl}.event_id) "
                        f"WHERE EXISTS (SELECT 1 FROM events WHERE events.id = {tbl}.event_id)"
                    )
                )
        except Exception:
            pass


def create_registration_app(
    settings: RegistrationSettings | None = None,
    *,
    accreditation_client_factory: Callable[[], httpx.AsyncClient] | None = None,
    audit_client: AuditClient | None = None,
) -> FastAPI:
    """Create the isolated registration-service FastAPI application."""
    cfg = settings or RegistrationSettings()
    engine, session_factory = create_service_db(cfg.database_url)
    jwt_pub_key = load_ed25519_public_key(cfg.keys_dir, "jwt")
    pii_crypto = PIIEncryptor(cfg.pii_master_key_b64, cfg.dni_blind_index_pepper)
    audit = audit_client or AuditClient(cfg.audit_service_url, cfg.internal_service_token)

    dni_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    async def get_db():
        async for sess in get_db_session(session_factory):
            yield sess

    require_admin = make_role_dependency(lambda: jwt_pub_key, Role.SUPERADMIN, Role.ADMIN)
    require_admin_or_supervisor = make_role_dependency(
        lambda: jwt_pub_key, Role.SUPERADMIN, Role.ADMIN, Role.SUPERVISOR
    )
    require_any_staff = make_role_dependency(
        lambda: jwt_pub_key, Role.SUPERADMIN, Role.ADMIN, Role.SUPERVISOR, Role.VALIDATOR
    )
    require_superadmin = make_role_dependency(lambda: jwt_pub_key, Role.SUPERADMIN)
    require_admin_or_superadmin = make_role_dependency(lambda: jwt_pub_key, Role.SUPERADMIN, Role.ADMIN)
    require_internal = make_internal_service_dependency(lambda: cfg.internal_service_token)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await init_db_schema(engine, Base.metadata, post_init=_ensure_schema_columns)
        yield
        await engine.dispose()

    app = FastAPI(title="EventPass Registration Service", version="2.0.0", lifespan=lifespan)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        SlidingWindowRateLimiterMiddleware,
        max_requests=cfg.rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
    )

    async def _issue_participant_qr(
        event: Event,
        display_name: str,
        dni_last4: str,
        holder_ref_id: str,
        order_id: str | None,
        entitlements: dict[str, int],
        short_code: str | None = None,
        dni_blind_index: str | None = None,
        valid_day_scope: str | None = None,
        company_label: str | None = None,
    ) -> tuple[str, str]:
        payload = {
            "tenant_id": event.tenant_id,
            "event_id": event.id,
            "order_id": order_id,
            "holder_type": "PARTICIPANT",
            "holder_ref_id": holder_ref_id,
            "display_name": display_name,
            "company_label": company_label,
            "dni_last4": dni_last4,
            "dni_blind_index": dni_blind_index,
            "valid_day_scope": valid_day_scope,
            "short_code": short_code,
            "entitlements": entitlements,
            "expires_at": max(_as_utc(event.ends_at), datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
        }
        headers = {"X-Internal-Service-Token": cfg.internal_service_token}
        if accreditation_client_factory is not None:
            async with accreditation_client_factory() as client:
                resp = await client.post("/internal/accreditation/credentials/issue", json=payload, headers=headers)
        else:
            async with httpx.AsyncClient(base_url=cfg.accreditation_service_url, timeout=5.0) as client:
                resp = await client.post("/internal/accreditation/credentials/issue", json=payload, headers=headers)
        if resp.status_code != status.HTTP_201_CREATED:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Accreditation service failed to issue QR: {resp.text}",
            )
        data = resp.json()
        return data["credential_id"], data["qr_token"]

    async def _fetch_credentials_scan_status(event_id: str) -> dict[str, dict[str, Any]]:
        headers = {"X-Internal-Service-Token": cfg.internal_service_token}
        try:
            if accreditation_client_factory is not None:
                async with accreditation_client_factory() as acc_cli:
                    resp = await acc_cli.get(
                        f"/internal/accreditation/events/{event_id}/credentials-scan-status",
                        headers=headers,
                        timeout=3.0,
                    )
            else:
                async with httpx.AsyncClient(base_url=cfg.accreditation_service_url, timeout=3.0) as acc_cli:
                    resp = await acc_cli.get(
                        f"/internal/accreditation/events/{event_id}/credentials-scan-status",
                        headers=headers,
                    )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            pass
        return {}

    async def _fetch_staff_monitor(event_id: str) -> list[dict[str, Any]]:
        headers = {"X-Internal-Service-Token": cfg.internal_service_token}
        try:
            if accreditation_client_factory is not None:
                async with accreditation_client_factory() as acc_cli:
                    resp = await acc_cli.get(
                        f"/internal/accreditation/events/{event_id}/staff-monitor",
                        headers=headers,
                        timeout=3.0,
                    )
            else:
                async with httpx.AsyncClient(base_url=cfg.accreditation_service_url, timeout=3.0) as acc_cli:
                    resp = await acc_cli.get(
                        f"/internal/accreditation/events/{event_id}/staff-monitor",
                        headers=headers,
                    )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            pass
        return []

    async def _upsert_participant(
        db: AsyncSession,
        *,
        event: Event,
        dni_idx: str,
        normalized_dni: str,
        dni_last4: str,
        full_name: str,
        email: str,
    ) -> Participant:
        participant = await db.scalar(
            select(Participant).where(Participant.event_id == event.id, Participant.dni_blind_index == dni_idx)
        )
        if participant is None:
            participant = Participant(
                tenant_id=event.tenant_id,
                event_id=event.id,
                dni_blind_index=dni_idx,
                dni_encrypted=pii_crypto.encrypt(normalized_dni, aad=event.id),
                dni_last4=dni_last4,
                full_name_encrypted=pii_crypto.encrypt(full_name, aad=event.id),
                email_encrypted=pii_crypto.encrypt(email.lower(), aad=event.id),
            )
            db.add(participant)
            await db.flush()
        return participant

    async def _issue_complimentary_pass(
        db: AsyncSession,
        *,
        event: Event,
        catalog_item: CatalogItem,
        raw_dni: str,
        full_name: str,
        email: str,
        source: str,
        promoter_id: str | None = None,
        enforce_dni_limit: bool = True,
        valid_day_scope: str | None = None,
        company_label: str | None = None,
    ) -> tuple[Order, str, str]:
        """Shared helper to atomically reserve 1 unit and issue a nominative QR (codes, guestlist, bulk)."""
        normalized_dni = normalize_dni(raw_dni)
        dni_last4 = mask_dni(normalized_dni)
        dni_idx = pii_crypto.blind_index_dni(event.tenant_id, event.id, normalized_dni)
        now = datetime.now(timezone.utc)

        async with dni_locks[f"{event.id}:{dni_idx}"]:
            if enforce_dni_limit:
                bought = await db.scalar(
                    select(func.coalesce(func.sum(OrderItem.quantity), 0))
                    .join(Order, OrderItem.order_id == Order.id)
                    .where(
                        Order.event_id == event.id,
                        Order.dni_blind_index == dni_idx,
                        OrderItem.catalog_item_id == catalog_item.id,
                        (Order.status == "PAID") | ((Order.status == "PENDING") & (Order.expires_at > now)),
                    )
                )
                if int(bought or 0) + 1 > event.max_purchases_per_dni:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"DNI limit exceeded ({event.max_purchases_per_dni} max per DNI).",
                    )

            res = await db.execute(
                update(CatalogItem)
                .where(
                    CatalogItem.id == catalog_item.id,
                    (CatalogItem.stock_total - CatalogItem.stock_reserved - CatalogItem.stock_sold) >= 1,
                )
                .values(stock_sold=CatalogItem.stock_sold + 1)
            )
            if res.rowcount != 1:
                await db.rollback()
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"No stock for {catalog_item.code}.")

            participant = await _upsert_participant(
                db,
                event=event,
                dni_idx=dni_idx,
                normalized_dni=normalized_dni,
                dni_last4=dni_last4,
                full_name=full_name,
                email=email,
            )

            order = Order(
                tenant_id=event.tenant_id,
                event_id=event.id,
                participant_id=participant.id,
                dni_blind_index=dni_idx,
                idempotency_key=f"{source.lower()}-{secrets.token_hex(12)}",
                status="PAID",
                source=source,
                promoter_id=promoter_id,
                total_cents=0,
                payment_method=source,
                payment_reference=f"{source}-{secrets.token_hex(6).upper()}",
                valid_day_scope=valid_day_scope,
                expires_at=now + timedelta(minutes=10),
                paid_at=now,
            )
            db.add(order)
            await db.flush()
            db.add(
                OrderItem(
                    order_id=order.id,
                    catalog_item_id=catalog_item.id,
                    item_code=catalog_item.code,
                    quantity=1,
                    unit_price_cents=0,
                )
            )

            entitlements = {catalog_item.code: 1}
            if catalog_item.item_type == "ENTRY" and catalog_item.code != "ENTRY":
                entitlements["ENTRY"] = 1
            elif catalog_item.interaction_type and catalog_item.code != catalog_item.interaction_type:
                entitlements[catalog_item.interaction_type] = 1

            cred_id, qr_token = await _issue_participant_qr(
                event=event,
                display_name=full_name,
                dni_last4=dni_last4,
                holder_ref_id=participant.id,
                order_id=order.id,
                entitlements=entitlements,
                dni_blind_index=dni_idx,
                valid_day_scope=valid_day_scope,
                company_label=company_label,
            )
            order.credential_id = cred_id
            order.qr_token = qr_token
            await db.commit()

            if email and email.strip():
                try:
                    starts_str = event.starts_at.strftime("%d/%m/%Y %H:%M") if event.starts_at else ""
                    qr_bytes = generate_qr_with_logo(qr_token, brand_color=event.brand_color or "#8b5cf6")
                    html_content = render_ticket_email_html(
                        event_name=event.name,
                        buyer_name=full_name,
                        dni_last4=dni_last4,
                        order_id=order.id,
                        items_summary=f"1x {catalog_item.name} ({catalog_item.code})",
                        total_soles="0.00",
                        venue=event.venue,
                        venue_address=event.venue_address,
                        starts_at_str=starts_str,
                        brand_color=event.brand_color or "#8b5cf6",
                        valid_day_scope=valid_day_scope or "",
                    )
                    subj = f"🎟️ Tu Pase Digital QR — {event.name} [{catalog_item.name}]"
                    mail_cfg = await _get_tenant_email_settings(db, event.tenant_id)
                    asyncio.create_task(send_email_async(mail_cfg, email.strip(), subj, html_content, qr_bytes))
                except Exception as exc:
                    logger.warning("Could not auto-dispatch complimentary QR email to %s: %s", email, exc)

            return order, cred_id, qr_token

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": cfg.service_name}

    @app.get("/internal/registration/events/{event_id}/credential-by-dni/{dni_blind_index}")
    async def get_credential_by_dni_internal(
        event_id: str,
        dni_blind_index: str,
        _: None = Depends(require_internal),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Lookup participant's issued credential and valid day scope by DNI blind index."""
        part = await db.scalar(
            select(Participant).where(
                Participant.event_id == event_id,
                Participant.dni_blind_index == dni_blind_index,
            )
        )
        if part is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Participant not found.")

        order = await db.scalar(
            select(Order)
            .where(
                Order.participant_id == part.id,
                Order.event_id == event_id,
                Order.status.in_(["PAID", "COMPLIMENTARY"]),
                Order.credential_id.is_not(None),
            )
            .order_by(Order.created_at.desc())
        )
        if order is None or not order.credential_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active credential found for participant.")

        return {
            "credential_id": order.credential_id,
            "order_id": order.id,
            "valid_day_scope": order.valid_day_scope,
        }

    # ------------------------------------------------------------------
    # Events & Catalog Items
    # ------------------------------------------------------------------
    @app.post("/api/v1/registration/events", response_model=EventResponse, status_code=status.HTTP_201_CREATED)
    async def create_event(
        payload: CreateEventRequest,
        actor: CurrentActor = Depends(require_admin),
        db: AsyncSession = Depends(get_db),
    ) -> EventResponse:
        if payload.ends_at <= payload.starts_at:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="ends_at must be after starts_at.")

        existing = await db.scalar(
            select(Event).where(Event.tenant_id == actor.tenant_id, Event.slug == payload.slug)
        )
        if existing is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Event slug already exists in tenant.")

        event = Event(
            tenant_id=actor.tenant_id,
            name=payload.name,
            slug=payload.slug,
            venue=payload.venue,
            venue_address=payload.venue_address,
            description=payload.description,
            brand_color=payload.brand_color,
            timezone_name=payload.timezone_name,
            banner_image_url=payload.banner_image_url,
            logo_url=payload.logo_url,
            map_coordinates=payload.map_coordinates,
            starts_at=payload.starts_at,
            ends_at=payload.ends_at,
            max_purchases_per_dni=payload.max_purchases_per_dni,
        )
        db.add(event)
        await db.commit()

        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="EVENT_CREATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event.id,
            metadata={"max_purchases_per_dni": event.max_purchases_per_dni, "venue": event.venue},
        )
        return _event_to_response(event)

    async def _resolve_event(event_id: str, actor: CurrentActor, db: AsyncSession) -> Event:
        if actor.role == Role.SUPERADMIN:
            event = await db.scalar(select(Event).where(Event.id == event_id))
        else:
            event = await db.scalar(select(Event).where(Event.id == event_id, Event.tenant_id == actor.tenant_id))
        if event is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found.")
        return event

    @app.patch("/api/v1/registration/events/{event_id}", response_model=EventResponse)
    async def update_event_details(
        event_id: str,
        payload: UpdateEventDetailsRequest,
        actor: CurrentActor = Depends(require_admin),
        db: AsyncSession = Depends(get_db),
    ) -> EventResponse:
        event = await _resolve_event(event_id, actor, db)

        if payload.name is not None:
            event.name = payload.name
        if payload.venue is not None:
            event.venue = payload.venue
        if payload.venue_address is not None:
            event.venue_address = payload.venue_address
        if payload.description is not None:
            event.description = payload.description
        if payload.brand_color is not None:
            event.brand_color = payload.brand_color
        if payload.banner_image_url is not None:
            event.banner_image_url = payload.banner_image_url
        if payload.logo_url is not None:
            event.logo_url = payload.logo_url
        if payload.map_coordinates is not None:
            event.map_coordinates = payload.map_coordinates
        if payload.max_purchases_per_dni is not None:
            event.max_purchases_per_dni = payload.max_purchases_per_dni
        if payload.timezone_name is not None and payload.timezone_name.strip():
            event.timezone_name = payload.timezone_name.strip()
        if payload.is_active is not None:
            event.is_active = payload.is_active

        await db.commit()

        return _event_to_response(event)

    @app.patch("/api/v1/registration/events/{event_id}/dni-limit", response_model=EventResponse)
    async def update_event_dni_limit(
        event_id: str,
        payload: UpdateEventLimitRequest,
        actor: CurrentActor = Depends(require_admin),
        db: AsyncSession = Depends(get_db),
    ) -> EventResponse:
        event = await _resolve_event(event_id, actor, db)
        event.max_purchases_per_dni = payload.max_purchases_per_dni
        await db.commit()

        await audit.record(
            tenant_id=event.tenant_id,
            service=cfg.service_name,
            action="EVENT_DNI_LIMIT_UPDATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event.id,
            metadata={"max_purchases_per_dni": event.max_purchases_per_dni},
        )
        return _event_to_response(event)

    @app.get("/api/v1/registration/events", response_model=list[EventResponse])
    async def list_tenant_events(
        actor: CurrentActor = Depends(require_any_staff),
        db: AsyncSession = Depends(get_db),
    ) -> list[EventResponse]:
        if actor.role == Role.SUPERADMIN:
            events = (await db.scalars(select(Event).order_by(Event.created_at.desc()))).all()
        else:
            events = (
                await db.scalars(select(Event).where(Event.tenant_id == actor.tenant_id).order_by(Event.created_at.desc()))
            ).all()
        return [_event_to_response(e) for e in events]

    @app.get("/api/v1/registration/public/events", response_model=list[EventResponse])
    async def list_public_active_events(db: AsyncSession = Depends(get_db)) -> list[EventResponse]:
        events = (
            await db.scalars(select(Event).where(Event.is_active.is_(True)).order_by(Event.created_at.desc()))
        ).all()
        return [_event_to_response(e) for e in events]

    @app.post(
        "/api/v1/registration/events/{event_id}/items",
        response_model=CatalogItemResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_catalog_item(
        event_id: str,
        payload: CreateCatalogItemRequest,
        actor: CurrentActor = Depends(require_admin),
        db: AsyncSession = Depends(get_db),
    ) -> CatalogItemResponse:
        event = await _resolve_event(event_id, actor, db)

        existing = await db.scalar(
            select(CatalogItem).where(CatalogItem.event_id == event_id, CatalogItem.code == payload.code)
        )
        if existing is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Item code already exists in event.")

        item = CatalogItem(
            event_id=event.id,
            tenant_id=event.tenant_id,
            code=payload.code,
            name=payload.name,
            item_type=payload.item_type.value,
            artist_name=payload.artist_name or "",
            interaction_type=payload.interaction_type or "",
            description=payload.description or "",
            valid_date=(payload.valid_date or "").strip(),
            price_cents=payload.price_cents,
            stock_total=payload.stock_total,
        )
        db.add(item)
        await db.commit()

        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="CATALOG_ITEM_CREATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="catalog_item",
            resource_id=item.id,
            metadata={"code": item.code, "price_cents": item.price_cents, "stock_total": item.stock_total},
        )
        return _item_to_response(item)

    @app.get("/api/v1/registration/events/{event_id}/items", response_model=list[CatalogItemResponse])
    async def list_public_catalog_items(event_id: str, db: AsyncSession = Depends(get_db)) -> list[CatalogItemResponse]:
        items = (await db.scalars(select(CatalogItem).where(CatalogItem.event_id == event_id))).all()
        return [_item_to_response(i) for i in items]

    @app.patch("/api/v1/registration/events/{event_id}/items/{item_id}", response_model=CatalogItemResponse)
    async def update_catalog_item(
        event_id: str,
        item_id: str,
        payload: UpdateCatalogItemRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> CatalogItemResponse:
        """Update name, item_type, price or stock of an active catalog item."""
        event = await _resolve_event(event_id, actor, db)

        item = await db.scalar(select(CatalogItem).where(CatalogItem.id == item_id, CatalogItem.event_id == event.id))
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Catalog item not found.")

        if payload.name is not None:
            item.name = payload.name
        if payload.item_type is not None:
            item.item_type = payload.item_type.value
        if payload.artist_name is not None:
            item.artist_name = payload.artist_name
        if payload.interaction_type is not None:
            item.interaction_type = payload.interaction_type
        if payload.description is not None:
            item.description = payload.description
        if payload.valid_date is not None:
            item.valid_date = payload.valid_date.strip()
        if payload.price_cents is not None:
            item.price_cents = payload.price_cents
        if payload.stock_total is not None:
            committed_stock = item.stock_sold + item.stock_reserved
            if payload.stock_total < committed_stock:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"No puedes reducir el stock total a {payload.stock_total} porque ya existen {item.stock_sold} vendidos y {item.stock_reserved} reservados (mínimo permitido: {committed_stock}).",
                )
            item.stock_total = payload.stock_total

        await db.commit()

        await audit.record(
            tenant_id=event.tenant_id,
            service=cfg.service_name,
            action="CATALOG_ITEM_UPDATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="catalog_item",
            resource_id=item.id,
            metadata={"code": item.code, "price_cents": item.price_cents, "stock_total": item.stock_total},
        )
        return _item_to_response(item)

    @app.delete("/api/v1/registration/events/{event_id}/items/{item_id}")
    async def delete_catalog_item(
        event_id: str,
        item_id: str,
        actor: CurrentActor = Depends(require_admin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Delete an unused catalog item with 0 sold and 0 reserved (Admin only)."""
        event = await _resolve_event(event_id, actor, db)
        item = await db.scalar(select(CatalogItem).where(CatalogItem.id == item_id, CatalogItem.event_id == event.id))
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Catalog item not found.")

        item = await db.scalar(select(CatalogItem).where(CatalogItem.id == item_id, CatalogItem.event_id == event.id))
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Catalog item not found.")

        if item.stock_sold > 0 or item.stock_reserved > 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"No se puede eliminar '{item.code}' porque ya tiene {item.stock_sold} vendidas o {item.stock_reserved} reservadas. Puedes editar su stock a 0.",
            )

        has_codes = await db.scalar(select(CourtesyCode.id).where(CourtesyCode.catalog_item_id == item.id).limit(1))
        if has_codes:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"No se puede eliminar '{item.code}' porque tiene códigos de cortesía vinculados.",
            )

        await db.delete(item)
        await db.commit()

        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="CATALOG_ITEM_DELETED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="catalog_item",
            resource_id=item.id,
            metadata={"code": item.code},
        )
        return {"status": "deleted", "item_id": item_id}

    # ------------------------------------------------------------------
    # Online Checkout & Payment Webhooks
    # ------------------------------------------------------------------
    @app.post(
        "/api/v1/registration/events/{event_id}/orders",
        response_model=OrderResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_participant_order(
        event_id: str,
        payload: CreateOrderRequest,
        request: Request,
        idempotency_key: str = Header(..., min_length=8, max_length=128),
        db: AsyncSession = Depends(get_db),
    ) -> OrderResponse:
        event = await db.scalar(select(Event).where(Event.id == event_id, Event.is_active.is_(True)))
        if event is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active event not found.")

        try:
            normalized_dni = normalize_dni(payload.dni)
            dni_last4 = mask_dni(normalized_dni)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

        dni_idx = pii_crypto.blind_index_dni(event.tenant_id, event.id, normalized_dni)
        async with dni_locks[f"{event.id}:{dni_idx}"]:
            existing_order = await db.scalar(
                select(Order).where(Order.event_id == event.id, Order.idempotency_key == idempotency_key)
            )
            if existing_order is not None:
                return OrderResponse(
                    order_id=existing_order.id,
                    event_id=existing_order.event_id,
                    tenant_id=existing_order.tenant_id,
                    status=existing_order.status,
                    total_cents=existing_order.total_cents,
                    dni_last4=dni_last4,
                    expires_at=existing_order.expires_at,
                    checkout_url=f"/checkout/{existing_order.id}",
                    credential_id=existing_order.credential_id,
                    qr_token=existing_order.qr_token,
                )

            now = datetime.now(timezone.utc)
            requested_by_item: dict[str, int] = defaultdict(int)
            for req_item in payload.items:
                requested_by_item[req_item.item_id] += req_item.quantity

            existing_qty_rows = (
                await db.execute(
                    select(OrderItem.catalog_item_id, func.coalesce(func.sum(OrderItem.quantity), 0))
                    .join(Order, OrderItem.order_id == Order.id)
                    .where(
                        Order.event_id == event.id,
                        Order.dni_blind_index == dni_idx,
                        (Order.status == "PAID") | ((Order.status == "PENDING") & (Order.expires_at > now)),
                    )
                    .group_by(OrderItem.catalog_item_id)
                )
            ).all()
            already_bought = {row[0]: int(row[1]) for row in existing_qty_rows}

            catalog_map: dict[str, CatalogItem] = {}
            total_cents = 0
            for item_id, req_qty in requested_by_item.items():
                catalog_item = await db.scalar(
                    select(CatalogItem).where(CatalogItem.id == item_id, CatalogItem.event_id == event.id)
                )
                if catalog_item is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail=f"Catalog item '{item_id}' not found for event.",
                    )
                if already_bought.get(item_id, 0) + req_qty > event.max_purchases_per_dni:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=(
                            f"DNI limit exceeded for '{catalog_item.code}'. "
                            f"Max allowed per DNI is {event.max_purchases_per_dni}."
                        ),
                    )
                catalog_map[item_id] = catalog_item
                total_cents += catalog_item.price_cents * req_qty

            for item_id, req_qty in requested_by_item.items():
                res = await db.execute(
                    update(CatalogItem)
                    .where(
                        CatalogItem.id == item_id,
                        CatalogItem.event_id == event.id,
                        (CatalogItem.stock_total - CatalogItem.stock_reserved - CatalogItem.stock_sold) >= req_qty,
                    )
                    .values(stock_reserved=CatalogItem.stock_reserved + req_qty)
                )
                if res.rowcount != 1:
                    item_code = catalog_map[item_id].code
                    await db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Insufficient stock for item '{item_code}'.",
                    )

            participant = await _upsert_participant(
                db,
                event=event,
                dni_idx=dni_idx,
                normalized_dni=normalized_dni,
                dni_last4=dni_last4,
                full_name=payload.full_name,
                email=payload.email,
            )

            expires_at = now + timedelta(minutes=cfg.reservation_ttl_minutes)
            order = Order(
                tenant_id=event.tenant_id,
                event_id=event.id,
                participant_id=participant.id,
                dni_blind_index=dni_idx,
                idempotency_key=idempotency_key,
                status="PENDING",
                source="ONLINE",
                promoter_id=payload.promoter_id,
                payment_method=payload.payment_method,
                total_cents=total_cents,
                expires_at=expires_at,
            )
            db.add(order)
            await db.flush()

            order_items_list: list[OrderItem] = []
            for item_id, req_qty in requested_by_item.items():
                ci = catalog_map[item_id]
                oi = OrderItem(
                    order_id=order.id,
                    catalog_item_id=ci.id,
                    item_code=ci.code,
                    quantity=req_qty,
                    unit_price_cents=ci.price_cents,
                )
                db.add(oi)
                order_items_list.append(oi)

            # Generate Gateway Checkout Session
            base_url = _resolve_public_base_url(request)
            gw_conf = await _get_gateway_config(db, event.tenant_id, event.id)
            checkout_url = f"/checkout/{order.id}"

            if payload.payment_method == "MERCADOPAGO":
                mp_res = await MercadoPagoGateway.create_preference(
                    order, event, order_items_list, payload.full_name, payload.email, gw_conf, base_url
                )
                checkout_url = mp_res.get("checkout_url") or checkout_url
                order.gateway_response_json = json.dumps(mp_res)
            elif payload.payment_method == "IZIPAY":
                iz_res = await IzipayGateway.create_payment_session(
                    order, event, order_items_list, payload.full_name, payload.email, dni_last4, gw_conf, base_url
                )
                checkout_url = iz_res.get("checkout_url") or checkout_url
                order.gateway_response_json = json.dumps(iz_res)
            elif payload.payment_method == "YAPE":
                yape_info = YapeGateway.generate_yape_details(order, event, gw_conf)
                checkout_url = f"/checkout/yape?order_id={order.id}"
                order.gateway_response_json = json.dumps(yape_info)
            else:
                checkout_url = f"/checkout/demo?order_id={order.id}"

            order.checkout_url = checkout_url
            await db.commit()

            return OrderResponse(
                order_id=order.id,
                event_id=order.event_id,
                tenant_id=order.tenant_id,
                status=order.status,
                total_cents=order.total_cents,
                dni_last4=participant.dni_last4,
                expires_at=order.expires_at,
                checkout_url=order.checkout_url,
            )

    async def _complete_paid_order(
        db: AsyncSession,
        order: Order,
        payment_reference: str,
        payment_method: str | None = None,
    ) -> dict[str, str | None]:
        """Atomically transition an order to PAID, shift inventory, and issue signed QR ticket."""
        if order.status == "PAID":
            return {
                "order_id": order.id,
                "status": order.status,
                "credential_id": order.credential_id,
                "qr_token": order.qr_token,
            }

        order_items = (await db.scalars(select(OrderItem).where(OrderItem.order_id == order.id))).all()
        for oi in order_items:
            await db.execute(
                update(CatalogItem)
                .where(CatalogItem.id == oi.catalog_item_id)
                .values(
                    stock_reserved=CatalogItem.stock_reserved - oi.quantity,
                    stock_sold=CatalogItem.stock_sold + oi.quantity,
                )
            )

        event = await db.scalar(select(Event).where(Event.id == order.event_id))
        participant = await db.scalar(select(Participant).where(Participant.id == order.participant_id))
        assert event is not None and participant is not None

        catalogs = (await db.scalars(select(CatalogItem).where(CatalogItem.event_id == event.id))).all()
        cat_by_code = {c.code: c for c in catalogs}

        entitlements: dict[str, int] = defaultdict(int)
        item_valid_dates: list[str] = []
        for oi in order_items:
            entitlements[oi.item_code] += oi.quantity
            it = cat_by_code.get(oi.item_code)
            if it and it.item_type == "ENTRY" and oi.item_code != "ENTRY":
                entitlements["ENTRY"] += oi.quantity
            elif it and it.interaction_type and oi.item_code != it.interaction_type:
                entitlements[it.interaction_type] += oi.quantity
            vd = (getattr(it, "valid_date", "") or "").strip() if it else ""
            if vd:
                entitlements[f"DAY_{vd}"] = max(entitlements.get(f"DAY_{vd}", 0), oi.quantity)
                if vd not in item_valid_dates:
                    item_valid_dates.append(vd)

        if item_valid_dates and not getattr(order, "valid_day_scope", None):
            order.valid_day_scope = ", ".join(item_valid_dates)[:60]

        display_name = pii_crypto.decrypt(participant.full_name_encrypted, aad=event.id)
        credential_id, qr_token = await _issue_participant_qr(
            event, display_name, participant.dni_last4, participant.id, order.id, dict(entitlements),
            valid_day_scope=getattr(order, "valid_day_scope", None),
        )

        order.status = "PAID"
        order.payment_reference = payment_reference
        if payment_method:
            order.payment_method = payment_method
        order.paid_at = datetime.now(timezone.utc)
        order.credential_id = credential_id
        order.qr_token = qr_token

        db.add(
            OutboxEvent(
                tenant_id=order.tenant_id,
                event_type="OrderPaid",
                payload_json=json.dumps(
                    {
                        "order_id": order.id,
                        "event_id": order.event_id,
                        "credential_id": credential_id,
                        "entitlements": dict(entitlements),
                    }
                ),
                published=True,
            )
        )
        await db.commit()

        await audit.record(
            tenant_id=order.tenant_id,
            service=cfg.service_name,
            action="ORDER_PAID_QR_ISSUED",
            actor_id=participant.id,
            actor_role="PARTICIPANT",
            resource_type="order",
            resource_id=order.id,
            metadata={"credential_id": credential_id, "entitlements": dict(entitlements)},
        )

        # Auto-dispatch official tickets email with styled QR
        try:
            buyer_email = pii_crypto.decrypt(participant.email_encrypted, aad=event.id)
            buyer_name = display_name
            items_str = ", ".join(f"{oi.quantity}x {oi.item_code}" for oi in order_items) or "Entrada"
            soles_str = f"{(order.total_cents / 100):.2f}"
            starts_str = event.starts_at.strftime("%d/%m/%Y %H:%M") if event.starts_at else ""
            qr_bytes = generate_qr_with_logo(qr_token, brand_color=event.brand_color or "#8b5cf6")
            html_content = render_ticket_email_html(
                event_name=event.name,
                buyer_name=buyer_name,
                dni_last4=participant.dni_last4,
                order_id=order.id,
                items_summary=items_str,
                total_soles=soles_str,
                venue=event.venue,
                venue_address=event.venue_address,
                starts_at_str=starts_str,
                brand_color=event.brand_color or "#8b5cf6",
                valid_day_scope=getattr(order, "valid_day_scope", None) or "",
            )
            subj = f"🎟️ Tus Entradas — {event.name} [Orden {order.id[:8]}]"
            mail_cfg = await _get_tenant_email_settings(db, event.tenant_id)
            asyncio.create_task(send_email_async(mail_cfg, buyer_email, subj, html_content, qr_bytes))
        except Exception as exc:
            logger.warning("Could not auto-dispatch ticket email for order %s: %s", order.id, exc)

        return {
            "order_id": order.id,
            "status": order.status,
            "credential_id": credential_id,
            "qr_token": qr_token,
        }

    def _decrypt_smtp_secret(enc: str) -> str:
        if not enc:
            return ""
        try:
            return pii_crypto.decrypt(enc, aad="smtp")
        except Exception:
            return ""

    async def _get_tenant_email_settings(db: AsyncSession, tenant_id: str):
        cfg_row = await db.scalar(select(TenantEmailConfig).where(TenantEmailConfig.tenant_id == tenant_id))
        if cfg_row and cfg_row.smtp_enabled and (
            cfg_row.smtp_host or cfg_row.connection_mode in ("GRAPH_API", "GMAIL_API", "SMTP_OAUTH2", "CUSTOM_API")
        ):
            return SimpleNamespace(
                email_provider=cfg_row.email_provider or "OTHER",
                connection_mode=cfg_row.connection_mode or "SMTP_BASIC",
                smtp_host=cfg_row.smtp_host,
                smtp_port=cfg_row.smtp_port,
                smtp_user=cfg_row.smtp_user,
                smtp_password=_decrypt_smtp_secret(cfg_row.smtp_password_encrypted),
                smtp_from_email=cfg_row.smtp_from_email,
                smtp_from_name=cfg_row.smtp_from_name,
                smtp_use_tls=cfg_row.smtp_use_tls,
                smtp_use_ssl=cfg_row.smtp_use_ssl,
                oauth_tenant_id=cfg_row.oauth_tenant_id or "",
                oauth_client_id=cfg_row.oauth_client_id or "",
                oauth_client_secret=_decrypt_smtp_secret(cfg_row.oauth_client_secret_encrypted),
                oauth_refresh_token=_decrypt_smtp_secret(cfg_row.oauth_refresh_token_encrypted),
                api_provider_preset=cfg_row.api_provider_preset or "RESEND",
                api_endpoint_url=cfg_row.api_endpoint_url or "",
                api_key=_decrypt_smtp_secret(cfg_row.api_key_encrypted),
                data_dir=cfg.data_dir,
            )
        return cfg

    async def _get_gateway_config(
        db: AsyncSession, tenant_id: str, event_id: str | None = None
    ) -> PaymentGatewayConfig:
        stmt = select(PaymentGatewayConfig).where(PaymentGatewayConfig.tenant_id == tenant_id)
        if event_id:
            stmt = stmt.where((PaymentGatewayConfig.event_id == event_id) | (PaymentGatewayConfig.event_id.is_(None)))
            stmt = stmt.order_by(PaymentGatewayConfig.event_id.desc())
        else:
            stmt = stmt.where(PaymentGatewayConfig.event_id.is_(None))
        conf = await db.scalar(stmt)
        if conf is None:
            conf = PaymentGatewayConfig(
                tenant_id=tenant_id,
                event_id=event_id,
                mp_enabled=False,
                mp_public_key="",
                mp_access_token="",
                mp_webhook_secret="",
                mp_sandbox=True,
                izipay_enabled=False,
                izipay_merchant_id="",
                izipay_public_key="",
                izipay_sha256_key="",
                izipay_sandbox=True,
                yape_enabled=True,
                yape_provider="IZIPAY",
                yape_phone_number="",
                yape_recipient_name="",
            )
            db.add(conf)
            await db.flush()
        return conf

    def _mask_secret(val: str) -> str:
        if not val:
            return ""
        if len(val) <= 8:
            return "***"
        return f"{val[:4]}...{val[-4:]}"

    def _config_to_response(conf: PaymentGatewayConfig) -> PaymentGatewayConfigResponse:
        return PaymentGatewayConfigResponse(
            tenant_id=conf.tenant_id,
            event_id=conf.event_id,
            mp_enabled=conf.mp_enabled,
            mp_public_key=conf.mp_public_key,
            mp_has_token=bool(conf.mp_access_token),
            mp_token_masked=_mask_secret(conf.mp_access_token),
            mp_has_webhook_secret=bool(conf.mp_webhook_secret),
            mp_sandbox=conf.mp_sandbox,
            izipay_enabled=conf.izipay_enabled,
            izipay_merchant_id=conf.izipay_merchant_id,
            izipay_public_key=conf.izipay_public_key,
            izipay_has_sha256_key=bool(conf.izipay_sha256_key),
            izipay_sandbox=conf.izipay_sandbox,
            yape_enabled=conf.yape_enabled,
            yape_provider=conf.yape_provider,
            yape_phone_number=conf.yape_phone_number,
            yape_recipient_name=conf.yape_recipient_name,
            updated_at=conf.updated_at,
        )

    # -------------------------------------------------------------------------
    # Payment Gateway Configuration Endpoints (Admin / SuperAdmin)
    # -------------------------------------------------------------------------
    @app.get("/api/v1/registration/events/{event_id}/payment-config", response_model=PaymentGatewayConfigResponse)
    async def get_payment_gateway_config(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> PaymentGatewayConfigResponse:
        event = await db.scalar(select(Event).where(Event.id == event_id))
        if event is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found.")
        if actor.role != Role.SUPERADMIN and event.tenant_id != actor.tenant_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access forbidden.")

        conf = await _get_gateway_config(db, event.tenant_id, event.id)
        return _config_to_response(conf)

    @app.put("/api/v1/registration/events/{event_id}/payment-config", response_model=PaymentGatewayConfigResponse)
    async def update_payment_gateway_config(
        event_id: str,
        payload: UpdatePaymentGatewayConfigRequest,
        actor: CurrentActor = Depends(require_admin_or_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> PaymentGatewayConfigResponse:
        event = await db.scalar(select(Event).where(Event.id == event_id))
        if event is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found.")
        if actor.role != Role.SUPERADMIN and event.tenant_id != actor.tenant_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access forbidden.")

        conf = await _get_gateway_config(db, event.tenant_id, event.id)

        # Update Mercado Pago fields
        conf.mp_enabled = payload.mp_enabled
        conf.mp_public_key = payload.mp_public_key.strip()
        if payload.mp_access_token and not payload.mp_access_token.startswith("***"):
            conf.mp_access_token = payload.mp_access_token.strip()
        if payload.mp_webhook_secret and not payload.mp_webhook_secret.startswith("***"):
            conf.mp_webhook_secret = payload.mp_webhook_secret.strip()
        conf.mp_sandbox = payload.mp_sandbox

        # Update Izipay fields
        conf.izipay_enabled = payload.izipay_enabled
        conf.izipay_merchant_id = payload.izipay_merchant_id.strip()
        conf.izipay_public_key = payload.izipay_public_key.strip()
        if payload.izipay_sha256_key and not payload.izipay_sha256_key.startswith("***"):
            conf.izipay_sha256_key = payload.izipay_sha256_key.strip()
        conf.izipay_sandbox = payload.izipay_sandbox

        # Update Yape fields
        conf.yape_enabled = payload.yape_enabled
        conf.yape_provider = payload.yape_provider
        conf.yape_phone_number = payload.yape_phone_number.strip()
        conf.yape_recipient_name = payload.yape_recipient_name.strip()
        conf.updated_at = datetime.now(timezone.utc)

        await db.commit()

        await audit.record(
            tenant_id=event.tenant_id,
            service=cfg.service_name,
            action="PAYMENT_GATEWAY_CONFIG_UPDATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="payment_gateway_config",
            resource_id=conf.id,
            metadata={"mp_enabled": conf.mp_enabled, "izipay_enabled": conf.izipay_enabled, "yape_enabled": conf.yape_enabled},
        )
        return _config_to_response(conf)

    @app.get("/api/v1/registration/events/{event_id}/public-payment-methods", response_model=PublicPaymentMethodsResponse)
    async def get_public_payment_methods(
        event_id: str,
        db: AsyncSession = Depends(get_db),
    ) -> PublicPaymentMethodsResponse:
        """Public endpoint allowing the checkout page to discover available gateways."""
        event = await db.scalar(select(Event).where(Event.id == event_id))
        if event is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found.")

        conf = await _get_gateway_config(db, event.tenant_id, event.id)
        return PublicPaymentMethodsResponse(
            mercadopago_enabled=conf.mp_enabled,
            mp_public_key=conf.mp_public_key,
            mp_sandbox=conf.mp_sandbox,
            izipay_enabled=conf.izipay_enabled,
            izipay_public_key=conf.izipay_public_key,
            izipay_merchant_id=conf.izipay_merchant_id,
            izipay_sandbox=conf.izipay_sandbox,
            yape_enabled=conf.yape_enabled,
            yape_provider=conf.yape_provider,
            yape_phone_number=conf.yape_phone_number,
            yape_recipient_name=conf.yape_recipient_name or event.name,
            demo_enabled=True,
        )

    # -------------------------------------------------------------------------
    # Initiate Payment & Yape Confirmation Endpoints
    # -------------------------------------------------------------------------
    @app.post("/api/v1/registration/orders/{order_id}/initiate-payment", response_model=InitiatePaymentResponse)
    async def initiate_order_payment(
        order_id: str,
        payload: InitiatePaymentRequest,
        request: Request,
        db: AsyncSession = Depends(get_db),
    ) -> InitiatePaymentResponse:
        order = await db.scalar(select(Order).where(Order.id == order_id))
        if order is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Order not found.")

        if order.status == "PAID":
            return InitiatePaymentResponse(
                order_id=order.id,
                event_id=order.event_id,
                payment_method=order.payment_method,
                status=order.status,
                total_cents=order.total_cents,
                credential_id=order.credential_id,
                qr_token=order.qr_token,
            )

        event = await db.scalar(select(Event).where(Event.id == order.event_id))
        assert event is not None
        participant = await db.scalar(select(Participant).where(Participant.id == order.participant_id))
        assert participant is not None
        order_items = (await db.scalars(select(OrderItem).where(OrderItem.order_id == order.id))).all()

        base_url = _resolve_public_base_url(request)
        conf = await _get_gateway_config(db, event.tenant_id, event.id)
        full_name = pii_crypto.decrypt(participant.full_name_encrypted, aad=event.id)
        email = pii_crypto.decrypt(participant.email_encrypted, aad=event.id)

        order.payment_method = payload.payment_method

        if payload.payment_method == "MERCADOPAGO":
            mp_res = await MercadoPagoGateway.create_preference(
                order, event, list(order_items), full_name, email, conf, base_url
            )
            checkout_url = mp_res.get("checkout_url")
            order.checkout_url = checkout_url
            order.gateway_response_json = json.dumps(mp_res)
            await db.commit()

            return InitiatePaymentResponse(
                order_id=order.id,
                event_id=order.event_id,
                payment_method=payload.payment_method,
                status=order.status,
                total_cents=order.total_cents,
                checkout_url=checkout_url,
                init_point=mp_res.get("init_point"),
            )

        if payload.payment_method == "IZIPAY":
            iz_res = await IzipayGateway.create_payment_session(
                order, event, list(order_items), full_name, email, participant.dni_last4, conf, base_url
            )
            checkout_url = iz_res.get("checkout_url")
            order.checkout_url = checkout_url
            order.gateway_response_json = json.dumps(iz_res)
            await db.commit()

            return InitiatePaymentResponse(
                order_id=order.id,
                event_id=order.event_id,
                payment_method=payload.payment_method,
                status=order.status,
                total_cents=order.total_cents,
                checkout_url=checkout_url,
                form_token=iz_res.get("form_token"),
            )

        if payload.payment_method == "YAPE":
            yape_info = YapeGateway.generate_yape_details(order, event, conf)
            order.gateway_response_json = json.dumps(yape_info)
            await db.commit()

            return InitiatePaymentResponse(
                order_id=order.id,
                event_id=order.event_id,
                payment_method=payload.payment_method,
                status=order.status,
                total_cents=order.total_cents,
                yape_qr_data=yape_info["yape_qr_data"],
                yape_phone=yape_info["yape_phone"],
                yape_recipient=yape_info["yape_recipient"],
                reference_code=yape_info["reference_code"],
            )

        # DEMO Mode: instantly approve
        paid_res = await _complete_paid_order(db, order, f"DEMO-{order.id[:8].upper()}", "DEMO")
        return InitiatePaymentResponse(
            order_id=order.id,
            event_id=order.event_id,
            payment_method="DEMO",
            status="PAID",
            total_cents=order.total_cents,
            credential_id=paid_res.get("credential_id"),
            qr_token=paid_res.get("qr_token"),
        )

    @app.post("/api/v1/registration/orders/{order_id}/confirm-yape")
    async def confirm_yape_payment(
        order_id: str,
        payload: YapeConfirmRequest,
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Confirm a Yape transaction by submitting the operation number."""
        order = await db.scalar(select(Order).where(Order.id == order_id))
        if order is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Order not found.")

        op_num = payload.operation_number.strip().upper()
        res = await _complete_paid_order(db, order, f"YAPE-OP-{op_num}", "YAPE")
        return {
            "ok": True,
            "order_id": order.id,
            "status": "PAID",
            "operation_number": op_num,
            "credential_id": res.get("credential_id"),
            "qr_token": res.get("qr_token"),
        }

    # -------------------------------------------------------------------------
    # Webhooks: Mercado Pago & Izipay
    # -------------------------------------------------------------------------
    @app.post("/api/v1/registration/webhooks/mercadopago")
    async def handle_mercadopago_webhook(
        request: Request,
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Handle Mercado Pago Webhook / IPN notifications."""
        body_bytes = await request.body()
        try:
            body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        except Exception:
            body = {}

        action = body.get("action") or body.get("type")
        data = body.get("data") or {}
        payment_id = str(data.get("id") or body.get("id") or "")

        # Mercado Pago sends payment notification
        if payment_id:
            # Look up order if external_reference is in notification
            ext_ref = body.get("external_reference") or data.get("external_reference")
            if ext_ref:
                order = await db.scalar(select(Order).where(Order.id == ext_ref))
                if order and order.status != "PAID":
                    await _complete_paid_order(db, order, f"MP-{payment_id}", "MERCADOPAGO")
                    return {"ok": True, "status": "processed", "order_id": order.id}

        return {"ok": True, "status": "received"}

    @app.post("/api/v1/registration/webhooks/izipay")
    async def handle_izipay_webhook(
        request: Request,
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Handle Izipay IPN notifications."""
        body_bytes = await request.body()
        try:
            body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        except Exception:
            body = {}

        kr_answer = body.get("kr-answer", {})
        order_details = kr_answer.get("orderDetails", {})
        order_id = order_details.get("orderId")
        order_status = kr_answer.get("orderStatus")

        if order_id and order_status == "PAID":
            order = await db.scalar(select(Order).where(Order.id == order_id))
            if order and order.status != "PAID":
                trans = kr_answer.get("transactions", [{}])[0]
                tx_uuid = trans.get("uuid") or f"IZI-{int(datetime.now(timezone.utc).timestamp())}"
                await _complete_paid_order(db, order, f"IZIPAY-{tx_uuid}", "IZIPAY")
                return {"ok": True, "status": "processed", "order_id": order.id}

        return {"ok": True, "status": "received"}

    @app.post("/api/v1/registration/webhooks/payment")
    async def handle_payment_webhook(
        request: Request,
        x_webhook_signature: str | None = Header(default=None),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str | None]:
        raw_body = await request.body()
        if not x_webhook_signature or not verify_webhook_signature(
            raw_body, x_webhook_signature, cfg.payment_webhook_secret
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid payment webhook HMAC signature.",
            )

        payload = PaymentWebhookPayload.model_validate_json(raw_body)
        order = await db.scalar(select(Order).where(Order.id == payload.order_id))
        if order is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Order not found.")

        if order.status == "PAID":
            return {
                "order_id": order.id,
                "status": order.status,
                "credential_id": order.credential_id,
                "qr_token": order.qr_token,
            }

        order_items = (await db.scalars(select(OrderItem).where(OrderItem.order_id == order.id))).all()
        if payload.status == "FAILED":
            if order.status == "PENDING":
                order.status = "FAILED"
                for oi in order_items:
                    await db.execute(
                        update(CatalogItem)
                        .where(CatalogItem.id == oi.catalog_item_id)
                        .values(stock_reserved=CatalogItem.stock_reserved - oi.quantity)
                    )
                await db.commit()

            return {"order_id": order.id, "status": order.status, "credential_id": None, "qr_token": None}

        return await _complete_paid_order(db, order, payload.payment_reference)

    @app.get("/api/v1/registration/orders/{order_id}", response_model=OrderResponse)
    async def get_order_by_dni(
        order_id: str,
        dni: str = Query(..., min_length=6, max_length=20),
        db: AsyncSession = Depends(get_db),
    ) -> OrderResponse:
        order = await db.scalar(select(Order).where(Order.id == order_id))
        if order is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Order not found.")
        expected_idx = pii_crypto.blind_index_dni(order.tenant_id, order.event_id, dni)
        if expected_idx != order.dni_blind_index:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="DNI mismatch for order.")
        return OrderResponse(
            order_id=order.id,
            event_id=order.event_id,
            tenant_id=order.tenant_id,
            status=order.status,
            total_cents=order.total_cents,
            dni_last4=mask_dni(dni),
            expires_at=order.expires_at,
            checkout_url=f"/checkout/{order.id}",
            credential_id=order.credential_id,
            qr_token=order.qr_token,
        )

    # ------------------------------------------------------------------
    # RR.PP. Promoters & Courtesy Code Batches
    # ------------------------------------------------------------------
    @app.post(
        "/api/v1/registration/events/{event_id}/promoters",
        response_model=PromoterStatsResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_promoter(
        event_id: str,
        payload: CreatePromoterRequest,
        request: Request,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> PromoterStatsResponse:
        event = await _resolve_event(event_id, actor, db)
        clean_prefix = payload.code_prefix.strip().upper()
        existing = await db.scalar(
            select(Promoter).where(Promoter.event_id == event_id, Promoter.code_prefix == clean_prefix)
        )
        if existing is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Promoter prefix already exists.")

        prom = Promoter(
            tenant_id=event.tenant_id,
            event_id=event.id,
            name=payload.name.strip(),
            code_prefix=clean_prefix,
            email=payload.email.lower().strip(),
            is_active=True,
        )
        db.add(prom)
        await db.commit()


        if prom.email:
            base_url = _resolve_public_base_url(request)
            mail_cfg = await _get_tenant_email_settings(db, event.tenant_id)
            prom_html = (
                f"<div style='font-family:sans-serif;max-width:580px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;'>"
                f"<h2 style='color:#f59e0b;margin-top:0;'>🎟️ Bienvenido Promotor RR.PP. — {event.name}</h2>"
                f"<p>Hola <strong>{prom.name}</strong>, ya estás registrado como promotor oficial RR.PP. con el prefijo <code>{prom.code_prefix}</code>.</p>"
                f"<hr style='border:none;border-top:1px solid #e2e8f0;margin:16px 0;' />"
                f"<h3 style='font-size:15px;color:#0f172a;margin-bottom:8px;'>📘 Manual Resumido — Códigos Nominativos</h3>"
                f"<ol style='font-size:13px;color:#334155;padding-left:18px;line-height:1.6;'>"
                f"<li>Recibirás lotes de códigos nominativos con tu prefijo (<code>{prom.code_prefix}-XXXX</code>).</li>"
                f"<li>Entrega un código único a cada invitado o cliente.</li>"
                f"<li>Tu invitado debe ingresar a <a href='{base_url}/comprar'>{base_url}/comprar</a>, seleccionar <strong>Canjear Código RR.PP.</strong>, e ingresar su <strong>DNI</strong> y <strong>Correo</strong> para recibir su entrada QR nominativa.</li>"
                f"<li>Cada código es de un solo uso y queda registrado a tu nombre para el control de comisiones y métricas.</li>"
                f"</ol>"
                f"</div>"
            )
            asyncio.create_task(
                send_email_async(
                    mail_cfg,
                    to_email=prom.email,
                    subject=f"🎟️ Registro Promotor RR.PP. ({prom.code_prefix}) — {event.name}",
                    html_body=prom_html,
                )
            )
        return PromoterStatsResponse(
            id=prom.id,
            name=prom.name,
            code_prefix=prom.code_prefix,
            email=prom.email,
            codes_total=0,
            codes_redeemed=0,
            orders_paid=0,
            revenue_cents=0,
            is_active=True,
        )

    @app.patch("/api/v1/registration/promoters/{promoter_id}", response_model=PromoterStatsResponse)
    async def update_promoter(
        promoter_id: str,
        payload: UpdatePromoterRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> PromoterStatsResponse:
        prom = await db.scalar(select(Promoter).where(Promoter.id == promoter_id))
        if prom is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Promoter not found.")
        event = await db.scalar(select(Event).where(Event.id == prom.event_id))
        if actor.role != Role.SUPERADMIN and prom.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para este promotor.")
        if payload.name is not None and payload.name.strip():
            prom.name = payload.name.strip()
        if payload.email is not None and payload.email.strip():
            prom.email = payload.email.lower().strip()
        if payload.code_prefix is not None and payload.code_prefix.strip():
            clean_prefix = payload.code_prefix.strip().upper()
            if clean_prefix != prom.code_prefix:
                existing = await db.scalar(
                    select(Promoter).where(
                        Promoter.event_id == prom.event_id,
                        Promoter.code_prefix == clean_prefix,
                        Promoter.id != prom.id,
                    )
                )
                if existing is not None:
                    raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Prefix already in use.")
                prom.code_prefix = clean_prefix
        if payload.is_active is not None:
            prom.is_active = payload.is_active
        await db.commit()


        codes_total = await db.scalar(select(func.count(CourtesyCode.id)).where(CourtesyCode.promoter_id == prom.id))
        codes_redeemed = await db.scalar(
            select(func.count(CourtesyCode.id)).where(
                CourtesyCode.promoter_id == prom.id, CourtesyCode.status == "REDEEMED"
            )
        )
        orders_paid = await db.scalar(
            select(func.count(Order.id)).where(Order.promoter_id == prom.id, Order.status == "PAID")
        )
        rev = await db.scalar(
            select(func.coalesce(func.sum(Order.total_cents), 0)).where(
                Order.promoter_id == prom.id, Order.status == "PAID"
            )
        )
        return PromoterStatsResponse(
            id=prom.id,
            name=prom.name,
            code_prefix=prom.code_prefix,
            email=prom.email,
            codes_total=int(codes_total or 0),
            codes_redeemed=int(codes_redeemed or 0),
            orders_paid=int(orders_paid or 0),
            revenue_cents=int(rev or 0),
            is_active=bool(prom.is_active),
        )

    @app.delete("/api/v1/registration/promoters/{promoter_id}")
    async def delete_promoter(
        promoter_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        prom = await db.scalar(select(Promoter).where(Promoter.id == promoter_id))
        if prom is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Promoter not found.")
        event = await db.scalar(select(Event).where(Event.id == prom.event_id))
        if actor.role != Role.SUPERADMIN and prom.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para este promotor.")
        redeemed = await db.scalar(
            select(func.count(CourtesyCode.id)).where(
                CourtesyCode.promoter_id == prom.id, CourtesyCode.status == "REDEEMED"
            )
        )
        if redeemed and redeemed > 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"No se puede eliminar el promotor porque ya tiene {redeemed} código(s) canjeado(s). Puedes desactivarlo.",
            )
        await db.execute(delete(CourtesyCode).where(CourtesyCode.promoter_id == prom.id))
        await db.delete(prom)
        await db.commit()

        return {"status": "deleted", "promoter_id": promoter_id}

    @app.get("/api/v1/registration/events/{event_id}/promoters", response_model=list[PromoterStatsResponse])
    async def list_promoters(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[PromoterStatsResponse]:
        event = await _resolve_event(event_id, actor, db)
        proms = (
            await db.scalars(
                select(Promoter).where(Promoter.event_id == event.id)
            )
        ).all()
        out: list[PromoterStatsResponse] = []
        for p in proms:
            codes_total = await db.scalar(
                select(func.count(CourtesyCode.id)).where(CourtesyCode.promoter_id == p.id)
            )
            codes_redeemed = await db.scalar(
                select(func.count(CourtesyCode.id)).where(
                    CourtesyCode.promoter_id == p.id, CourtesyCode.status == "REDEEMED"
                )
            )
            orders_paid = await db.scalar(
                select(func.count(Order.id)).where(Order.promoter_id == p.id, Order.status == "PAID")
            )
            rev = await db.scalar(
                select(func.coalesce(func.sum(Order.total_cents), 0)).where(
                    Order.promoter_id == p.id, Order.status == "PAID"
                )
            )
            out.append(
                PromoterStatsResponse(
                    id=p.id,
                    name=p.name,
                    code_prefix=p.code_prefix,
                    email=p.email,
                    codes_total=int(codes_total or 0),
                    codes_redeemed=int(codes_redeemed or 0),
                    orders_paid=int(orders_paid or 0),
                    revenue_cents=int(rev or 0),
                    is_active=bool(p.is_active),
                )
            )
        return out

    @app.post(
        "/api/v1/registration/events/{event_id}/codes/batch",
        response_model=list[CourtesyCodeResponse],
        status_code=status.HTTP_201_CREATED,
    )
    async def create_courtesy_code_batch(
        event_id: str,
        payload: CreateCodeBatchRequest,
        request: Request,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[CourtesyCodeResponse]:
        event = await _resolve_event(event_id, actor, db)
        item = await db.scalar(
            select(CatalogItem).where(CatalogItem.id == payload.catalog_item_id, CatalogItem.event_id == event_id)
        )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Catalog item not found.")

        prefix = "CORT"
        prom_name = ""
        prom_email = ""
        if payload.promoter_id:
            prom = await db.scalar(
                select(Promoter).where(Promoter.id == payload.promoter_id, Promoter.event_id == event_id)
            )
            if prom is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Promoter not found.")
            prefix = prom.code_prefix
            prom_name = prom.name
            prom_email = prom.email or ""

        now = datetime.now(timezone.utc)
        expires_at = payload.expires_at
        if expires_at is None and payload.validity_hours is not None:
            expires_at = now + timedelta(hours=payload.validity_hours)

        created: list[CourtesyCode] = []
        for _ in range(payload.quantity):
            code_str = f"{prefix}-{secrets.token_hex(3).upper()}"
            c = CourtesyCode(
                tenant_id=event.tenant_id,
                event_id=event_id,
                catalog_item_id=item.id,
                promoter_id=payload.promoter_id,
                code=code_str,
                valid_day=payload.valid_day or "",
                expires_at=expires_at,
            )
            db.add(c)
            created.append(c)
        await db.commit()

        if prom_email:
            base_url = _resolve_public_base_url(request)
            mail_cfg = await _get_tenant_email_settings(db, event.tenant_id)
            codes_li = "".join(f"<li><code>{c.code}</code></li>" for c in created[:50])
            extra_note = f"<p><em>...y {len(created) - 50} códigos adicionales.</em></p>" if len(created) > 50 else ""
            batch_html = (
                f"<div style='font-family:sans-serif;max-width:580px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;'>"
                f"<h2 style='color:#7c3aed;margin-top:0;'>🎟️ Lote de {len(created)} Códigos RR.PP. — {event.name}</h2>"
                f"<p>Hola <strong>{prom_name}</strong>, se emitieron <strong>{len(created)} códigos</strong> para <strong>{item.name}</strong>"
                f"{f' (Día válido: <strong>{payload.valid_day}</strong>)' if payload.valid_day else ''}.</p>"
                f"<ul style='font-family:monospace;font-size:13px;background:#f8fafc;padding:12px 24px;border-radius:8px;'>{codes_li}</ul>"
                f"{extra_note}"
                f"<p style='font-size:13px;color:#334155;'>Tus invitados deben canjear su código en <a href='{base_url}/comprar'>{base_url}/comprar</a> ingresando su DNI y correo.</p>"
                f"</div>"
            )
            asyncio.create_task(
                send_email_async(
                    mail_cfg,
                    to_email=prom_email,
                    subject=f"🎟️ {len(created)} Códigos Nominativos ({prefix}) — {event.name}",
                    html_body=batch_html,
                )
            )
        return [
            CourtesyCodeResponse(
                id=c.id,
                code=c.code,
                catalog_item_id=c.catalog_item_id,
                item_name=item.name,
                promoter_id=c.promoter_id,
                promoter_name=prom_name or None,
                valid_day=c.valid_day or None,
                expires_at=c.expires_at,
                status=c.status,
                redeemed_at=c.redeemed_at,
            )
            for c in created
        ]

    @app.get("/api/v1/registration/events/{event_id}/codes", response_model=list[CourtesyCodeResponse])
    async def list_courtesy_codes(
        event_id: str,
        promoter_id: str | None = Query(None),
        code_status: str | None = Query(None, alias="status"),
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[CourtesyCodeResponse]:
        event = await _resolve_event(event_id, actor, db)
        stmt = (
            select(CourtesyCode, CatalogItem.name, Promoter.name)
            .join(CatalogItem, CourtesyCode.catalog_item_id == CatalogItem.id)
            .outerjoin(Promoter, CourtesyCode.promoter_id == Promoter.id)
            .where(CourtesyCode.event_id == event.id)
        )
        if promoter_id:
            stmt = stmt.where(CourtesyCode.promoter_id == promoter_id)
        if code_status:
            stmt = stmt.where(CourtesyCode.status == code_status)
        stmt = stmt.order_by(CourtesyCode.created_at.desc()).limit(300)
        rows = (await db.execute(stmt)).all()
        return [
            CourtesyCodeResponse(
                id=c.id,
                code=c.code,
                catalog_item_id=c.catalog_item_id,
                item_name=item_name or "",
                promoter_id=c.promoter_id,
                promoter_name=p_name or None,
                valid_day=c.valid_day or None,
                expires_at=c.expires_at,
                status=c.status,
                redeemed_at=c.redeemed_at,
            )
            for c, item_name, p_name in rows
        ]

    @app.patch("/api/v1/registration/codes/{code_id}", response_model=CourtesyCodeResponse)
    async def update_courtesy_code(
        code_id: str,
        payload: UpdateCourtesyCodeRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> CourtesyCodeResponse:
        c = await db.scalar(select(CourtesyCode).where(CourtesyCode.id == code_id))
        if c is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Courtesy code not found.")
        event = await db.scalar(select(Event).where(Event.id == c.event_id))
        if actor.role != Role.SUPERADMIN and c.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para este código.")
        if payload.status is not None:
            c.status = payload.status
        if payload.valid_day is not None:
            c.valid_day = payload.valid_day.strip()
        if payload.expires_at is not None:
            c.expires_at = payload.expires_at
        await db.commit()

        item = await db.scalar(select(CatalogItem).where(CatalogItem.id == c.catalog_item_id))
        prom = await db.scalar(select(Promoter).where(Promoter.id == c.promoter_id)) if c.promoter_id else None
        return CourtesyCodeResponse(
            id=c.id,
            code=c.code,
            catalog_item_id=c.catalog_item_id,
            item_name=item.name if item else "",
            promoter_id=c.promoter_id,
            promoter_name=prom.name if prom else None,
            valid_day=c.valid_day or None,
            expires_at=c.expires_at,
            status=c.status,
            redeemed_at=c.redeemed_at,
        )

    @app.delete("/api/v1/registration/codes/{code_id}")
    async def delete_courtesy_code(
        code_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        c = await db.scalar(select(CourtesyCode).where(CourtesyCode.id == code_id))
        if c is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Courtesy code not found.")
        event = await db.scalar(select(Event).where(Event.id == c.event_id))
        if actor.role != Role.SUPERADMIN and c.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para este código.")
        if c.status == "REDEEMED":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="No se puede eliminar un código ya canjeado; el ticket ya fue emitido.",
            )
        await db.delete(c)
        await db.commit()

        return {"status": "deleted", "code_id": code_id}

    @app.post("/api/v1/registration/public/redeem-code")
    async def redeem_courtesy_code(
        payload: RedeemCodeRequest,
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Redeem a unique courtesy / RR.PP. code into a nominative DNI-linked QR pass."""
        event = await db.scalar(select(Event).where(Event.id == payload.event_id, Event.is_active.is_(True)))
        if event is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active event not found.")
        cc = await db.scalar(
            select(CourtesyCode).where(CourtesyCode.event_id == event.id, CourtesyCode.code == payload.code.upper())
        )
        if cc is None or cc.status != "AVAILABLE":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Code invalid or already redeemed.")

        now = datetime.now(timezone.utc)
        if cc.expires_at is not None:
            exp = cc.expires_at if cc.expires_at.tzinfo else cc.expires_at.replace(tzinfo=timezone.utc)
            if exp < now:
                cc.status = "EXPIRED"
                await db.commit()

                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="El código de cortesía ha expirado.")

        item = await db.scalar(select(CatalogItem).where(CatalogItem.id == cc.catalog_item_id))
        assert item is not None

        order, cred_id, qr_token = await _issue_complimentary_pass(
            db,
            event=event,
            catalog_item=item,
            raw_dni=payload.dni,
            full_name=payload.full_name,
            email=payload.email,
            source="CODE",
            promoter_id=cc.promoter_id,
            enforce_dni_limit=True,
        )
        cc.status = "REDEEMED"
        cc.redeemed_by_dni_idx = order.dni_blind_index
        cc.order_id = order.id
        cc.credential_id = cred_id
        cc.redeemed_at = now
        await db.commit()

        return {
            "status": "REDEEMED",
            "order_id": order.id,
            "credential_id": cred_id,
            "qr_token": qr_token,
            "item_name": item.name,
            "event_name": event.name,
        }

    # ------------------------------------------------------------------
    # Physical / Thermal Tickets Batches
    # ------------------------------------------------------------------
    @app.post(
        "/api/v1/registration/events/{event_id}/physical-tickets/batches",
        response_model=PhysicalBatchResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_physical_ticket_batch(
        event_id: str,
        payload: CreatePhysicalBatchRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> PhysicalBatchResponse:
        event = await _resolve_event(event_id, actor, db)
        item = await db.scalar(
            select(CatalogItem).where(CatalogItem.id == payload.catalog_item_id, CatalogItem.event_id == event_id)
        )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Catalog item not found.")

        avail = item.stock_total - item.stock_reserved - item.stock_sold
        if avail < payload.quantity:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Stock disponible insuficiente ({avail} restantes, solicitados {payload.quantity}).",
            )

        item.stock_reserved += payload.quantity
        end_seq = payload.start_sequence + payload.quantity - 1
        batch = PhysicalTicketBatch(
            tenant_id=event.tenant_id,
            event_id=event.id,
            catalog_item_id=item.id,
            batch_name=payload.batch_name.strip(),
            quantity=payload.quantity,
            prefix=payload.prefix.strip().upper(),
            start_sequence=payload.start_sequence,
            end_sequence=end_seq,
            paper_width=payload.paper_width,
        )
        db.add(batch)
        await db.flush()

        batch_entitlements = {item.code: 1}
        if item.item_type == "ENTRY" and item.code != "ENTRY":
            batch_entitlements["ENTRY"] = 1
        elif item.interaction_type and item.code != item.interaction_type:
            batch_entitlements[item.interaction_type] = 1
        item_valid_date = (getattr(item, "valid_date", "") or "").strip()
        if item_valid_date:
            batch_entitlements[f"DAY_{item_valid_date}"] = 1

        for seq in range(payload.start_sequence, end_seq + 1):
            t_num = f"{batch.prefix}-{seq:04d}"
            # Cryptographically secure random validation code (e.g. TK-8F92-4B7C)
            # High entropy, human-readable, safe against sequential guessing
            p1 = secrets.token_hex(2).upper()
            p2 = secrets.token_hex(2).upper()
            sec_code = f"TK-{p1}-{p2}"
            ticket_id = str(uuid.uuid4())
            cid, qr_tok = await _issue_participant_qr(
                event=event,
                display_name=f"Entrada Física #{t_num}",
                dni_last4="----",
                holder_ref_id=ticket_id,
                order_id=None,
                entitlements=batch_entitlements,
                short_code=sec_code,
                valid_day_scope=item_valid_date or None,
            )
            pt = PhysicalTicket(
                id=ticket_id,
                batch_id=batch.id,
                tenant_id=event.tenant_id,
                event_id=event.id,
                catalog_item_id=item.id,
                sequence_number=seq,
                ticket_number=t_num,
                security_code=sec_code,
                credential_id=cid,
                qr_token=qr_tok,
                status="ISSUED",
            )
            db.add(pt)

        await db.commit()

        return PhysicalBatchResponse(
            id=batch.id,
            event_id=batch.event_id,
            catalog_item_id=batch.catalog_item_id,
            batch_name=batch.batch_name,
            quantity=batch.quantity,
            prefix=batch.prefix,
            start_sequence=batch.start_sequence,
            end_sequence=batch.end_sequence,
            paper_width=batch.paper_width,
            created_at=batch.created_at,
        )

    @app.get(
        "/api/v1/registration/events/{event_id}/physical-tickets/batches",
        response_model=list[PhysicalBatchResponse],
    )
    async def list_physical_ticket_batches(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[PhysicalBatchResponse]:
        event = await _resolve_event(event_id, actor, db)
        b_query = select(PhysicalTicketBatch).where(PhysicalTicketBatch.event_id == event.id)
        batches = (await db.scalars(b_query.order_by(PhysicalTicketBatch.created_at.desc()))).all()
        return [
            PhysicalBatchResponse(
                id=b.id,
                event_id=b.event_id,
                catalog_item_id=b.catalog_item_id,
                batch_name=b.batch_name,
                quantity=b.quantity,
                prefix=b.prefix,
                start_sequence=b.start_sequence,
                end_sequence=b.end_sequence,
                paper_width=b.paper_width,
                created_at=b.created_at,
            )
            for b in batches
        ]

    @app.get(
        "/api/v1/registration/physical-tickets/batches/{batch_id}",
        response_model=PhysicalBatchDetailResponse,
    )
    async def get_physical_ticket_batch(
        batch_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> PhysicalBatchDetailResponse:
        batch = await db.scalar(select(PhysicalTicketBatch).where(PhysicalTicketBatch.id == batch_id))
        if batch is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Batch not found.")
        event = await db.scalar(select(Event).where(Event.id == batch.event_id))
        if actor.role != Role.SUPERADMIN and batch.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para este lote.")
        item = await db.scalar(select(CatalogItem).where(CatalogItem.id == batch.catalog_item_id))
        assert event is not None and item is not None

        tickets = (
            await db.scalars(
                select(PhysicalTicket)
                .where(PhysicalTicket.batch_id == batch.id)
                .order_by(PhysicalTicket.sequence_number.asc())
            )
        ).all()

        scan_status_map = await _fetch_credentials_scan_status(batch.event_id)
        t_res = [
            PhysicalTicketResponse(
                id=t.id,
                sequence_number=t.sequence_number,
                ticket_number=t.ticket_number,
                security_code=getattr(t, "security_code", None) or t.ticket_number,
                short_code=getattr(t, "security_code", None) or scan_status_map.get(t.credential_id, {}).get("short_code") or t.ticket_number,
                credential_id=t.credential_id,
                qr_token=t.qr_token,
                status=t.status,
                item_name=item.name,
                item_code=item.code,
                price_cents=item.price_cents,
                created_at=t.created_at,
                is_scanned=bool(scan_status_map.get(t.credential_id, {}).get("is_redeemed", False)),
                scanned_at=scan_status_map.get(t.credential_id, {}).get("scanned_at"),
                gate_id=scan_status_map.get(t.credential_id, {}).get("gate_id"),
            )
            for t in tickets
        ]

        return PhysicalBatchDetailResponse(
            id=batch.id,
            event_id=batch.event_id,
            catalog_item_id=batch.catalog_item_id,
            batch_name=batch.batch_name,
            quantity=batch.quantity,
            prefix=batch.prefix,
            start_sequence=batch.start_sequence,
            end_sequence=batch.end_sequence,
            paper_width=batch.paper_width,
            created_at=batch.created_at,
            event_name=event.name,
            venue=event.venue,
            venue_address=event.venue_address,
            starts_at=event.starts_at,
            item_name=item.name,
            price_cents=item.price_cents,
            tickets=t_res,
        )

    @app.delete("/api/v1/registration/physical-tickets/batches/{batch_id}")
    async def delete_physical_ticket_batch(
        batch_id: str,
        actor: CurrentActor = Depends(require_admin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        batch = await db.scalar(select(PhysicalTicketBatch).where(PhysicalTicketBatch.id == batch_id))
        if batch is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Batch not found.")
        event = await db.scalar(select(Event).where(Event.id == batch.event_id))
        if actor.role != Role.SUPERADMIN and batch.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para este lote.")

        item = await db.scalar(select(CatalogItem).where(CatalogItem.id == batch.catalog_item_id))
        if item is not None:
            item.stock_reserved = max(0, item.stock_reserved - batch.quantity)

        await db.execute(delete(PhysicalTicket).where(PhysicalTicket.batch_id == batch.id))
        await db.delete(batch)
        await db.commit()

        return {"status": "deleted", "batch_id": batch_id}

    # ------------------------------------------------------------------
    # SMTP / Custom Email Configuration Per Tenant
    # ------------------------------------------------------------------
    def _email_row_to_response(row: TenantEmailConfig) -> TenantEmailConfigResponse:
        return TenantEmailConfigResponse(
            tenant_id=row.tenant_id,
            smtp_enabled=row.smtp_enabled,
            email_provider=row.email_provider or "OTHER",
            connection_mode=row.connection_mode or "SMTP_BASIC",
            smtp_host=row.smtp_host,
            smtp_port=row.smtp_port,
            smtp_user=row.smtp_user,
            smtp_from_email=row.smtp_from_email,
            smtp_from_name=row.smtp_from_name,
            smtp_use_tls=row.smtp_use_tls,
            smtp_use_ssl=row.smtp_use_ssl,
            has_password=bool(row.smtp_password_encrypted),
            oauth_tenant_id=row.oauth_tenant_id or "",
            oauth_client_id=row.oauth_client_id or "",
            has_client_secret=bool(row.oauth_client_secret_encrypted),
            has_refresh_token=bool(row.oauth_refresh_token_encrypted),
            api_provider_preset=row.api_provider_preset or "RESEND",
            api_endpoint_url=row.api_endpoint_url or "",
            has_api_key=bool(row.api_key_encrypted),
        )

    @app.get("/api/v1/registration/email-config", response_model=TenantEmailConfigResponse)
    async def get_email_config(
        actor: CurrentActor = Depends(require_admin_or_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> TenantEmailConfigResponse:
        row = await db.scalar(select(TenantEmailConfig).where(TenantEmailConfig.tenant_id == actor.tenant_id))
        if row is None:
            return TenantEmailConfigResponse(
                tenant_id=actor.tenant_id,
                smtp_enabled=bool(cfg.smtp_host),
                email_provider="OTHER",
                connection_mode="SMTP_BASIC",
                smtp_host=cfg.smtp_host or "",
                smtp_port=cfg.smtp_port or 587,
                smtp_user=cfg.smtp_user or "",
                smtp_from_email=cfg.smtp_from_email or "tickets@eventpass.pe",
                smtp_from_name=cfg.smtp_from_name or "EventPass Tickets",
                smtp_use_tls=cfg.smtp_use_tls,
                smtp_use_ssl=cfg.smtp_use_ssl,
                has_password=bool(cfg.smtp_password),
            )
        return _email_row_to_response(row)

    @app.put("/api/v1/registration/email-config", response_model=TenantEmailConfigResponse)
    async def update_email_config(
        payload: TenantEmailConfigRequest,
        actor: CurrentActor = Depends(require_admin_or_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> TenantEmailConfigResponse:
        row = await db.scalar(select(TenantEmailConfig).where(TenantEmailConfig.tenant_id == actor.tenant_id))
        if row is None:
            row = TenantEmailConfig(tenant_id=actor.tenant_id)
            db.add(row)

        row.smtp_enabled = payload.smtp_enabled
        row.email_provider = payload.email_provider.strip().upper() or "OTHER"
        row.connection_mode = payload.connection_mode.strip().upper() or "SMTP_BASIC"
        row.smtp_host = payload.smtp_host.strip()
        row.smtp_port = payload.smtp_port
        row.smtp_user = payload.smtp_user.strip()
        row.smtp_from_email = payload.smtp_from_email.strip()
        row.smtp_from_name = payload.smtp_from_name.strip()
        row.smtp_use_tls = payload.smtp_use_tls
        row.smtp_use_ssl = payload.smtp_use_ssl
        row.oauth_tenant_id = payload.oauth_tenant_id.strip()
        row.oauth_client_id = payload.oauth_client_id.strip()
        row.api_provider_preset = payload.api_provider_preset.strip().upper() or "RESEND"
        row.api_endpoint_url = payload.api_endpoint_url.strip()

        if payload.smtp_password is not None and payload.smtp_password != "":
            row.smtp_password_encrypted = pii_crypto.encrypt(payload.smtp_password, aad="smtp")
        if payload.oauth_client_secret is not None and payload.oauth_client_secret != "":
            row.oauth_client_secret_encrypted = pii_crypto.encrypt(payload.oauth_client_secret, aad="smtp")
        if payload.oauth_refresh_token is not None and payload.oauth_refresh_token != "":
            row.oauth_refresh_token_encrypted = pii_crypto.encrypt(payload.oauth_refresh_token, aad="smtp")
        if payload.api_key is not None and payload.api_key != "":
            row.api_key_encrypted = pii_crypto.encrypt(payload.api_key, aad="smtp")

        await db.commit()

        return _email_row_to_response(row)

    @app.post("/api/v1/registration/email-config/test")
    async def test_email_config(
        payload: TestEmailRequest,
        actor: CurrentActor = Depends(require_admin_or_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        mail_settings = await _get_tenant_email_settings(db, actor.tenant_id)
        test_html = """
        <div style="font-family:sans-serif;max-width:500px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
            <h2 style="color:#8b5cf6;margin-top:0;">Prueba de Conexión SMTP Exitosa</h2>
            <p>Este es un correo de prueba enviado desde el panel de administración de <strong>EventPass SaaS</strong>.</p>
            <p style="font-size:13px;color:#64748b;">Tu configuración de correo saliente está funcionando correctamente.</p>
        </div>
        """
        res = await send_email_async(
            mail_settings,
            to_email=payload.recipient_email,
            subject="✅ Verificación de Conexión SMTP — EventPass SaaS",
            html_body=test_html,
        )
        return res

    @app.post("/internal/registration/email/send")
    async def internal_send_tenant_email(
        payload: dict[str, Any],
        _: None = Depends(require_internal),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Internal endpoint allowing auth-service and accreditation-service to send emails using tenant SMTP/API."""
        tenant_id = str(payload.get("tenant_id") or "")
        to_email = str(payload.get("to_email") or "").strip()
        subject = str(payload.get("subject") or "Notificación EventPass")
        html_body = str(payload.get("html_body") or "")
        qr_token = payload.get("qr_token")
        if not to_email:
            return {"status": "skipped", "reason": "empty_recipient"}
        mail_settings = await _get_tenant_email_settings(db, tenant_id)
        qr_bytes = generate_qr_with_logo(qr_token, None, "#8b5cf6") if qr_token else None
        return await send_email_async(
            mail_settings,
            to_email=to_email,
            subject=subject,
            html_body=html_body,
            qr_png_bytes=qr_bytes,
        )

    # ------------------------------------------------------------------
    # Guest List (Public Request + 1-Click Approval -> QR)
    # ------------------------------------------------------------------
    @app.post(
        "/api/v1/registration/events/{event_id}/guest-list/request",
        response_model=GuestListEntryResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def request_guest_list(
        event_id: str,
        payload: GuestListSubmitRequest,
        db: AsyncSession = Depends(get_db),
    ) -> GuestListEntryResponse:
        event = await db.scalar(select(Event).where(Event.id == event_id, Event.is_active.is_(True)))
        if event is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active event not found.")
        item = await db.scalar(
            select(CatalogItem).where(CatalogItem.id == payload.catalog_item_id, CatalogItem.event_id == event_id)
        )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Catalog item not found.")

        normalized_dni = normalize_dni(payload.dni)
        dni_last4 = mask_dni(normalized_dni)
        dni_idx = pii_crypto.blind_index_dni(event.tenant_id, event.id, normalized_dni)

        entry = GuestListEntry(
            tenant_id=event.tenant_id,
            event_id=event.id,
            catalog_item_id=item.id,
            promoter_id=payload.promoter_id,
            dni_blind_index=dni_idx,
            dni_encrypted=pii_crypto.encrypt(normalized_dni, aad=event.id),
            dni_last4=dni_last4,
            full_name_encrypted=pii_crypto.encrypt(payload.full_name, aad=event.id),
            display_name=payload.full_name,
            email_encrypted=pii_crypto.encrypt(payload.email.lower(), aad=event.id),
            note=payload.note,
        )
        db.add(entry)
        await db.commit()

        return GuestListEntryResponse(
            id=entry.id,
            event_id=entry.event_id,
            catalog_item_id=entry.catalog_item_id,
            display_name=entry.display_name,
            dni_last4=entry.dni_last4,
            note=entry.note,
            status=entry.status,
            credential_id=entry.credential_id,
            qr_token=entry.qr_token,
            created_at=entry.created_at,
        )

    @app.get("/api/v1/registration/events/{event_id}/guest-list", response_model=list[GuestListEntryResponse])
    async def list_guest_list(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[GuestListEntryResponse]:
        event = await _resolve_event(event_id, actor, db)
        g_query = select(GuestListEntry).where(GuestListEntry.event_id == event.id)
        rows = (await db.scalars(g_query.order_by(GuestListEntry.created_at.desc()))).all()
        return [
            GuestListEntryResponse(
                id=r.id,
                event_id=r.event_id,
                catalog_item_id=r.catalog_item_id,
                display_name=r.display_name,
                dni_last4=r.dni_last4,
                note=r.note,
                status=r.status,
                credential_id=r.credential_id,
                qr_token=r.qr_token,
                created_at=r.created_at,
            )
            for r in rows
        ]

    @app.post("/api/v1/registration/guest-list/{entry_id}/decision", response_model=GuestListEntryResponse)
    async def decide_guest_list_entry(
        entry_id: str,
        payload: GuestListDecisionRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> GuestListEntryResponse:
        entry = await db.scalar(select(GuestListEntry).where(GuestListEntry.id == entry_id))
        if entry is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Guest list entry not found.")
        event = await db.scalar(select(Event).where(Event.id == entry.event_id))
        if actor.role != Role.SUPERADMIN and entry.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para esta invitación.")
        if entry.status != "PENDING":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Entry already {entry.status}.")

        now = datetime.now(timezone.utc)
        if payload.decision == "REJECT":
            entry.status = "REJECTED"
            entry.reviewed_by = actor.user_id
            entry.reviewed_at = now
            await db.commit()

        else:
            event = await db.scalar(select(Event).where(Event.id == entry.event_id))
            item = await db.scalar(select(CatalogItem).where(CatalogItem.id == entry.catalog_item_id))
            assert event is not None and item is not None
            raw_dni = pii_crypto.decrypt(entry.dni_encrypted, aad=event.id)
            full_name = pii_crypto.decrypt(entry.full_name_encrypted, aad=event.id)
            email = pii_crypto.decrypt(entry.email_encrypted, aad=event.id)
            _, cred_id, qr_token = await _issue_complimentary_pass(
                db,
                event=event,
                catalog_item=item,
                raw_dni=raw_dni,
                full_name=full_name,
                email=email,
                source="GUESTLIST",
                promoter_id=entry.promoter_id,
                enforce_dni_limit=False,
            )
            entry.status = "APPROVED"
            entry.credential_id = cred_id
            entry.qr_token = qr_token
            entry.reviewed_by = actor.user_id
            entry.reviewed_at = now
            await db.commit()


        return GuestListEntryResponse(
            id=entry.id,
            event_id=entry.event_id,
            catalog_item_id=entry.catalog_item_id,
            display_name=entry.display_name,
            dni_last4=entry.dni_last4,
            note=entry.note,
            status=entry.status,
            credential_id=entry.credential_id,
            qr_token=entry.qr_token,
            created_at=entry.created_at,
        )

    # ------------------------------------------------------------------
    # Bulk Excel / CSV Imports in Background
    # ------------------------------------------------------------------
    @app.get("/api/v1/registration/bulk-template.xlsx")
    async def download_bulk_template() -> Response:
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Asistentes"
        ws.append(["dni", "full_name", "dia_valido", "rol_empresa", "item_code", "email"])
        ws.append(["71112222", "Ejemplo Asistente Sábado", "Sábado", "Prensa / Stand 01", "ENTRY", "asistente1@example.com"])
        ws.append(["73334444", "Ejemplo Asistente Domingo", "Domingo", "Seguridad Puerta", "ENTRY", "asistente2@example.com"])
        ws.append(["75556666", "Ejemplo Staff Full Pass", "Full Pass", "Staff General", "ENTRY", "asistente3@example.com"])
        buf = io.BytesIO()
        wb.save(buf)
        return Response(
            content=buf.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": 'attachment; filename="plantilla_envio_masivo.xlsx"'},
        )

    def _extract_alias(row: dict[str, str], aliases: list[str]) -> str | None:
        for a in aliases:
            if a in row and row[a]:
                return row[a].strip()
        return None

    async def _run_bulk_job(job_id: str, event_id: str, rows: list[dict[str, str]]) -> None:
        async with session_factory() as db:
            job = await db.scalar(select(BulkDispatchJob).where(BulkDispatchJob.id == job_id))
            event = await db.scalar(select(Event).where(Event.id == event_id))
            if job is None or event is None:
                return
            job.status = "RUNNING"
            await db.commit()


            items = (await db.scalars(select(CatalogItem).where(CatalogItem.event_id == event_id))).all()
            item_by_code = {i.code.upper(): i for i in items}
            report: list[dict[str, Any]] = []

            for idx, r in enumerate(rows, start=1):
                code_key = (r.get("item_code") or "ENTRY").strip().upper()
                item = item_by_code.get(code_key)
                if item is None and items:
                    item = items[0]
                if item is None:
                    job.failed_rows += 1
                    report.append({"row": idx, "status": "FAILED", "reason": f"Unknown item_code '{code_key}' and no items available"})
                else:
                    try:
                        _, cred_id, _ = await _issue_complimentary_pass(
                            db,
                            event=event,
                            catalog_item=item,
                            raw_dni=r["dni"],
                            full_name=r["full_name"],
                            email=r.get("email") or "sin-correo@eventpass.local",
                            source="BULK",
                            enforce_dni_limit=False,
                            valid_day_scope=r.get("dia_valido"),
                            company_label=r.get("rol_empresa"),
                        )
                        job.succeeded_rows += 1
                        report.append({"row": idx, "status": "SENT", "credential_id": cred_id})
                    except Exception as exc:
                        job.failed_rows += 1
                        report.append({"row": idx, "status": "FAILED", "reason": str(exc)})
                job.processed_rows += 1

            job.status = "COMPLETED"
            job.report_json = json.dumps(report[:200])
            job.completed_at = datetime.now(timezone.utc)
            await db.commit()


    @app.post("/api/v1/registration/events/{event_id}/bulk-import", status_code=status.HTTP_202_ACCEPTED)
    async def upload_bulk_import(
        event_id: str,
        background_tasks: BackgroundTasks,
        file: UploadFile = File(...),
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        event = await _resolve_event(event_id, actor, db)

        content = await file.read()
        fname = (file.filename or "import.csv").lower()
        parsed_rows: list[dict[str, str]] = []

        dni_aliases = ["dni", "documento", "doc", "identificacion", "cedula"]
        name_aliases = ["full_name", "nombre", "nombres", "nombre_completo", "apellidos", "nombre y apellido"]
        email_aliases = ["email", "correo", "mail"]
        item_aliases = ["item_code", "item", "codigo", "codigo_item", "tipo_entrada", "entrada"]
        day_aliases = ["dia_valido", "dia", "dia valido", "dia_ingreso", "fecha", "fecha_valida", "valid_day", "scope"]
        role_aliases = ["rol_empresa", "rol", "empresa", "cargo", "organizacion", "company", "role"]

        if fname.endswith(".xlsx"):
            wb = openpyxl.load_workbook(io.BytesIO(content), read_only=True)
            ws = wb.active
            rows_iter = ws.iter_rows(values_only=True)
            headers = [str(h or "").strip().lower() for h in next(rows_iter, [])]
            for vals in rows_iter:
                if not vals or not any(vals):
                    continue
                row_dict = {headers[i]: str(vals[i] or "").strip() for i in range(min(len(headers), len(vals)))}
                dni_val = _extract_alias(row_dict, dni_aliases)
                name_val = _extract_alias(row_dict, name_aliases)
                if dni_val and name_val:
                    parsed_rows.append(
                        {
                            "dni": dni_val,
                            "full_name": name_val,
                            "email": _extract_alias(row_dict, email_aliases) or "sin-correo@eventpass.local",
                            "item_code": _extract_alias(row_dict, item_aliases) or "ENTRY",
                            "dia_valido": _extract_alias(row_dict, day_aliases) or None,
                            "rol_empresa": _extract_alias(row_dict, role_aliases) or None,
                        }
                    )
        else:
            text_stream = io.StringIO(content.decode("utf-8-sig"))
            reader = csv.DictReader(text_stream)
            for r in reader:
                norm = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
                dni_val = _extract_alias(norm, dni_aliases)
                name_val = _extract_alias(norm, name_aliases)
                if dni_val and name_val:
                    parsed_rows.append(
                        {
                            "dni": dni_val,
                            "full_name": name_val,
                            "email": _extract_alias(norm, email_aliases) or "sin-correo@eventpass.local",
                            "item_code": _extract_alias(norm, item_aliases) or "ENTRY",
                            "dia_valido": _extract_alias(norm, day_aliases) or None,
                            "rol_empresa": _extract_alias(norm, role_aliases) or None,
                        }
                    )

        if not parsed_rows:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No valid rows found in file.")

        job = BulkDispatchJob(
            tenant_id=actor.tenant_id,
            event_id=event.id,
            filename=file.filename or "import",
            total_rows=len(parsed_rows),
            status="QUEUED",
            created_by=actor.user_id,
        )
        db.add(job)
        await db.commit()

        background_tasks.add_task(_run_bulk_job, job.id, event.id, parsed_rows)
        return {"job_id": job.id, "total_rows": job.total_rows, "status": job.status}

    @app.get("/api/v1/registration/events/{event_id}/bulk-jobs")
    async def list_bulk_jobs(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[dict[str, Any]]:
        event = await _resolve_event(event_id, actor, db)
        rows = (
            await db.scalars(
                select(BulkDispatchJob)
                .where(BulkDispatchJob.event_id == event.id)
                .order_by(BulkDispatchJob.created_at.desc())
            )
        ).all()
        return [
            {
                "id": j.id,
                "filename": j.filename,
                "total_rows": j.total_rows,
                "processed_rows": j.processed_rows,
                "succeeded_rows": j.succeeded_rows,
                "failed_rows": j.failed_rows,
                "status": j.status,
                "report": json.loads(j.report_json),
                "created_at": j.created_at.isoformat(),
            }
            for j in rows
        ]

    # ------------------------------------------------------------------
    # Full Analytics Metrics & Excel (.xlsx) Export
    # ------------------------------------------------------------------
    async def _build_event_metrics(db: AsyncSession, event: Event) -> dict[str, Any]:
        orders = (await db.scalars(select(Order).where(Order.event_id == event.id))).all()
        items = (await db.scalars(select(CatalogItem).where(CatalogItem.event_id == event.id))).all()
        codes = (await db.scalars(select(CourtesyCode).where(CourtesyCode.event_id == event.id))).all()
        guests = (await db.scalars(select(GuestListEntry).where(GuestListEntry.event_id == event.id))).all()
        proms = (await db.scalars(select(Promoter).where(Promoter.event_id == event.id))).all()
        batches = (await db.scalars(select(PhysicalTicketBatch).where(PhysicalTicketBatch.event_id == event.id))).all()
        ptickets = (await db.scalars(select(PhysicalTicket).where(PhysicalTicket.event_id == event.id))).all() if batches else []
        scan_status_map = await _fetch_credentials_scan_status(event.id) if ptickets else {}

        paid_orders = [o for o in orders if o.status == "PAID"]
        pending_orders = [o for o in orders if o.status == "PENDING"]
        item_by_id = {i.id: i for i in items}

        pt_by_batch: dict[str, list[PhysicalTicket]] = defaultdict(list)
        for pt in ptickets:
            pt_by_batch[pt.batch_id].append(pt)

        physical_issued_count = 0
        physical_redeemed_count = 0
        physical_issued_value_cents = 0
        physical_redeemed_revenue_cents = 0
        redeemed_by_item: dict[str, int] = defaultdict(int)
        batches_reconciliation: list[dict[str, Any]] = []

        by_source: dict[str, int] = defaultdict(int)
        by_hour: dict[str, dict[str, int]] = defaultdict(lambda: {"orders": 0, "revenue_cents": 0})
        for o in paid_orders:
            by_source[o.source] += 1
            hour_label = _as_utc(o.paid_at or o.created_at).strftime("%Y-%m-%d %H:00")
            by_hour[hour_label]["orders"] += 1
            by_hour[hour_label]["revenue_cents"] += o.total_cents

        batches_with_redemptions = 0
        for b in batches:
            ci = item_by_id.get(b.catalog_item_id)
            unit_price = ci.price_cents if ci else 0
            b_pts = pt_by_batch.get(b.id, [])
            b_redeemed = sum(
                1 for pt in b_pts if scan_status_map.get(pt.credential_id or "", {}).get("is_redeemed", False)
            )
            b_issued = b.quantity
            b_issued_val = b_issued * unit_price
            b_redeemed_rev = b_redeemed * unit_price

            physical_issued_count += b_issued
            physical_redeemed_count += b_redeemed
            physical_issued_value_cents += b_issued_val
            physical_redeemed_revenue_cents += b_redeemed_rev
            if b.catalog_item_id and b_redeemed > 0:
                redeemed_by_item[b.catalog_item_id] += b_redeemed
                batches_with_redemptions += 1
                by_source["TAQUILLA_FISICA"] += b_redeemed
                hour_label = _as_utc(b.created_at).strftime("%Y-%m-%d %H:00")
                by_hour[hour_label]["orders"] += b_redeemed
                by_hour[hour_label]["revenue_cents"] += b_redeemed_rev

            batches_reconciliation.append(
                {
                    "batch_id": b.id,
                    "batch_name": b.batch_name,
                    "item_code": ci.code if ci else "-",
                    "item_name": ci.name if ci else "Entrada Física",
                    "unit_price_cents": unit_price,
                    "issued_count": b_issued,
                    "redeemed_count": b_redeemed,
                    "pending_count": max(0, b_issued - b_redeemed),
                    "issued_value_cents": b_issued_val,
                    "redeemed_revenue_cents": b_redeemed_rev,
                }
            )

        revenue_cents = sum(o.total_cents for o in paid_orders) + physical_redeemed_revenue_cents

        items_breakdown = []
        total_effective_sold = 0
        for i in items:
            phys_red = redeemed_by_item.get(i.id, 0)
            eff_sold = i.stock_sold + phys_red
            eff_reserved = max(0, i.stock_reserved - phys_red)
            total_effective_sold += eff_sold
            items_breakdown.append(
                {
                    "code": i.code,
                    "name": i.name,
                    "item_type": i.item_type,
                    "price_cents": i.price_cents,
                    "stock_total": i.stock_total,
                    "stock_sold": eff_sold,
                    "stock_reserved": eff_reserved,
                    "stock_available": max(0, i.stock_total - eff_reserved - eff_sold),
                    "revenue_cents": eff_sold * i.price_cents,
                }
            )

        promoter_stats = []
        for p in proms:
            p_codes = [c for c in codes if c.promoter_id == p.id]
            p_orders = [o for o in paid_orders if o.promoter_id == p.id]
            promoter_stats.append(
                {
                    "id": p.id,
                    "name": p.name,
                    "code_prefix": p.code_prefix,
                    "codes_total": len(p_codes),
                    "codes_redeemed": sum(1 for c in p_codes if c.status == "REDEEMED"),
                    "orders_paid": len(p_orders),
                    "revenue_cents": sum(o.total_cents for o in p_orders),
                }
            )

        return {
            "event_id": event.id,
            "event_name": event.name,
            "total_revenue_cents": revenue_cents,
            "orders_paid": len(paid_orders) + batches_with_redemptions,
            "orders_pending": len(pending_orders),
            "tickets_sold": total_effective_sold,
            "tickets_capacity": sum(i.stock_total for i in items),
            "orders_by_source": dict(by_source),
            "sales_timeline": [
                {"hour": k, "orders": v["orders"], "revenue_cents": v["revenue_cents"]}
                for k, v in sorted(by_hour.items())
            ],
            "items": items_breakdown,
            "physical_reconciliation": {
                "issued_count": physical_issued_count,
                "redeemed_count": physical_redeemed_count,
                "pending_count": max(0, physical_issued_count - physical_redeemed_count),
                "issued_value_cents": physical_issued_value_cents,
                "redeemed_revenue_cents": physical_redeemed_revenue_cents,
                "batches": batches_reconciliation,
            },
            "courtesy_codes": {
                "total": len(codes),
                "redeemed": sum(1 for c in codes if c.status == "REDEEMED"),
                "available": sum(1 for c in codes if c.status == "AVAILABLE"),
            },
            "guest_list": {
                "total": len(guests),
                "pending": sum(1 for g in guests if g.status == "PENDING"),
                "approved": sum(1 for g in guests if g.status == "APPROVED"),
                "rejected": sum(1 for g in guests if g.status == "REJECTED"),
            },
            "promoters": promoter_stats,
        }

    @app.get("/api/v1/registration/events/{event_id}/metrics")
    async def get_event_metrics(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        event = await _resolve_event(event_id, actor, db)
        return await _build_event_metrics(db, event)

    @app.get("/api/v1/registration/events/{event_id}/metrics/export.xlsx")
    async def export_event_metrics_excel(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> Response:
        event = await _resolve_event(event_id, actor, db)
        m = await _build_event_metrics(db, event)

        wb = openpyxl.Workbook()
        ws_sum = wb.active
        ws_sum.title = "Resumen"
        ws_sum.append(["Métrica", "Valor"])
        ws_sum.append(["Evento", m["event_name"]])
        ws_sum.append(["Ingresos Totales", m["total_revenue_cents"] / 100.0])
        ws_sum.append(["Órdenes Pagadas", m["orders_paid"]])
        ws_sum.append(["Órdenes Pendientes", m["orders_pending"]])
        ws_sum.append(["Unidades Vendidas/Emitidas", m["tickets_sold"]])
        ws_sum.append(["Capacidad Total", m["tickets_capacity"]])
        ws_sum.append(["Cortesías Canjeadas", m["courtesy_codes"]["redeemed"]])
        ws_sum.append(["Guest List Aprobados", m["guest_list"]["approved"]])

        ws_items = wb.create_sheet("Entradas_Interacciones")
        ws_items.append(["Código", "Nombre", "Tipo", "Vendidos", "Disponibles", "Total", "Ingresos"])
        for it in m["items"]:
            ws_items.append(
                [it["code"], it["name"], it["item_type"], it["stock_sold"], it["stock_available"], it["stock_total"], it["revenue_cents"] / 100.0]
            )

        ws_rrpp = wb.create_sheet("Promotores_RRPP")
        ws_rrpp.append(["Promotor", "Prefijo", "Códigos Emitidos", "Códigos Canjeados", "Órdenes", "Ingresos"])
        for p in m["promoters"]:
            ws_rrpp.append(
                [p["name"], p["code_prefix"], p["codes_total"], p["codes_redeemed"], p["orders_paid"], p["revenue_cents"] / 100.0]
            )

        buf = io.BytesIO()
        wb.save(buf)
        return Response(
            content=buf.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="metricas_{event.slug}.xlsx"'},
        )

    # ------------------------------------------------------------------
    # Peru Virtual Libro de Reclamaciones
    # ------------------------------------------------------------------
    @app.post("/api/v1/registration/public/complaints", status_code=status.HTTP_201_CREATED)
    async def submit_complaint(
        payload: ComplaintCreateRequest,
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        normalized_dni = normalize_dni(payload.dni)
        dni_l4 = mask_dni(normalized_dni)
        code = f"LR-{datetime.now(timezone.utc).year}-{secrets.token_hex(3).upper()}"
        rec = ComplaintRecord(
            complaint_code=code,
            tenant_id=payload.tenant_id,
            event_id=payload.event_id,
            dni_last4=dni_l4,
            full_name_encrypted=pii_crypto.encrypt(payload.full_name, aad=code),
            email_encrypted=pii_crypto.encrypt(payload.email.lower(), aad=code),
            claim_type=payload.claim_type,
            detail=payload.detail,
        )
        db.add(rec)
        await db.commit()

        return {"complaint_code": code, "status": rec.status}

    @app.get("/api/v1/registration/complaints")
    async def list_complaints(
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = (
            await db.scalars(
                select(ComplaintRecord)
                .where((ComplaintRecord.tenant_id == actor.tenant_id) | (ComplaintRecord.tenant_id.is_(None)))
                .order_by(ComplaintRecord.created_at.desc())
                .limit(100)
            )
        ).all()
        return [
            {
                "complaint_code": r.complaint_code,
                "claim_type": r.claim_type,
                "dni_last4": r.dni_last4,
                "detail": r.detail,
                "status": r.status,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]

    @app.get("/api/v1/registration/superadmin/overview")
    async def superadmin_registration_overview(
        actor: CurrentActor = Depends(require_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Cross-tenant event, revenue, and ticket sales summary for platform SuperAdmin."""
        events = (await db.scalars(select(Event).order_by(Event.created_at.desc()))).all()
        catalogs = (await db.scalars(select(CatalogItem))).all()
        paid_orders = (await db.scalars(select(Order).where(Order.status == "PAID"))).all()
        complaints_count = int((await db.scalar(select(func.count(ComplaintRecord.id)))) or 0)

        sold_by_event: dict[str, int] = defaultdict(int)
        cap_by_event: dict[str, int] = defaultdict(int)
        for item in catalogs:
            sold_by_event[item.event_id] += int(item.stock_sold or 0)
            cap_by_event[item.event_id] += int(item.stock_total or 0)

        orders_by_event: dict[str, int] = defaultdict(int)
        rev_by_event: dict[str, int] = defaultdict(int)
        for o in paid_orders:
            orders_by_event[o.event_id] += 1
            rev_by_event[o.event_id] += int(o.total_cents or 0)

        total_revenue_cents = sum(rev_by_event.values())
        total_tickets_sold = sum(sold_by_event.values())
        active_events = sum(1 for e in events if e.is_active)

        return {
            "total_events": len(events),
            "active_events": active_events,
            "total_orders_paid": len(paid_orders),
            "total_revenue_cents": total_revenue_cents,
            "total_tickets_sold": total_tickets_sold,
            "total_complaints": complaints_count,
            "events": [
                {
                    "id": e.id,
                    "tenant_id": e.tenant_id,
                    "name": e.name,
                    "slug": e.slug,
                    "venue": e.venue,
                    "is_active": e.is_active,
                    "max_purchases_per_dni": e.max_purchases_per_dni,
                    "orders_paid": orders_by_event[e.id],
                    "revenue_cents": rev_by_event[e.id],
                    "tickets_sold": sold_by_event[e.id],
                    "tickets_capacity": cap_by_event[e.id],
                    "starts_at": _as_utc(e.starts_at).isoformat(),
                }
                for e in events
            ],
        }

    @app.patch("/api/v1/registration/superadmin/events/{event_id}/status")
    async def superadmin_update_event_status(
        event_id: str,
        payload: dict[str, Any],
        actor: CurrentActor = Depends(require_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> EventResponse:
        """Pause or activate any tenant event from the SuperAdmin console."""
        event = await db.scalar(select(Event).where(Event.id == event_id))
        if event is None:
            raise HTTPException(status_code=404, detail="Evento no encontrado")
        if "is_active" not in payload or not isinstance(payload["is_active"], bool):
            raise HTTPException(status_code=422, detail="Campo booleano 'is_active' requerido")
        event.is_active = payload["is_active"]
        await db.commit()

        await db.refresh(event)
        await audit.record(
            tenant_id=event.tenant_id,
            service=cfg.service_name,
            action="SUPERADMIN_EVENT_STATUS_UPDATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event.id,
            metadata={"is_active": event.is_active},
        )
        return _event_to_response(event)

    async def _delete_event_cascade(db: AsyncSession, event_id: str) -> None:
        """Delete an event and all dependent records in safe FK order (OrderItem has RESTRICT)."""
        order_ids_sq = select(Order.id).where(Order.event_id == event_id)
        await db.execute(delete(OrderItem).where(OrderItem.order_id.in_(order_ids_sq)))
        await db.execute(delete(Order).where(Order.event_id == event_id))
        await db.execute(delete(CourtesyCode).where(CourtesyCode.event_id == event_id))
        await db.execute(delete(GuestListEntry).where(GuestListEntry.event_id == event_id))
        await db.execute(delete(BulkDispatchJob).where(BulkDispatchJob.event_id == event_id))
        await db.execute(delete(Promoter).where(Promoter.event_id == event_id))
        await db.execute(delete(Participant).where(Participant.event_id == event_id))
        await db.execute(delete(CatalogItem).where(CatalogItem.event_id == event_id))
        await db.execute(delete(ComplaintRecord).where(ComplaintRecord.event_id == event_id))
        await db.execute(delete(Event).where(Event.id == event_id))

    @app.get("/api/v1/registration/events/{event_id}/orders")
    async def list_event_orders(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[dict[str, Any]]:
        """List registered purchases/orders for an event (Admin/Supervisor)."""
        event = await _resolve_event(event_id, actor, db)
        orders = (
            await db.scalars(
                select(Order).where(Order.event_id == event.id).order_by(Order.created_at.desc()).limit(200)
            )
        ).all()

        batch_query = select(PhysicalTicketBatch).where(PhysicalTicketBatch.event_id == event.id)
        physical_batches = (
            await db.scalars(batch_query.order_by(PhysicalTicketBatch.created_at.desc()).limit(100))
        ).all()

        catalogs = (await db.scalars(select(CatalogItem).where(CatalogItem.event_id == event.id))).all()
        cat_by_id = {c.id: c for c in catalogs}
        scan_status_map = await _fetch_credentials_scan_status(event.id)

        part_ids = list({o.participant_id for o in orders})
        parts = (await db.scalars(select(Participant).where(Participant.id.in_(part_ids)))).all() if part_ids else []
        part_map = {p.id: p for p in parts}
        order_ids = [o.id for o in orders]
        oitems = (
            (await db.scalars(select(OrderItem).where(OrderItem.order_id.in_(order_ids)))).all() if order_ids else []
        )
        items_by_order: dict[str, list[str]] = defaultdict(list)
        for oi in oitems:
            items_by_order[oi.order_id].append(f"{oi.quantity}x {oi.item_code}")

        result: list[dict[str, Any]] = []
        for o in orders:
            p = part_map.get(o.participant_id)
            full_name = pii_crypto.decrypt(p.full_name_encrypted, aad=event.id) if p else "-"
            email = pii_crypto.decrypt(p.email_encrypted, aad=event.id) if p else "-"
            sc_info = scan_status_map.get(o.credential_id or "", {})
            result.append(
                {
                    "order_id": o.id,
                    "full_name": full_name,
                    "email": email,
                    "dni_last4": p.dni_last4 if p else "----",
                    "items_summary": ", ".join(items_by_order.get(o.id, [])) or "-",
                    "total_cents": o.total_cents,
                    "payment_method": o.payment_method,
                    "source": o.source,
                    "status": o.status,
                    "created_at": _as_utc(o.created_at).isoformat(),
                    "paid_at": _as_utc(o.paid_at).isoformat() if o.paid_at else None,
                    "is_physical_batch": False,
                    "is_scanned": bool(sc_info.get("is_redeemed", False)),
                    "scanned_at": sc_info.get("scanned_at"),
                    "gate_id": sc_info.get("gate_id"),
                }
            )

        for b in physical_batches:
            ci = cat_by_id.get(b.catalog_item_id)
            ci_name = ci.name if ci else "Entrada General"
            ci_code = ci.code if ci else "TICK"
            ci_price = ci.price_cents if ci else 0

            ptickets = (await db.scalars(select(PhysicalTicket).where(PhysicalTicket.batch_id == b.id))).all()
            b_scanned_count = sum(
                1 for pt in ptickets if scan_status_map.get(pt.credential_id, {}).get("is_redeemed", False)
            )
            b_total_cents = b_scanned_count * ci_price

            result.append(
                {
                    "order_id": f"batch-{b.id}",
                    "batch_id": b.id,
                    "full_name": f"Taquilla: {b.batch_name}",
                    "email": f"Rollo {b.paper_width} · {b_scanned_count}/{b.quantity} redimidos",
                    "dni_last4": b.prefix,
                    "items_summary": f"{b.quantity}x {ci_code} ({ci_name}) [{b.prefix}-{b.start_sequence:04d} a {b.prefix}-{b.end_sequence:04d}]",
                    "total_cents": b_total_cents,
                    "payment_method": "TAQUILLA_POS",
                    "source": "TAQUILLA_FISICA",
                    "status": "PAID" if b_scanned_count > 0 else "ISSUED",
                    "created_at": _as_utc(b.created_at).isoformat(),
                    "paid_at": _as_utc(b.created_at).isoformat(),
                    "is_physical_batch": True,
                    "paper_width": b.paper_width,
                    "batch_quantity": b.quantity,
                    "scanned_count": b_scanned_count,
                    "is_scanned": b_scanned_count > 0,
                    "scanned_at": None,
                    "gate_id": None,
                }
            )

        result.sort(key=lambda x: x["created_at"], reverse=True)
        return result

    @app.patch("/api/v1/registration/orders/{order_id}")
    async def update_order(
        order_id: str,
        payload: UpdateOrderRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Update buyer contact information, payment method, or payment status of an order."""
        order = await db.scalar(select(Order).where(Order.id == order_id))
        if not order:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Orden no encontrada")
        event = await db.scalar(select(Event).where(Event.id == order.event_id))
        if actor.role != Role.SUPERADMIN and order.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para esta orden")
        participant = await db.scalar(select(Participant).where(Participant.id == order.participant_id))
        if not event or not participant:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evento o participante no encontrado")

        if payload.full_name is not None and payload.full_name.strip():
            participant.full_name_encrypted = pii_crypto.encrypt(payload.full_name.strip(), aad=event.id)
        if payload.email is not None and payload.email.strip():
            participant.email_encrypted = pii_crypto.encrypt(payload.email.strip().lower(), aad=event.id)

        if payload.payment_method is not None and payload.payment_method.strip():
            order.payment_method = payload.payment_method.strip().upper()

        if payload.status is not None and payload.status.upper() != order.status:
            old_status = order.status
            new_status = payload.status.upper()
            oitems = (await db.scalars(select(OrderItem).where(OrderItem.order_id == order.id))).all()

            if old_status == "PENDING" and new_status == "PAID":
                for oi in oitems:
                    ci = await db.scalar(select(CatalogItem).where(CatalogItem.id == oi.catalog_item_id))
                    if ci:
                        ci.stock_reserved = max(0, ci.stock_reserved - oi.quantity)
                        ci.stock_sold += oi.quantity
                order.status = "PAID"
                order.paid_at = datetime.now(timezone.utc)
                if not order.credential_id:
                    entitlements = {oi.item_code: oi.quantity for oi in oitems}
                    item_valid_dates: list[str] = []
                    for oi in oitems:
                        ci = await db.scalar(select(CatalogItem).where(CatalogItem.id == oi.catalog_item_id))
                        if ci and ci.item_type == "ENTRY" and oi.item_code != "ENTRY":
                            entitlements["ENTRY"] = entitlements.get("ENTRY", 0) + oi.quantity
                        elif ci and ci.interaction_type and oi.item_code != ci.interaction_type:
                            entitlements[ci.interaction_type] = entitlements.get(ci.interaction_type, 0) + oi.quantity
                        vd = (getattr(ci, "valid_date", "") or "").strip() if ci else ""
                        if vd:
                            entitlements[f"DAY_{vd}"] = max(entitlements.get(f"DAY_{vd}", 0), oi.quantity)
                            if vd not in item_valid_dates:
                                item_valid_dates.append(vd)
                    if item_valid_dates and not getattr(order, "valid_day_scope", None):
                        order.valid_day_scope = ", ".join(item_valid_dates)[:60]
                    disp_name = pii_crypto.decrypt(participant.full_name_encrypted, aad=event.id)
                    cid, qr_tok = await _issue_participant_qr(
                        event, disp_name, participant.dni_last4, participant.id, order.id, entitlements,
                        valid_day_scope=getattr(order, "valid_day_scope", None),
                    )
                    order.credential_id = cid
                    order.qr_token = qr_tok
            elif old_status == "PAID" and new_status in ("CANCELLED", "PENDING"):
                for oi in oitems:
                    ci = await db.scalar(select(CatalogItem).where(CatalogItem.id == oi.catalog_item_id))
                    if ci:
                        ci.stock_sold = max(0, ci.stock_sold - oi.quantity)
                        if new_status == "PENDING":
                            ci.stock_reserved += oi.quantity
                order.status = new_status
            elif old_status == "PENDING" and new_status == "CANCELLED":
                for oi in oitems:
                    ci = await db.scalar(select(CatalogItem).where(CatalogItem.id == oi.catalog_item_id))
                    if ci:
                        ci.stock_reserved = max(0, ci.stock_reserved - oi.quantity)
                order.status = "CANCELLED"

        await db.commit()

        return {"status": "ok", "order_id": order.id, "order_status": order.status}

    @app.delete("/api/v1/registration/orders/{order_id}")
    async def delete_order(
        order_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        """Permanently delete a purchase order, restore catalog item stock, and revoke QR credential."""
        order = await db.scalar(select(Order).where(Order.id == order_id))
        if not order:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Orden no encontrada")
        event = await db.scalar(select(Event).where(Event.id == order.event_id))
        if actor.role != Role.SUPERADMIN and order.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para esta orden")

        # Restore catalog item stock
        oitems = (await db.scalars(select(OrderItem).where(OrderItem.order_id == order.id))).all()
        for oi in oitems:
            citem = await db.scalar(select(CatalogItem).where(CatalogItem.id == oi.catalog_item_id))
            if citem:
                if order.status == "PAID":
                    citem.stock_sold = max(0, citem.stock_sold - oi.quantity)
                elif order.status == "PENDING":
                    citem.stock_reserved = max(0, citem.stock_reserved - oi.quantity)

        # Reset courtesy codes redeemed for this order
        courtesies = (await db.scalars(select(CourtesyCode).where(CourtesyCode.order_id == order.id))).all()
        for cc in courtesies:
            cc.status = "AVAILABLE"
            cc.redeemed_by_dni_idx = None
            cc.order_id = None
            cc.credential_id = None
            cc.redeemed_at = None

        # Revoke credential in accreditation service if present
        if order.credential_id:
            try:
                headers = {
                    "X-Internal-Service-Token": cfg.internal_service_token,
                    "Authorization": f"Bearer {cfg.internal_service_token}",
                }
                if accreditation_client_factory is not None:
                    async with accreditation_client_factory() as acc_cli:
                        await acc_cli.post(f"/api/v1/accreditation/credentials/{order.credential_id}/revoke", headers=headers, timeout=5.0)
                else:
                    async with httpx.AsyncClient(base_url=cfg.accreditation_service_url, timeout=5.0) as acc_cli:
                        await acc_cli.post(f"/api/v1/accreditation/credentials/{order.credential_id}/revoke", headers=headers)
            except Exception:
                pass

        part_id = order.participant_id
        event_id = order.event_id

        # Remove order items & order
        await db.execute(delete(OrderItem).where(OrderItem.order_id == order.id))
        await db.execute(delete(Order).where(Order.id == order.id))

        # Clean up participant if they have no remaining orders (allows testing with same DNI again)
        remaining_count = await db.scalar(
            select(func.count(Order.id)).where(Order.participant_id == part_id, Order.event_id == event_id)
        )
        if not remaining_count:
            await db.execute(delete(Participant).where(Participant.id == part_id))

        await db.commit()


        await audit.record(
            tenant_id=order.tenant_id,
            service=cfg.service_name,
            action="ORDER_DELETED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="order",
            resource_id=order.id,
            metadata={"event_id": event_id, "restored_items": len(oitems)},
        )
        return {"status": "deleted", "order_id": order_id}

    @app.post("/api/v1/registration/orders/{order_id}/send-email")
    async def send_order_email(
        order_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Send or resend official purchase tickets with embedded branded QR code to the buyer email."""
        order = await db.scalar(select(Order).where(Order.id == order_id))
        if not order:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Orden no encontrada")
        event = await db.scalar(select(Event).where(Event.id == order.event_id))
        if actor.role != Role.SUPERADMIN and order.tenant_id != actor.tenant_id and (not event or event.tenant_id != actor.tenant_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado")
        participant = await db.scalar(select(Participant).where(Participant.id == order.participant_id))
        if not event or not participant:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Datos de orden incompletos")

        order_items = (await db.scalars(select(OrderItem).where(OrderItem.order_id == order.id))).all()

        if not order.qr_token:
            entitlements = {oi.item_code: oi.quantity for oi in order_items}
            item_valid_dates: list[str] = []
            for oi in order_items:
                ci = await db.scalar(select(CatalogItem).where(CatalogItem.id == oi.catalog_item_id))
                if ci and ci.item_type == "ENTRY" and oi.item_code != "ENTRY":
                    entitlements["ENTRY"] = entitlements.get("ENTRY", 0) + oi.quantity
                elif ci and ci.interaction_type and oi.item_code != ci.interaction_type:
                    entitlements[ci.interaction_type] = entitlements.get(ci.interaction_type, 0) + oi.quantity
                vd = (getattr(ci, "valid_date", "") or "").strip() if ci else ""
                if vd:
                    entitlements[f"DAY_{vd}"] = max(entitlements.get(f"DAY_{vd}", 0), oi.quantity)
                    if vd not in item_valid_dates:
                        item_valid_dates.append(vd)
            if item_valid_dates and not getattr(order, "valid_day_scope", None):
                order.valid_day_scope = ", ".join(item_valid_dates)[:60]
            display_name = pii_crypto.decrypt(participant.full_name_encrypted, aad=event.id)
            cid, qr_tok = await _issue_participant_qr(
                event, display_name, participant.dni_last4, participant.id, order.id, entitlements,
                valid_day_scope=getattr(order, "valid_day_scope", None),
            )
            order.credential_id = cid
            order.qr_token = qr_tok
            await db.commit()


        buyer_email = pii_crypto.decrypt(participant.email_encrypted, aad=event.id)
        buyer_name = pii_crypto.decrypt(participant.full_name_encrypted, aad=event.id)
        items_summary = ", ".join(f"{oi.quantity}x {oi.item_code}" for oi in order_items) or "Entrada General"
        total_soles = f"{(order.total_cents / 100):.2f}"
        starts_at_str = event.starts_at.strftime("%d/%m/%Y %H:%M") if event.starts_at else ""

        qr_bytes = generate_qr_with_logo(order.qr_token or "", brand_color=event.brand_color or "#8b5cf6")
        html = render_ticket_email_html(
            event_name=event.name,
            buyer_name=buyer_name,
            dni_last4=participant.dni_last4,
            order_id=order.id,
            items_summary=items_summary,
            total_soles=total_soles,
            venue=event.venue,
            venue_address=event.venue_address,
            starts_at_str=starts_at_str,
            brand_color=event.brand_color or "#8b5cf6",
        )
        subject = f"🎟️ Tus Entradas Oficiales — {event.name} [Orden {order.id[:8]}]"
        mail_cfg = await _get_tenant_email_settings(db, event.tenant_id)
        delivery_res = await send_email_async(mail_cfg, buyer_email, subject, html, qr_bytes)
        return {
            "status": "ok",
            "recipient": buyer_email,
            "delivery": delivery_res,
        }

    @app.post("/api/v1/registration/events/{event_id}/reset-sales")
    async def reset_event_sales_and_qrs(
        event_id: str,
        actor: CurrentActor = Depends(require_admin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Reset all sales, orders, physical batches, guest list, bulk jobs, stock counters, and participant QRs for an event."""
        event = await _resolve_event(event_id, actor, db)

        pt_res = await db.execute(delete(PhysicalTicket).where(PhysicalTicket.event_id == event.id))
        pb_res = await db.execute(delete(PhysicalTicketBatch).where(PhysicalTicketBatch.event_id == event.id))

        order_ids_sq = select(Order.id).where(Order.event_id == event.id)
        await db.execute(delete(OrderItem).where(OrderItem.order_id.in_(order_ids_sq)))
        ord_res = await db.execute(delete(Order).where(Order.event_id == event.id))
        await db.execute(delete(Participant).where(Participant.event_id == event.id))
        gl_res = await db.execute(delete(GuestListEntry).where(GuestListEntry.event_id == event.id))
        await db.execute(delete(BulkDispatchJob).where(BulkDispatchJob.event_id == event.id))

        code_res = await db.execute(
            update(CourtesyCode)
            .where(CourtesyCode.event_id == event.id, CourtesyCode.status == "REDEEMED")
            .values(
                status="AVAILABLE",
                redeemed_by_dni_idx=None,
                order_id=None,
                credential_id=None,
                redeemed_at=None,
            )
        )
        await db.execute(
            update(CatalogItem)
            .where(CatalogItem.event_id == event.id)
            .values(stock_sold=0, stock_reserved=0)
        )
        await db.commit()


        accred_stats = {"deleted_credentials": 0, "deleted_checkins": 0}
        headers = {"X-Internal-Service-Token": cfg.internal_service_token}
        try:
            if accreditation_client_factory is not None:
                async with accreditation_client_factory() as client:
                    resp = await client.post(
                        f"/internal/accreditation/events/{event.id}/reset-sales-credentials",
                        headers=headers,
                    )
            else:
                async with httpx.AsyncClient(base_url=cfg.accreditation_service_url, timeout=10.0) as client:
                    resp = await client.post(
                        f"/internal/accreditation/events/{event.id}/reset-sales-credentials",
                        headers=headers,
                    )
            if resp.status_code == 200:
                accred_stats = resp.json()
        except Exception:
            pass

        summary = {
            "ok": True,
            "event_id": event.id,
            "deleted_orders": int(ord_res.rowcount or 0),
            "deleted_physical_batches": int(pb_res.rowcount or 0),
            "deleted_physical_tickets": int(pt_res.rowcount or 0),
            "deleted_guestlist": int(gl_res.rowcount or 0),
            "reset_courtesy_codes": int(code_res.rowcount or 0),
            "deleted_credentials": int(accred_stats.get("deleted_credentials", 0)),
            "deleted_checkins": int(accred_stats.get("deleted_checkins", 0)),
        }
        await audit.record(
            tenant_id=event.tenant_id,
            service=cfg.service_name,
            action="EVENT_SALES_AND_QRS_RESET",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event.id,
            metadata=summary,
        )
        return summary

    @app.delete("/api/v1/registration/events/{event_id}")
    async def delete_tenant_event(
        event_id: str,
        actor: CurrentActor = Depends(require_admin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        event = await _resolve_event(event_id, actor, db)
        await _delete_event_cascade(db, event.id)
        await db.commit()

        await audit.record(
            tenant_id=event.tenant_id,
            service=cfg.service_name,
            action="EVENT_DELETED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event_id,
            metadata={"slug": event.slug},
        )
        return {"deleted": event_id}

    @app.delete("/api/v1/registration/superadmin/events/{event_id}")
    async def superadmin_delete_event(
        event_id: str,
        actor: CurrentActor = Depends(require_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        event = await db.scalar(select(Event).where(Event.id == event_id))
        if event is None:
            raise HTTPException(status_code=404, detail="Evento no encontrado")
        tid = event.tenant_id
        slug = event.slug
        await _delete_event_cascade(db, event.id)
        await db.commit()

        await audit.record(
            tenant_id=tid,
            service=cfg.service_name,
            action="SUPERADMIN_EVENT_DELETED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event_id,
            metadata={"slug": slug},
        )
        return {"deleted": event_id}

    @app.delete("/api/v1/registration/superadmin/tenants/{tenant_id}/events")
    async def superadmin_delete_tenant_events(
        tenant_id: str,
        actor: CurrentActor = Depends(require_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, int]:
        events = (await db.scalars(select(Event).where(Event.tenant_id == tenant_id))).all()
        for ev in events:
            await _delete_event_cascade(db, ev.id)
        await db.commit()

        return {"deleted_events": len(events)}

    @app.get("/api/v1/registration/events/{event_id}/tickets-monitor")
    async def get_tickets_monitor(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Consolidated ticket control and validation monitor across all channels for the active event."""
        event = await _resolve_event(event_id, actor, db)

        # 1. Fetch scan status and staff credentials from accreditation service
        scan_status = await _fetch_credentials_scan_status(event.id)
        staff_list = await _fetch_staff_monitor(event.id)

        # 2. Pre-fetch catalog items for name/type lookup
        catalog_items = {
            i.id: i
            for i in (await db.scalars(select(CatalogItem).where(CatalogItem.event_id == event.id))).all()
        }
        item_code_map = {i.code: i for i in catalog_items.values()}

        all_tickets: list[dict[str, Any]] = []

        # 3. Channel: Online Orders / Ventas Online
        orders = (
            await db.scalars(
                select(Order)
                .where(Order.event_id == event.id)
                .order_by(Order.created_at.desc())
            )
        ).all()
        order_ids = [o.id for o in orders]
        order_items_by_order: dict[str, list[OrderItem]] = defaultdict(list)
        if order_ids:
            all_ois = (
                await db.scalars(select(OrderItem).where(OrderItem.order_id.in_(order_ids)))
            ).all()
            for oi in all_ois:
                order_items_by_order[oi.order_id].append(oi)

        part_ids = list({o.participant_id for o in orders if o.participant_id})
        participants_by_id: dict[str, Participant] = {}
        if part_ids:
            all_parts = (
                await db.scalars(select(Participant).where(Participant.id.in_(part_ids)))
            ).all()
            participants_by_id = {p.id: p for p in all_parts}

        for ord_obj in orders:
            p = participants_by_id.get(ord_obj.participant_id)
            buyer_name = "Anónimo"
            buyer_dni = "----"
            if p:
                try:
                    buyer_name = pii_crypto.decrypt(p.full_name_encrypted, aad=event.id)
                except Exception:
                    buyer_name = "Cliente"
                buyer_dni = p.dni_last4

            ois = order_items_by_order.get(ord_obj.id, [])
            items_desc_list = []
            has_interaction = False
            for oi in ois:
                ci = catalog_items.get(oi.catalog_item_id)
                ci_name = ci.name if ci else oi.item_code
                if ci and ci.item_type != "ENTRY":
                    has_interaction = True
                items_desc_list.append(f"{oi.quantity}x {ci_name}")
            items_desc = ", ".join(items_desc_list) or "Entrada General"

            scan_info = scan_status.get(ord_obj.credential_id or "", {})
            is_scanned = bool(scan_info.get("is_redeemed", False))
            short_code = scan_info.get("short_code") or (f"EP-{ord_obj.id[:8].upper()}" if ord_obj.credential_id else "SIN-QR")

            all_tickets.append(
                {
                    "id": f"ord_{ord_obj.id}",
                    "channel": "VENTAS_ONLINE",
                    "channel_label": "Venta Online",
                    "channel_badge": "primary",
                    "holder_name": buyer_name,
                    "holder_id": buyer_dni,
                    "item_name": items_desc,
                    "item_type": "INTERACTION" if has_interaction else "ENTRY",
                    "short_code": short_code,
                    "issue_status": ord_obj.status,
                    "is_redeemed": is_scanned,
                    "scan_status_label": "CANJEADO" if is_scanned else ("EMITIDO" if ord_obj.status == "PAID" else "PENDIENTE"),
                    "scanned_at": scan_info.get("scanned_at"),
                    "gate_id": scan_info.get("gate_id"),
                    "created_at": _as_utc(ord_obj.created_at).isoformat(),
                    "valid_day_scope": getattr(ord_obj, "valid_day_scope", None),
                    "qr_token": ord_obj.qr_token,
                    "amount_cents": ord_obj.total_cents,
                }
            )

        # 4. Channel: Physical Tickets / Taquilla Física
        batches = (
            await db.scalars(
                select(PhysicalTicketBatch)
                .where(PhysicalTicketBatch.event_id == event.id)
                .order_by(PhysicalTicketBatch.created_at.desc())
            )
        ).all()
        batch_ids = [b.id for b in batches]
        if batch_ids:
            ptickets = (
                await db.scalars(
                    select(PhysicalTicket)
                    .where(PhysicalTicket.batch_id.in_(batch_ids))
                    .order_by(PhysicalTicket.sequence_number.asc())
                )
            ).all()
            batch_map = {b.id: b for b in batches}
            for pt in ptickets:
                b = batch_map.get(pt.batch_id)
                b_item = catalog_items.get(b.catalog_item_id) if b else None
                item_label = b_item.name if b_item else (b.batch_name if b else "Entrada Física")
                scan_info = scan_status.get(pt.credential_id or "", {})
                is_scanned = bool(scan_info.get("is_redeemed", False))
                sec_val = getattr(pt, "security_code", None)
                short_code = sec_val or scan_info.get("short_code") or pt.ticket_number

                all_tickets.append(
                    {
                        "id": f"pt_{pt.id}",
                        "channel": "TAQUILLA_FISICA",
                        "channel_label": "Taquilla Física",
                        "channel_badge": "warning",
                        "holder_name": f"Ticket #{pt.ticket_number}",
                        "holder_id": b.prefix if b else "TAQ",
                        "item_name": item_label,
                        "item_type": "ENTRY",
                        "short_code": short_code,
                        "issue_status": pt.status,
                        "is_redeemed": is_scanned,
                        "scan_status_label": "CANJEADO" if is_scanned else "EMITIDO",
                        "scanned_at": scan_info.get("scanned_at"),
                        "gate_id": scan_info.get("gate_id"),
                        "created_at": _as_utc(pt.created_at).isoformat(),
                        "qr_token": pt.qr_token,
                        "amount_cents": 0,
                    }
                )

        # 5. Channel: Courtesy Codes / Códigos RR.PP.
        courtesy_codes = (
            await db.scalars(
                select(CourtesyCode)
                .where(CourtesyCode.event_id == event.id)
                .order_by(CourtesyCode.created_at.desc())
            )
        ).all()
        promoter_ids = list({c.promoter_id for c in courtesy_codes if c.promoter_id})
        promoters_map: dict[str, Promoter] = {}
        if promoter_ids:
            all_proms = (
                await db.scalars(select(Promoter).where(Promoter.id.in_(promoter_ids)))
            ).all()
            promoters_map = {pr.id: pr for pr in all_proms}

        for cc in courtesy_codes:
            prom = promoters_map.get(cc.promoter_id)
            prom_label = f"RR.PP. ({prom.name})" if prom else "Cortesía Directa"
            scan_info = scan_status.get(cc.credential_id or "", {}) if cc.credential_id else {}
            is_code_redeemed = (cc.status == "REDEEMED")
            is_scanned = bool(scan_info.get("is_redeemed", False)) or is_code_redeemed
            holder_label = (
                scan_info.get("display_name")
                or (f"Canjeado ({cc.code})" if is_code_redeemed else f"Código Cortesía ({cc.code})")
            )
            holder_id = scan_info.get("dni_last4") or "----"
            ci = catalog_items.get(cc.catalog_item_id)
            item_label = ci.name if ci else "Cortesía"

            all_tickets.append(
                {
                    "id": f"cc_{cc.id}",
                    "channel": "CORTESIAS_RRPP",
                    "channel_label": prom_label,
                    "channel_badge": "success",
                    "holder_name": holder_label,
                    "holder_id": holder_id,
                    "item_name": item_label,
                    "item_type": "ENTRY",
                    "short_code": scan_info.get("short_code") or cc.code,
                    "issue_status": cc.status,
                    "is_redeemed": is_scanned,
                    "scan_status_label": "CANJEADO" if is_scanned else ("DISPONIBLE" if cc.status == "AVAILABLE" else cc.status),
                    "scanned_at": scan_info.get("scanned_at") or (_as_utc(cc.redeemed_at).isoformat() if cc.redeemed_at else None),
                    "gate_id": scan_info.get("gate_id") or ("ONLINE_REDEMPTION" if is_code_redeemed else None),
                    "created_at": _as_utc(cc.created_at).isoformat(),
                    "valid_day_scope": getattr(cc, "valid_day", None),
                    "qr_token": "",
                    "amount_cents": 0,
                }
            )

        # 6. Channel: Accredited Staff
        for stf in staff_list:
            is_scanned = bool(stf.get("is_redeemed", False))
            company_lbl = stf.get("company_label") or "Organización"
            all_tickets.append(
                {
                    "id": f"stf_{stf['credential_id']}",
                    "channel": "ACREDITACION_STAFF",
                    "channel_label": f"Staff ({company_lbl})",
                    "channel_badge": "info",
                    "holder_name": stf.get("display_name") or "Staff",
                    "holder_id": stf.get("dni_last4") or "----",
                    "item_name": f"Acreditación Staff ({company_lbl})",
                    "item_type": "STAFF",
                    "short_code": stf.get("short_code") or f"STF-{stf['credential_id'][:8].upper()}",
                    "issue_status": stf.get("status") or "ACTIVE",
                    "is_redeemed": is_scanned,
                    "scan_status_label": "VALIDADO" if is_scanned else "ACTIVO",
                    "scanned_at": stf.get("scanned_at"),
                    "gate_id": stf.get("gate_id"),
                    "created_at": stf.get("created_at") or datetime.now(timezone.utc).isoformat(),
                    "valid_day_scope": stf.get("valid_day_scope"),
                    "qr_token": stf.get("qr_token", ""),
                    "amount_cents": 0,
                }
            )

        # 7. Channel: VIP Guest List
        guests = (
            await db.scalars(
                select(GuestListEntry)
                .where(GuestListEntry.event_id == event.id)
                .order_by(GuestListEntry.created_at.desc())
            )
        ).all()
        for g in guests:
            scan_info = scan_status.get(g.credential_id or "", {}) if g.credential_id else {}
            is_scanned = bool(scan_info.get("is_redeemed", False))
            short_code = scan_info.get("short_code") or (f"GST-{g.id[:8].upper()}" if g.credential_id else "PENDIENTE")
            ci = catalog_items.get(g.catalog_item_id)
            aff_label = (getattr(g, "note", "") or "").strip() or (ci.name if ci else "VIP")

            all_tickets.append(
                {
                    "id": f"gst_{g.id}",
                    "channel": "GUEST_LIST",
                    "channel_label": f"Guest List ({aff_label})",
                    "channel_badge": "secondary",
                    "holder_name": g.display_name,
                    "holder_id": g.dni_last4,
                    "item_name": f"Invitado VIP ({aff_label})",
                    "item_type": "VIP",
                    "short_code": short_code,
                    "issue_status": g.status,
                    "is_redeemed": is_scanned,
                    "scan_status_label": "CANJEADO" if is_scanned else g.status,
                    "scanned_at": scan_info.get("scanned_at"),
                    "gate_id": scan_info.get("gate_id"),
                    "created_at": _as_utc(g.created_at).isoformat(),
                    "qr_token": g.qr_token or "",
                    "amount_cents": 0,
                }
            )

        # 8. Compute global KPIs
        total_tickets = len(all_tickets)
        total_scanned = sum(1 for t in all_tickets if t["is_redeemed"])
        total_pending = total_tickets - total_scanned
        scan_rate_pct = round((total_scanned / total_tickets * 100), 1) if total_tickets > 0 else 0.0

        by_channel = {
            "VENTAS_ONLINE": {"total": 0, "scanned": 0},
            "TAQUILLA_FISICA": {"total": 0, "scanned": 0},
            "CORTESIAS_RRPP": {"total": 0, "scanned": 0},
            "ACREDITACION_STAFF": {"total": 0, "scanned": 0},
            "GUEST_LIST": {"total": 0, "scanned": 0},
        }
        for t in all_tickets:
            ch = t["channel"]
            if ch in by_channel:
                by_channel[ch]["total"] += 1
                if t["is_redeemed"]:
                    by_channel[ch]["scanned"] += 1

        return {
            "event_id": event.id,
            "event_name": event.name,
            "summary": {
                "total_tickets": total_tickets,
                "total_scanned": total_scanned,
                "total_pending": total_pending,
                "scan_rate_pct": scan_rate_pct,
                "by_channel": by_channel,
            },
            "tickets": all_tickets,
        }

    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(create_registration_app(), host="0.0.0.0", port=8002)
