"""FastAPI application for accreditation-service.

Handles:
- Represented companies & private staff invite links (default 6, Supervisor up to 10, Admin custom).
- Ed25519 signed QR credentials for both participants and staff.
- Private validator module: atomic online check-in + offline contingency bundle & batch sync.
"""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import io
import json
import re
import secrets
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import jwt
import qrcode
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession

from services.accreditation_service.config import AccreditationSettings
from services.accreditation_service.models import (
    AccreditedCompany,
    CheckInLog,
    Credential,
    ProviderAccreditation,
    ProviderSheetConfig,
    StaffMember,
)
from services.accreditation_service.schemas import (
    AccreditedCompanyResponse,
    CheckInRequest,
    CheckInResponse,
    CredentialLookupRequest,
    CredentialLookupResponse,
    CreateAccreditedCompanyRequest,
    IssueInternalCredentialRequest,
    OfflineBundleResponse,
    OfflineCredentialSnapshot,
    OfflineSyncBatchRequest,
    OfflineSyncBatchResponse,
    OfflineSyncResultItem,
    ProviderAccreditationItem,
    ProviderResetDatesRequest,
    ProviderSheetConfigRequest,
    ProviderSheetConfigResponse,
    RegisterStaffByInviteRequest,
    StaffCredentialResponse,
    UpdateCompanyQuotaRequest,
    UpdateEventCredentialsValidityRequest,
)
from shared_kernel.audit_client import AuditClient
from shared_kernel.crypto import (
    PIIEncryptor,
    ensure_ed25519_keypair,
    generate_secure_token,
    hash_opaque_token,
    load_ed25519_public_key,
    mask_dni,
    normalize_dni,
    public_key_to_pem,
    sign_qr_credential,
    verify_qr_credential,
)
from shared_kernel.database import Base, create_service_db, get_db_session, init_db_schema
from shared_kernel.email_service import dispatch_tenant_email_internal, render_staff_credential_email_html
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


async def _ensure_accreditation_schema_columns(conn: AsyncConnection) -> None:
    is_pg = conn.dialect.name == "postgresql"
    pg_stmts = [
        "ALTER TABLE accredited_companies ADD COLUMN IF NOT EXISTS invite_token_encrypted VARCHAR(512)",
        "ALTER TABLE credentials ADD COLUMN IF NOT EXISTS short_code VARCHAR(24)",
        "ALTER TABLE credentials ADD COLUMN IF NOT EXISTS dni_blind_index VARCHAR(64)",
        "ALTER TABLE credentials ADD COLUMN IF NOT EXISTS valid_day_scope VARCHAR(160)",
        "ALTER TABLE credentials ALTER COLUMN valid_day_scope TYPE VARCHAR(160)",
        "ALTER TABLE provider_sheet_configs ADD COLUMN IF NOT EXISTS guests_sheet_url TEXT",
        "ALTER TABLE provider_sheet_configs ADD COLUMN IF NOT EXISTS guests_sheet_id VARCHAR(120)",
        "ALTER TABLE provider_sheet_configs ADD COLUMN IF NOT EXISTS guests_gid VARCHAR(40)",
        "ALTER TABLE provider_sheet_configs ADD COLUMN IF NOT EXISTS guests_last_synced_at TIMESTAMPTZ",
        "ALTER TABLE provider_sheet_configs ADD COLUMN IF NOT EXISTS guests_last_sync_count INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE provider_sheet_configs ADD COLUMN IF NOT EXISTS guests_last_sync_summary TEXT",
        "ALTER TABLE provider_accreditations ADD COLUMN IF NOT EXISTS sheet_category VARCHAR(32) NOT NULL DEFAULT 'PROVEEDORES'",
    ]
    sqlite_stmts = [
        "ALTER TABLE accredited_companies ADD COLUMN invite_token_encrypted VARCHAR(512)",
        "ALTER TABLE credentials ADD COLUMN short_code VARCHAR(24)",
        "ALTER TABLE credentials ADD COLUMN dni_blind_index VARCHAR(64)",
        "ALTER TABLE credentials ADD COLUMN valid_day_scope VARCHAR(60)",
        "ALTER TABLE provider_sheet_configs ADD COLUMN guests_sheet_url TEXT",
        "ALTER TABLE provider_sheet_configs ADD COLUMN guests_sheet_id VARCHAR(120)",
        "ALTER TABLE provider_sheet_configs ADD COLUMN guests_gid VARCHAR(40)",
        "ALTER TABLE provider_sheet_configs ADD COLUMN guests_last_synced_at DATETIME",
        "ALTER TABLE provider_sheet_configs ADD COLUMN guests_last_sync_count INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE provider_sheet_configs ADD COLUMN guests_last_sync_summary TEXT",
        "ALTER TABLE provider_accreditations ADD COLUMN sheet_category VARCHAR(32) NOT NULL DEFAULT 'PROVEEDORES'",
    ]
    for stmt in (pg_stmts if is_pg else sqlite_stmts):
        try:
            async with conn.begin_nested():
                await conn.execute(text(stmt))
        except Exception:
            pass


SHORT_CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"


def _generate_short_code(prefix: str = "EP") -> str:
    """Generate an unambiguous human-friendly alphanumeric short code (e.g. EP-9F4K-2B7A)."""
    p1 = "".join(secrets.choice(SHORT_CODE_ALPHABET) for _ in range(4))
    p2 = "".join(secrets.choice(SHORT_CODE_ALPHABET) for _ in range(4))
    return f"{prefix}-{p1}-{p2}"


def _extract_potential_dni(raw: str) -> str | None:
    """Extract potential 8-digit Peruvian DNI from raw input or barcode scanner payload (PDF417, Code 128, MRZ)."""
    if not raw:
        return None
    raw_s = raw.strip()
    if len(raw_s) == 8 and raw_s.isdigit():
        return raw_s
    import re
    # Check for Peruvian MRZ prefix "PER" followed by 8 digits
    m_per = re.search(r"PER(\d{8})", raw_s, re.IGNORECASE)
    if m_per:
        return m_per.group(1)
    # Match any isolated 8-digit sequence (not surrounded by other digits)
    m = re.search(r"(?<!\d)\d{8}(?!\d)", raw_s)
    if m:
        return m.group(0)
    # Check if raw string begins with 8 digits
    m_start = re.match(r"^(\d{8})", raw_s)
    if m_start:
        return m_start.group(1)
    digits = re.sub(r"\D", "", raw_s)
    if len(digits) == 8:
        return digits
    if len(digits) == 9:
        return digits[:8]
    return None


_SPANISH_MONTHS = {
    "ene": 1, "enero": 1, "jan": 1,
    "feb": 2, "febrero": 2,
    "mar": 3, "marzo": 3,
    "abr": 4, "abril": 4, "apr": 4,
    "may": 5, "mayo": 5,
    "jun": 6, "junio": 6,
    "jul": 7, "julio": 7,
    "ago": 8, "agosto": 8, "aug": 8,
    "sep": 9, "set": 9, "sept": 9, "septiembre": 9, "setiembre": 9,
    "oct": 10, "octubre": 10,
    "nov": 11, "noviembre": 11,
    "dic": 12, "diciembre": 12, "dec": 12,
}


def _today_iso_in_tz(tz_name: str = "America/Lima") -> str:
    """Return current YYYY-MM-DD date in the given IANA timezone (fallback UTC-5)."""
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = timezone(timedelta(hours=-5))
    return datetime.now(tz).date().isoformat()


def _parse_google_sheet_url(url: str) -> tuple[str, str]:
    """Extract (sheet_id, gid) from a Google Sheets URL."""
    m = re.search(r"/spreadsheets/d/([a-zA-Z0-9-_]+)", url.strip())
    if not m:
        raise ValueError("URL de Google Sheets inválida. Debe contener '/spreadsheets/d/<ID>'.")
    sheet_id = m.group(1)
    m_gid = re.search(r"[?#&]gid=(\d+)", url)
    gid = m_gid.group(1) if m_gid else "0"
    return sheet_id, gid


def _parse_spanish_date_header(header: str, default_year: int | None = None) -> str | None:
    """Parse column header like '3 dic 2026', '03/12/2026', or '2026-12-03' into ISO 'YYYY-MM-DD'."""
    h = (header or "").strip().lower()
    if not h:
        return None
    # ISO YYYY-MM-DD
    m_iso = re.match(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$", h)
    if m_iso:
        y, mo, d = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
        return f"{y:04d}-{mo:02d}-{d:02d}"
    # DD/MM/YYYY or DD-MM-YYYY
    m_dmy = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{2,4})$", h)
    if m_dmy:
        d, mo, y = int(m_dmy.group(1)), int(m_dmy.group(2)), int(m_dmy.group(3))
        if y < 100:
            y += 2000
        return f"{y:04d}-{mo:02d}-{d:02d}"
    # '3 dic 2026' or '3 dic'
    m_txt = re.match(r"^(\d{1,2})\s+([a-záéíóúñ]+)(?:\s+(\d{4}))?$", h)
    if m_txt:
        d = int(m_txt.group(1))
        mon_str = m_txt.group(2)
        y = int(m_txt.group(3)) if m_txt.group(3) else (default_year or datetime.now(timezone.utc).year)
        mo = _SPANISH_MONTHS.get(mon_str)
        if mo and 1 <= d <= 31:
            return f"{y:04d}-{mo:02d}-{d:02d}"
    return None


def _format_provider_day_scope(authorized_dates: list[str], authorized_phases: dict[str, str]) -> str:
    """Build concise human-readable day/phase summary (e.g. 'MONTAJE: 03,04/12 · EVENTO: 05,06/12')."""
    if not authorized_dates:
        return "SIN FECHAS"
    grouped: dict[str, list[str]] = {}
    for iso in sorted(authorized_dates):
        phase = (authorized_phases.get(iso) or "HABILITADO").strip().upper()
        parts = iso.split("-")
        short_d = f"{parts[2]}/{parts[1]}" if len(parts) == 3 else iso
        grouped.setdefault(phase, []).append(short_d)
    chunks = [f"{ph}: {', '.join(ds)}" for ph, ds in grouped.items()]
    summary = " · ".join(chunks)
    return summary[:155]


def _parse_provider_sheet_csv(csv_text: str, category: str = "PROVEEDORES") -> list[dict]:
    """Parse the Google Sheets CSV export for Production/Providers or Invitados into normalized records."""
    rows = list(csv.reader(io.StringIO(csv_text)))
    if not rows:
        return []

    header_idx = None
    for idx, row in enumerate(rows[:15]):
        norm_cells = [c.strip().upper() for c in row]
        if any("DNI" in c for c in norm_cells) and (
            any("NOMBRE" in c for c in norm_cells) or any("APELLIDO" in c for c in norm_cells)
        ):
            header_idx = idx
            break

    if header_idx is None:
        raise ValueError("No se encontró la fila de encabezados con 'NOMBRE', 'APELLIDO' y 'DNI' en la hoja.")

    header_row = [c.strip() for c in rows[header_idx]]
    phase_row = [c.strip().upper() for c in rows[header_idx - 1]] if header_idx > 0 else []

    def _find_col(keywords: tuple[str, ...]) -> int | None:
        for i, h in enumerate(header_row):
            hu = h.upper()
            if any(kw in hu for kw in keywords):
                return i
        return None

    col_loc = _find_col(("UBICACIÓN", "UBICACION", "AREA", "ÁREA", "ZONA"))
    col_comp = _find_col(("EMPRESA", "PROVEEDOR", "MARCA", "STAND", "CATEGORÍA", "CATEGORIA", "TIPO", "ORGANIZACION", "ORGANIZACIÓN"))
    col_resp = _find_col(("RESPONSABLE", "ENCARGADO", "CONTACTO", "INVITADO POR", "ANFITRION", "ANFITRIÓN"))
    col_first = _find_col(("NOMBRE", "NOMBRES"))
    col_pat = _find_col(("APELLIDO PATERNO", "PATERNO"))
    col_mat = _find_col(("APELLIDO MATERNO", "MATERNO"))
    col_dni = _find_col(("DNI", "DOCUMENTO", "DOC"))

    if col_dni is None or col_first is None:
        raise ValueError("Faltan columnas obligatorias ('NOMBRE' y 'DNI').")

    # Detect date columns and forward-fill phase headers (MONTAJE, EVENTO, DESMONTAJE)
    date_cols: list[tuple[int, str, str]] = []
    current_phase = ""
    for col_i in range(len(header_row)):
        if col_i < len(phase_row) and phase_row[col_i]:
            current_phase = phase_row[col_i]
        iso_date = _parse_spanish_date_header(header_row[col_i])
        if iso_date:
            phase_label = current_phase or "HABILITADO"
            date_cols.append((col_i, iso_date, phase_label))

    if not date_cols:
        raise ValueError("No se encontraron columnas de fechas válidas (ej. '3 dic 2026', '03/12/2026') en la hoja.")

    default_company = "INVITADO" if category == "INVITADOS" else "PROVEEDOR"
    valid_marks = {"X", "SI", "SÍ", "1", "TRUE", "OK", "✓", "✔"}
    records_by_dni: dict[str, dict] = {}
    for row in rows[header_idx + 1 :]:
        if not row:
            continue
        raw_dni = (row[col_dni] if col_dni < len(row) else "").strip().upper()
        raw_dni = re.sub(r"[^A-Z0-9]", "", raw_dni)
        first_name = (row[col_first] if col_first < len(row) else "").strip()
        paternal = (row[col_pat] if col_pat is not None and col_pat < len(row) else "").strip()
        maternal = (row[col_mat] if col_mat is not None and col_mat < len(row) else "").strip()
        if len(raw_dni) < 6 or len(raw_dni) > 20 or not (first_name or paternal):
            continue

        # Normalize 7-digit numeric Peruvian DNI (Excel/Sheets drops leading zero)
        if raw_dni.isdigit() and len(raw_dni) == 7:
            norm_dni = raw_dni.zfill(8)
        else:
            norm_dni = raw_dni

        company = (row[col_comp] if col_comp is not None and col_comp < len(row) else "").strip() or default_company
        location_area = (row[col_loc] if col_loc is not None and col_loc < len(row) else "").strip() or None
        responsible = (row[col_resp] if col_resp is not None and col_resp < len(row) else "").strip() or None

        auth_dates: list[str] = []
        auth_phases: dict[str, str] = {}
        for col_i, iso_date, phase_label in date_cols:
            cell_val = (row[col_i] if col_i < len(row) else "").strip().upper()
            if cell_val in valid_marks:
                if iso_date not in auth_phases:
                    auth_dates.append(iso_date)
                auth_phases[iso_date] = phase_label

        full_name = " ".join(p for p in (first_name, paternal, maternal) if p).strip()
        if norm_dni in records_by_dni:
            existing = records_by_dni[norm_dni]
            merged_phases = {**existing["authorized_phases"], **auth_phases}
            merged_dates = sorted(set(existing["authorized_dates"]) | set(auth_dates))
            existing["authorized_dates"] = merged_dates
            existing["authorized_phases"] = merged_phases
            existing["valid_day_scope"] = _format_provider_day_scope(merged_dates, merged_phases)
            if company and company not in existing["company_name"]:
                existing["company_name"] = f"{existing['company_name']} / {company}"[:160]
        else:
            records_by_dni[norm_dni] = {
                "dni": norm_dni,
                "first_name": first_name,
                "paternal_surname": paternal,
                "maternal_surname": maternal,
                "full_name": full_name,
                "company_name": company,
                "location_area": location_area,
                "responsible_name": responsible,
                "authorized_dates": sorted(auth_dates),
                "authorized_phases": auth_phases,
                "valid_day_scope": _format_provider_day_scope(auth_dates, auth_phases),
            }
    return list(records_by_dni.values())


def create_accreditation_app(
    settings: AccreditationSettings | None = None,
    audit_client: AuditClient | None = None,
) -> FastAPI:
    """Create the isolated accreditation-service FastAPI application."""
    cfg = settings or AccreditationSettings()
    engine, session_factory = create_service_db(cfg.database_url)

    jwt_pub_key = load_ed25519_public_key(cfg.keys_dir, "jwt")
    qr_priv_key, qr_pub_key = ensure_ed25519_keypair(cfg.keys_dir, "qr")
    pii_crypto = PIIEncryptor(cfg.pii_master_key_b64, cfg.dni_blind_index_pepper)
    audit = audit_client or AuditClient(cfg.audit_service_url, cfg.internal_service_token)

    company_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
    credential_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    async def get_db():
        async for sess in get_db_session(session_factory):
            yield sess

    require_admin_or_supervisor = make_role_dependency(
        lambda: jwt_pub_key, Role.SUPERADMIN, Role.ADMIN, Role.SUPERVISOR
    )
    require_superadmin = make_role_dependency(lambda: jwt_pub_key, Role.SUPERADMIN)
    require_validator_module = make_role_dependency(
        lambda: jwt_pub_key, Role.SUPERADMIN, Role.ADMIN, Role.SUPERVISOR, Role.VALIDATOR
    )
    require_internal = make_internal_service_dependency(lambda: cfg.internal_service_token)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await init_db_schema(engine, Base.metadata, post_init=_ensure_accreditation_schema_columns)
        yield
        await engine.dispose()

    app = FastAPI(title="EventPass Accreditation Service", version="1.0.0", lifespan=lifespan)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        SlidingWindowRateLimiterMiddleware,
        max_requests=cfg.rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
    )

    def _compute_remaining(entitlements: dict[str, int], redeemed: dict[str, int]) -> dict[str, int]:
        return {
            code: max(0, int(qty) - int(redeemed.get(code, 0)))
            for code, qty in entitlements.items()
        }

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": cfg.service_name}

    # ------------------------------------------------------------------
    # Internal S2S Credential Issuance (called by registration-service)
    # ------------------------------------------------------------------
    @app.post("/internal/accreditation/credentials/issue", status_code=status.HTTP_201_CREATED)
    async def issue_credential_internal(
        payload: IssueInternalCredentialRequest,
        _: None = Depends(require_internal),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        short_code = (payload.short_code or _generate_short_code("EP")).strip().upper()
        cred = Credential(
            tenant_id=payload.tenant_id,
            event_id=payload.event_id,
            order_id=payload.order_id,
            holder_type=payload.holder_type,
            holder_ref_id=payload.holder_ref_id,
            display_name=payload.display_name,
            company_label=payload.company_label,
            dni_last4=payload.dni_last4,
            dni_blind_index=payload.dni_blind_index,
            valid_day_scope=payload.valid_day_scope,
            short_code=short_code,
            entitlements_json=json.dumps(payload.entitlements),
            redeemed_json="{}",
            status="ACTIVE",
            qr_token="pending",
            expires_at=payload.expires_at,
        )
        db.add(cred)
        await db.flush()

        qr_token = sign_qr_credential(
            qr_priv_key,
            cred_id=cred.id,
            tenant_id=cred.tenant_id,
            event_id=cred.event_id,
            holder_type=cred.holder_type,
            dni_last4=cred.dni_last4,
            entitlements=payload.entitlements,
            expires_at=_as_utc(payload.expires_at),
            short_code=short_code,
        )
        cred.qr_token = qr_token
        await db.commit()
        return {"credential_id": cred.id, "qr_token": qr_token, "short_code": short_code}

    # ------------------------------------------------------------------
    # Represented Company & Private Staff Accreditation Link Management
    # ------------------------------------------------------------------
    @app.post(
        "/api/v1/accreditation/companies",
        response_model=AccreditedCompanyResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_accredited_company(
        payload: CreateAccreditedCompanyRequest,
        request: Request,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> AccreditedCompanyResponse:
        """Register an exhibitor/partner company with default 6 staff quota (or custom for ADMIN)."""
        quota = cfg.default_staff_quota
        if payload.custom_quota is not None:
            if actor.role == Role.SUPERVISOR and payload.custom_quota > cfg.supervisor_max_staff_quota:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Supervisor can expand staff quota up to 10; Administrator is required for higher custom quotas.",
                )
            quota = payload.custom_quota

        raw_invite = generate_secure_token(32)
        now = datetime.now(timezone.utc)
        expires_at = payload.event_ends_at or (now + timedelta(hours=cfg.invite_link_ttl_hours))

        company = AccreditedCompany(
            tenant_id=actor.tenant_id,
            event_id=payload.event_id,
            company_name=payload.company_name,
            contact_email_encrypted=pii_crypto.encrypt(payload.contact_email.lower(), aad=actor.tenant_id),
            invite_token_hash=hash_opaque_token(raw_invite),
            invite_token_encrypted=pii_crypto.encrypt(raw_invite, aad=actor.tenant_id),
            staff_quota=quota,
            staff_used=0,
            link_expires_at=expires_at,
            created_by=actor.user_id,
        )
        db.add(company)
        await db.commit()

        fwd_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
        fwd_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
        base_url = f"{fwd_proto or request.url.scheme or 'https'}://{fwd_host}".rstrip("/") if (fwd_host and "accreditation-service" not in fwd_host) else str(request.base_url).rstrip("/")
        full_invite_url = f"{base_url}/acreditacion?token={raw_invite}"

        manual_html = (
            f"<div style='font-family:sans-serif;max-width:580px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;'>"
            f"<h2 style='color:#7c3aed;margin-top:0;'>🎟️ Link Privado de Acreditación Staff — {company.company_name}</h2>"
            f"<p>Hola, se ha habilitado tu enlace privado para acreditar al personal de <strong>{company.company_name}</strong> (Cupo asignado: <strong>{quota} personas</strong>).</p>"
            f"<p style='margin:16px 0;'><a href='{full_invite_url}' style='background:#7c3aed;color:#fff;padding:12px 22px;border-radius:8px;text-decoration:none;font-weight:bold;'>🔗 Abrir Portal de Acreditación Staff</a></p>"
            f"<p style='font-size:12px;color:#475569;word-break:break-all;'>Enlace directo: {full_invite_url}</p>"
            f"<hr style='border:none;border-top:1px solid #e2e8f0;margin:18px 0;' />"
            f"<h3 style='font-size:15px;color:#0f172a;margin-bottom:8px;'>📘 Manual Resumido — ¿Cómo registrar a tu personal?</h3>"
            f"<ol style='font-size:13px;color:#334155;padding-left:18px;line-height:1.6;'>"
            f"<li>Ingresa al enlace privado desde tu PC o celular (no requiere crear contraseña).</li>"
            f"<li>Completa los datos de cada integrante: <strong>Nombre Completo</strong>, <strong>DNI (8 dígitos)</strong> y <strong>Cargo / Área</strong>.</li>"
            f"<li>Al registrar cada persona, el sistema genera automáticamente su <strong>QR criptográfico</strong> y su <strong>código corto</strong> (<code>STF-...</code>).</li>"
            f"<li>El día del evento, tu equipo puede ingresar presentando su <strong>QR</strong> o su <strong>DNI físico</strong> en la puerta asignada.</li>"
            f"</ol>"
            f"<p style='font-size:12px;color:#64748b;'>Vigencia del enlace hasta: {expires_at.strftime('%d/%m/%Y %H:%M UTC')}</p>"
            f"</div>"
        )
        asyncio.create_task(
            dispatch_tenant_email_internal(
                cfg.registration_service_url,
                cfg.internal_service_token,
                actor.tenant_id,
                payload.contact_email.lower().strip(),
                f"🎟️ Link de Acreditación Staff y Manual — {company.company_name}",
                manual_html,
            )
        )

        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="ACCREDITED_COMPANY_CREATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="accredited_company",
            resource_id=company.id,
            metadata={"staff_quota": quota, "event_id": payload.event_id},
        )
        return AccreditedCompanyResponse(
            company_id=company.id,
            tenant_id=company.tenant_id,
            event_id=company.event_id,
            company_name=company.company_name,
            staff_quota=company.staff_quota,
            staff_used=company.staff_used,
            invite_url=f"/acreditacion?token={raw_invite}",
            invite_token=raw_invite,
            link_expires_at=company.link_expires_at,
        )

    @app.patch(
        "/api/v1/accreditation/companies/{company_id}/quota",
        response_model=AccreditedCompanyResponse,
    )
    async def update_company_staff_quota(
        company_id: str,
        payload: UpdateCompanyQuotaRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> AccreditedCompanyResponse:
        """Expand or adjust staff quota: SUPERVISOR <= 10, ADMIN custom."""
        query = select(AccreditedCompany).where(AccreditedCompany.id == company_id)
        if actor.role != Role.SUPERADMIN:
            query = query.where(AccreditedCompany.tenant_id == actor.tenant_id)
        company = await db.scalar(query)
        if company is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Accredited company not found.")

        if actor.role == Role.SUPERVISOR and payload.staff_quota > cfg.supervisor_max_staff_quota:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Supervisor cannot expand staff quota beyond 10. Administrator approval required.",
            )

        if payload.staff_quota < company.staff_used:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Cannot set quota ({payload.staff_quota}) below already registered staff ({company.staff_used}).",
            )

        previous = company.staff_quota
        company.staff_quota = payload.staff_quota
        await db.commit()

        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="STAFF_QUOTA_UPDATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="accredited_company",
            resource_id=company.id,
            metadata={"previous_quota": previous, "new_quota": company.staff_quota},
        )
        return AccreditedCompanyResponse(
            company_id=company.id,
            tenant_id=company.tenant_id,
            event_id=company.event_id,
            company_name=company.company_name,
            staff_quota=company.staff_quota,
            staff_used=company.staff_used,
            link_expires_at=company.link_expires_at,
        )

    @app.get(
        "/api/v1/accreditation/companies",
        response_model=list[AccreditedCompanyResponse],
    )
    async def list_accredited_companies(
        event_id: str | None = None,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[AccreditedCompanyResponse]:
        """List accredited partner companies inside the actor's tenant with decrypted invite tokens."""
        stmt = select(AccreditedCompany)
        if actor.role != Role.SUPERADMIN:
            stmt = stmt.where(AccreditedCompany.tenant_id == actor.tenant_id)
        if event_id:
            stmt = stmt.where(AccreditedCompany.event_id == event_id)
        rows = (await db.scalars(stmt.order_by(AccreditedCompany.created_at.desc()))).all()
        result: list[AccreditedCompanyResponse] = []
        for c in rows:
            raw_token: str | None = None
            if c.invite_token_encrypted:
                try:
                    raw_token = pii_crypto.decrypt(c.invite_token_encrypted, aad=c.tenant_id)
                except Exception:
                    raw_token = None
            result.append(
                AccreditedCompanyResponse(
                    company_id=c.id,
                    tenant_id=c.tenant_id,
                    event_id=c.event_id,
                    company_name=c.company_name,
                    staff_quota=c.staff_quota,
                    staff_used=c.staff_used,
                    invite_url=f"/acreditacion?token={raw_token}" if raw_token else None,
                    invite_token=raw_token,
                    link_expires_at=c.link_expires_at,
                )
            )
        return result

    @app.post(
        "/api/v1/accreditation/companies/{company_id}/regenerate-link",
        response_model=AccreditedCompanyResponse,
    )
    async def regenerate_company_invite_link(
        company_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> AccreditedCompanyResponse:
        """Regenerate a fresh private accreditation invite link for a company."""
        company = await db.scalar(select(AccreditedCompany).where(AccreditedCompany.id == company_id))
        if not company:
            raise HTTPException(status_code=404, detail="Empresa no encontrada")
        if actor.role != Role.SUPERADMIN and company.tenant_id != actor.tenant_id:
            raise HTTPException(status_code=403, detail="No autorizado")

        raw_invite = generate_secure_token(32)
        company.invite_token_hash = hash_opaque_token(raw_invite)
        company.invite_token_encrypted = pii_crypto.encrypt(raw_invite, aad=company.tenant_id)
        now = datetime.now(timezone.utc)
        if _as_utc(company.link_expires_at) <= now:
            company.link_expires_at = now + timedelta(days=30)
        await db.commit()

        await audit.record(
            tenant_id=company.tenant_id,
            service=cfg.service_name,
            action="ACCREDITED_COMPANY_LINK_REGENERATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="accredited_company",
            resource_id=company.id,
        )
        return AccreditedCompanyResponse(
            company_id=company.id,
            tenant_id=company.tenant_id,
            event_id=company.event_id,
            company_name=company.company_name,
            staff_quota=company.staff_quota,
            staff_used=company.staff_used,
            invite_url=f"/acreditacion?token={raw_invite}",
            invite_token=raw_invite,
            link_expires_at=company.link_expires_at,
        )

    @app.delete("/api/v1/accreditation/companies/{company_id}")
    async def delete_accredited_company(
        company_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        """Delete an accredited company and revoke all issued staff credentials."""
        company = await db.scalar(select(AccreditedCompany).where(AccreditedCompany.id == company_id))
        if not company:
            raise HTTPException(status_code=404, detail="Empresa no encontrada")
        if actor.role != Role.SUPERADMIN and company.tenant_id != actor.tenant_id:
            raise HTTPException(status_code=403, detail="No autorizado")

        staff = (await db.scalars(select(StaffMember).where(StaffMember.company_id == company.id))).all()
        for s in staff:
            if s.credential_id:
                await db.execute(update(Credential).where(Credential.id == s.credential_id).values(status="REVOKED"))
        await db.execute(delete(StaffMember).where(StaffMember.company_id == company.id))
        await db.execute(delete(AccreditedCompany).where(AccreditedCompany.id == company.id))
        await db.commit()

        await audit.record(
            tenant_id=company.tenant_id,
            service=cfg.service_name,
            action="ACCREDITED_COMPANY_DELETED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="accredited_company",
            resource_id=company.id,
        )
        return {"status": "deleted", "company_id": company_id}

    @app.get(
        "/api/v1/accreditation/invite/{invite_token}",
        response_model=AccreditedCompanyResponse,
    )
    async def get_invite_company_summary(
        invite_token: str,
        db: AsyncSession = Depends(get_db),
    ) -> AccreditedCompanyResponse:
        """Public summary for a private company invite link (no staff PII exposed)."""
        token_hash = hash_opaque_token(invite_token)
        company = await db.scalar(
            select(AccreditedCompany).where(
                AccreditedCompany.invite_token_hash == token_hash,
                AccreditedCompany.is_active.is_(True),
            )
        )
        if company is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invalid accreditation invite link.")
        if _as_utc(company.link_expires_at) <= datetime.now(timezone.utc):
            raise HTTPException(status_code=status.HTTP_410_GONE, detail="Accreditation invite link has expired.")
        return AccreditedCompanyResponse(
            company_id=company.id,
            tenant_id=company.tenant_id,
            event_id=company.event_id,
            company_name=company.company_name,
            staff_quota=company.staff_quota,
            staff_used=company.staff_used,
            link_expires_at=company.link_expires_at,
        )

    @app.post(
        "/api/v1/accreditation/invite/{invite_token}/staff",
        response_model=StaffCredentialResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def register_staff_via_private_link(
        invite_token: str,
        payload: RegisterStaffByInviteRequest,
        db: AsyncSession = Depends(get_db),
    ) -> StaffCredentialResponse:
        """Private form link endpoint used by the represented company to accredit its staff."""
        token_hash = hash_opaque_token(invite_token)
        company = await db.scalar(
            select(AccreditedCompany).where(
                AccreditedCompany.invite_token_hash == token_hash,
                AccreditedCompany.is_active.is_(True),
            )
        )
        if company is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invalid accreditation invite link.")

        now = datetime.now(timezone.utc)
        if _as_utc(company.link_expires_at) <= now:
            raise HTTPException(status_code=status.HTTP_410_GONE, detail="Accreditation invite link has expired.")

        try:
            normalized_dni = normalize_dni(payload.dni)
            dni_last4 = mask_dni(normalized_dni)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

        dni_idx = pii_crypto.blind_index_dni(company.tenant_id, company.event_id, normalized_dni)

        async with company_locks[company.id]:
            await db.refresh(company)

            duplicate_staff = await db.scalar(
                select(StaffMember).where(
                    StaffMember.company_id == company.id,
                    StaffMember.dni_blind_index == dni_idx,
                )
            )
            if duplicate_staff is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This DNI is already accredited for this company.",
                )

            # Atomic quota increment preventing concurrent over-accreditation
            res = await db.execute(
                update(AccreditedCompany)
                .where(
                    AccreditedCompany.id == company.id,
                    AccreditedCompany.staff_used < AccreditedCompany.staff_quota,
                )
                .values(staff_used=AccreditedCompany.staff_used + 1)
            )
            if res.rowcount != 1:
                current_quota = company.staff_quota
                await db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Staff quota reached ({current_quota}/{current_quota}). Contact Supervisor/Admin to expand.",
                )

            staff = StaffMember(
                tenant_id=company.tenant_id,
                event_id=company.event_id,
                company_id=company.id,
                dni_blind_index=dni_idx,
                dni_encrypted=pii_crypto.encrypt(normalized_dni, aad=company.event_id),
                dni_last4=dni_last4,
                full_name_encrypted=pii_crypto.encrypt(payload.full_name, aad=company.event_id),
                role_title=payload.role_title,
            )
            db.add(staff)
            await db.flush()

            staff_entitlements = {"ENTRY": 1, "STAFF_ACCESS": 1}
            short_code = _generate_short_code("STF")
            cred = Credential(
                tenant_id=company.tenant_id,
                event_id=company.event_id,
                company_id=company.id,
                holder_type="STAFF",
                holder_ref_id=staff.id,
                display_name=payload.full_name,
                company_label=company.company_name,
                dni_last4=dni_last4,
                dni_blind_index=dni_idx,
                valid_day_scope="Acceso Staff / Completo",
                short_code=short_code,
                entitlements_json=json.dumps(staff_entitlements),
                redeemed_json="{}",
                status="ACTIVE",
                qr_token="pending",
                expires_at=_as_utc(company.link_expires_at) + timedelta(days=7),
            )
            db.add(cred)
            await db.flush()

            cred.qr_token = sign_qr_credential(
                qr_priv_key,
                cred_id=cred.id,
                tenant_id=company.tenant_id,
                event_id=company.event_id,
                holder_type="STAFF",
                dni_last4=dni_last4,
                entitlements=staff_entitlements,
                expires_at=_as_utc(cred.expires_at),
                short_code=short_code,
            )
            staff.credential_id = cred.id
            await db.commit()
            await db.refresh(company)

        if payload.email and payload.email.strip():
            staff_html = render_staff_credential_email_html(
                event_name=f"Acreditación Oficial — {company.company_name}",
                company_name=company.company_name,
                staff_name=payload.full_name,
                role_title=f"{payload.role_title} (Código Manual: {short_code})",
                dni_last4=dni_last4,
            )
            asyncio.create_task(
                dispatch_tenant_email_internal(
                    cfg.registration_service_url,
                    cfg.internal_service_token,
                    company.tenant_id,
                    payload.email.strip(),
                    f"🪪 Tu Credencial Staff QR — {company.company_name} ({short_code})",
                    staff_html,
                    qr_token=cred.qr_token,
                )
            )

        return StaffCredentialResponse(
            staff_id=staff.id,
            company_id=company.id,
            company_name=company.company_name,
            display_name=payload.full_name,
            dni_last4=dni_last4,
            credential_id=cred.id,
            qr_token=cred.qr_token,
            short_code=cred.short_code,
            remaining_quota=max(0, company.staff_quota - company.staff_used),
        )

    @app.post("/api/v1/accreditation/credentials/{credential_id}/revoke")
    async def revoke_credential(
        credential_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        cred = await db.scalar(
            select(Credential).where(Credential.id == credential_id, Credential.tenant_id == actor.tenant_id)
        )
        if cred is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found.")
        cred.status = "REVOKED"
        cred.version += 1
        await db.commit()
        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="CREDENTIAL_REVOKED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="credential",
            resource_id=cred.id,
            metadata={"holder_type": cred.holder_type},
        )
        return {"credential_id": cred.id, "status": cred.status}

    @app.get("/api/v1/accreditation/credentials/{credential_id}/qr-png")
    async def render_qr_png(
        credential_id: str,
        actor: CurrentActor = Depends(require_validator_module),
        db: AsyncSession = Depends(get_db),
    ) -> Response:
        cred = await db.scalar(
            select(Credential).where(Credential.id == credential_id, Credential.tenant_id == actor.tenant_id)
        )
        if cred is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found.")
        img = qrcode.make(cred.qr_token)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return Response(content=buf.getvalue(), media_type="image/png")

    def _resolve_entitlement_target(
        entitlements: dict[str, int],
        redeemed: dict[str, int],
        requested_code: str,
    ) -> tuple[str, int, int]:
        """Resolve requested entitlement code against credential entitlements.

        Supports backward-compatibility when validator asks for 'ENTRY', but credential was
        issued with a specific item code (e.g. {'GNRALSAB': 1}) or vice versa.
        Returns: (effective_code, allowed, used)
        """
        allowed = int(entitlements.get(requested_code, 0))
        used = int(redeemed.get(requested_code, 0))
        if allowed > 0:
            return requested_code, allowed, used

        if requested_code == "ENTRY":
            non_entry_exclusions = {
                "PHOTO", "SIGNATURE", "STAFF_ACCESS", "MERCH",
                "FOTO", "FIRMA", "FOTO_FIRMA", "VIDEO_SALUDO", "POSTER", "MEET_GREET", "TALLER",
            }
            eligible_keys = [
                k for k in entitlements.keys()
                if k not in non_entry_exclusions and not k.startswith("DAY_")
            ]
            for k in eligible_keys:
                k_allowed = int(entitlements.get(k, 0))
                k_used = int(redeemed.get(k, 0))
                if k_allowed > k_used:
                    return k, k_allowed, k_used
            if eligible_keys:
                first_k = eligible_keys[0]
                return first_k, int(entitlements.get(first_k, 0)), int(redeemed.get(first_k, 0))

        return requested_code, 0, 0

    async def _resolve_credential_by_dni(
        db: AsyncSession,
        tenant_id: str,
        event_id: str | None,
        dni_digits: str,
        role: Role,
    ) -> Credential | None:
        """Resolve credential by DNI across Credentials, StaffMember, and Registration Service."""
        if not event_id:
            return None
        dni_idx = pii_crypto.blind_index_dni(tenant_id, event_id, dni_digits)
        # 1. Search in Credential by dni_blind_index directly
        q = select(Credential).where(
            Credential.dni_blind_index == dni_idx,
            Credential.event_id == event_id,
        )
        if role != Role.SUPERADMIN:
            q = q.where(Credential.tenant_id == tenant_id)
        cred = await db.scalar(q.order_by(Credential.created_at.desc()).limit(1))
        if cred:
            return cred

        # 2. Search in StaffMember
        staff_q = select(StaffMember).where(
            StaffMember.dni_blind_index == dni_idx,
            StaffMember.event_id == event_id,
        )
        if role != Role.SUPERADMIN:
            staff_q = staff_q.where(StaffMember.tenant_id == tenant_id)
        staff_m = await db.scalar(staff_q.order_by(StaffMember.created_at.desc()).limit(1))
        if staff_m:
            cred = await db.scalar(
                select(Credential)
                .where(Credential.holder_ref_id == staff_m.id)
                .order_by(Credential.created_at.desc())
                .limit(1)
            )
            if cred:
                return cred

        # 3. Query registration service internal endpoint
        try:
            import httpx
            reg_url = getattr(cfg, "registration_service_url", "http://127.0.0.1:8001")
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.get(
                    f"{reg_url}/internal/registration/events/{event_id}/credential-by-dni/{dni_idx}",
                    headers={"X-Internal-Service-Token": cfg.internal_service_token},
                )
                if resp.status_code == 200:
                    r_data = resp.json()
                    cid = r_data.get("credential_id")
                    if cid:
                        found = await db.scalar(select(Credential).where(Credential.id == cid).limit(1))
                        if found and not found.valid_day_scope and r_data.get("valid_day_scope"):
                            found.valid_day_scope = r_data.get("valid_day_scope")
                        return found
        except Exception:
            pass

        return None

    async def _resolve_credential_by_document_or_dni(
        db: AsyncSession,
        *,
        tenant_id: str,
        event_id: str | None,
        raw_input: str,
        role: Role,
    ) -> Credential | None:
        """Resolve credential by Peruvian DNI (7/8 digits), CE (9 digits), or Passport."""
        dni_candidate = _extract_potential_dni(raw_input)
        if dni_candidate:
            found = await _resolve_credential_by_dni(
                db, tenant_id=tenant_id, event_id=event_id, dni_digits=dni_candidate, role=role
            )
            if found:
                return found
        # Fallback for 7-digit DNIs (zero-padded to 8), 9-digit CE, or alphanumeric passports
        clean_doc = re.sub(r"[\s\-]", "", raw_input.strip().upper())
        if clean_doc and len(clean_doc) >= 6 and event_id:
            candidates = [clean_doc]
            if clean_doc.isdigit() and len(clean_doc) == 7:
                candidates.append(clean_doc.zfill(8))
            for doc in candidates:
                dni_idx = pii_crypto.blind_index_dni(tenant_id, event_id, doc)
                q = select(Credential).where(
                    Credential.dni_blind_index == dni_idx,
                    Credential.event_id == event_id,
                )
                if role != Role.SUPERADMIN:
                    q = q.where(Credential.tenant_id == tenant_id)
                cred = await db.scalar(q.order_by(Credential.created_at.desc()).limit(1))
                if cred:
                    return cred
        return None

    async def _check_provider_date_eligibility(
        db: AsyncSession,
        cred: Credential,
        entitlements: dict[str, int],
        redeemed: dict[str, int],
    ) -> tuple[bool, bool, str, str, str]:
        """Evaluate provider date eligibility & daily reset status.

        Returns (can_redeem, already_redeemed_today, target_key, today_iso, status_label).
        """
        sheet_cfg = await db.scalar(
            select(ProviderSheetConfig).where(ProviderSheetConfig.event_id == cred.event_id).limit(1)
        )
        tz_name = sheet_cfg.timezone_name if sheet_cfg else "America/Lima"
        strict_date = sheet_cfg.strict_date_check if sheet_cfg else True
        allow_reentry = sheet_cfg.allow_reentry_same_day if sheet_cfg else False

        today_iso = _today_iso_in_tz(tz_name)
        today_key = f"DAY_{today_iso}"
        authorized_dates = sorted(k[4:] for k in entitlements if k.startswith("DAY_"))

        if cred.status != "ACTIVE":
            return False, False, today_key, today_iso, cred.status

        if strict_date:
            if today_key not in entitlements:
                dates_txt = ", ".join(authorized_dates) if authorized_dates else "Ninguna"
                return False, False, today_key, today_iso, f"NO HABILITADO HOY ({today_iso}) · Días: {dates_txt}"
            used_today = int(redeemed.get(today_key, 0))
            already_today = (used_today >= 1) and (not allow_reentry)
            return (not already_today), already_today, today_key, today_iso, ("YA INGRESÓ HOY" if already_today else "ACTIVE")

        target_key = today_key if today_key in entitlements else "PROVIDER_ACCESS"
        used_val = int(redeemed.get(target_key, 0))
        already_today = (used_val >= 1) and (not allow_reentry)
        return (not already_today), already_today, target_key, today_iso, ("YA INGRESÓ HOY" if already_today else "ACTIVE")

    # ------------------------------------------------------------------
    # Private Validator Module: Online Check-in + Offline Contingency
    # ------------------------------------------------------------------
    @app.post("/api/v1/accreditation/lookup-credential", response_model=CredentialLookupResponse)
    async def lookup_credential(
        payload: CredentialLookupRequest,
        actor: CurrentActor = Depends(require_validator_module),
        db: AsyncSession = Depends(get_db),
    ) -> CredentialLookupResponse:
        """Lookup and preview credential status before physical gate validation/redemption."""
        raw_code = payload.code.strip()
        cred: Credential | None = None
        if "." in raw_code:
            try:
                claims = verify_qr_credential(raw_code, qr_pub_key)
            except jwt.ExpiredSignatureError:
                # Signature still verified; DB cred.expires_at decides validity (allows extending printed QRs)
                claims = jwt.decode(raw_code, qr_pub_key, algorithms=["EdDSA"], options={"verify_exp": False})
            except jwt.InvalidTokenError as exc:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Firma de código QR inválida.") from exc

            if actor.role != Role.SUPERADMIN and claims.get("tid") != actor.tenant_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="El código QR pertenece a otra organización.",
                )
            query = select(Credential).where(Credential.id == claims["cid"])
            if actor.role != Role.SUPERADMIN:
                query = query.where(Credential.tenant_id == actor.tenant_id)
            cred = await db.scalar(query)
        else:
            clean_code = raw_code.upper()
            query = select(Credential).where(
                (func.upper(Credential.short_code) == clean_code)
                | (Credential.holder_ref_id == raw_code)
                | (Credential.id == raw_code)
                | (func.upper(Credential.display_name).like(f"%#{clean_code}%"))
            )
            if actor.role != Role.SUPERADMIN:
                query = query.where(Credential.tenant_id == actor.tenant_id)
            cred = await db.scalar(query)

            if cred is None:
                cred = await _resolve_credential_by_document_or_dni(
                    db,
                    tenant_id=actor.tenant_id,
                    event_id=payload.event_id,
                    raw_input=raw_code,
                    role=actor.role,
                )

        if cred is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Entrada o credencial no encontrada para '{raw_code}'.",
            )

        if payload.event_id and cred.event_id != payload.event_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Esta credencial corresponde a un evento distinto al seleccionado.",
            )

        entitlements: dict[str, int] = json.loads(cred.entitlements_json or "{}")
        redeemed: dict[str, int] = json.loads(cred.redeemed_json or "{}")

        last_log = await db.scalar(
            select(CheckInLog)
            .where(CheckInLog.credential_id == cred.id, CheckInLog.outcome.in_(["GRANTED", "SYNCED_GRANTED"]))
            .order_by(CheckInLog.scanned_at.desc())
            .limit(1)
        )

        if cred.holder_type == "PROVIDER":
            can_redeem, is_already_redeemed, _target_key, _today_iso, status_label = await _check_provider_date_eligibility(
                db, cred, entitlements, redeemed
            )
            eff_status = status_label
        else:
            day_keys = sorted(k[4:] for k in entitlements if k.startswith("DAY_"))
            today_iso = _today_iso_in_tz("America/Lima")
            date_ok = (not day_keys) or (today_iso in day_keys)
            is_expired = bool(cred.expires_at and _as_utc(cred.expires_at) <= datetime.now(timezone.utc))
            is_already_redeemed = any(
                int(v) >= int(entitlements.get(k, 1))
                for k, v in redeemed.items()
                if k in entitlements and not k.startswith("DAY_")
            )
            has_remaining = any(
                int(redeemed.get(k, 0)) < int(qty)
                for k, qty in entitlements.items()
                if not k.startswith("DAY_")
            )
            can_redeem = (cred.status == "ACTIVE") and date_ok and (not is_expired) and has_remaining
            if is_expired:
                eff_status = "CREDENCIAL VENCIDA (EXPIRADA)"
            elif not date_ok:
                eff_status = f"VENCIDA / NO VÁLIDA HOY ({today_iso}) · Válida solo: {', '.join(day_keys)}"
            else:
                eff_status = cred.status

        display_short_code = cred.short_code or f"EP-{cred.id[:8].upper()}"
        eff_day_scope = cred.valid_day_scope or (", ".join(sorted(k[4:] for k in entitlements if k.startswith("DAY_"))) or None)

        return CredentialLookupResponse(
            found=True,
            credential_id=cred.id,
            qr_token=cred.qr_token,
            short_code=display_short_code,
            display_name=cred.display_name,
            dni_last4=cred.dni_last4,
            holder_type=cred.holder_type,
            company_label=cred.company_label,
            valid_day_scope=eff_day_scope,
            status=eff_status,
            entitlements=entitlements,
            redeemed=redeemed,
            is_already_redeemed=is_already_redeemed,
            can_redeem=can_redeem,
            last_scanned_at=_as_utc(last_log.scanned_at).isoformat() if last_log else None,
            last_gate_id=last_log.gate_id if last_log else None,
            expires_at=_as_utc(cred.expires_at).isoformat() if cred.expires_at else None,
        )

    @app.post("/api/v1/accreditation/check-in", response_model=CheckInResponse)
    async def online_check_in(
        payload: CheckInRequest,
        actor: CurrentActor = Depends(require_validator_module),
        db: AsyncSession = Depends(get_db),
    ) -> CheckInResponse:
        """Private online check-in validating Ed25519 QR signature or short code and atomically redeeming entitlement."""
        token_or_code = (payload.code or payload.qr_token or "").strip()
        if not token_or_code:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Token QR o código requerido.")

        if "." in token_or_code:
            try:
                claims = verify_qr_credential(token_or_code, qr_pub_key)
            except jwt.ExpiredSignatureError:
                claims = jwt.decode(token_or_code, qr_pub_key, algorithms=["EdDSA"], options={"verify_exp": False})
            except jwt.InvalidTokenError as exc:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid QR signature.") from exc

            if actor.role != Role.SUPERADMIN and claims.get("tid") != actor.tenant_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cross-tenant QR rejected: credential belongs to a different organization.",
                )
            cred_id = claims["cid"]
        else:
            clean_code = token_or_code.upper()
            cred_query = select(Credential).where(
                (func.upper(Credential.short_code) == clean_code)
                | (Credential.holder_ref_id == token_or_code)
                | (Credential.id == token_or_code)
                | (func.upper(Credential.display_name).like(f"%#{clean_code}%"))
            )
            if actor.role != Role.SUPERADMIN:
                cred_query = cred_query.where(Credential.tenant_id == actor.tenant_id)
            found_cred = await db.scalar(cred_query)
            if found_cred is None:
                found_cred = await _resolve_credential_by_document_or_dni(
                    db,
                    tenant_id=actor.tenant_id,
                    event_id=payload.event_id,
                    raw_input=token_or_code,
                    role=actor.role,
                )
            if found_cred is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"No se encontró ninguna credencial con el código o DNI '{token_or_code}'.",
                )
            cred_id = found_cred.id

        scan_id = payload.client_scan_id or f"online-{secrets.token_hex(12)}"

        async with credential_locks[cred_id]:
            query = select(Credential).where(Credential.id == cred_id)
            if actor.role != Role.SUPERADMIN:
                query = query.where(Credential.tenant_id == actor.tenant_id)
            cred = await db.scalar(query)
            if cred is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found.")
            if cred.status != "ACTIVE":
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Credential is {cred.status}.")
            if cred.expires_at and _as_utc(cred.expires_at) <= datetime.now(timezone.utc):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Credencial vencida: superó su fecha límite de uso.")

            entitlements: dict[str, int] = json.loads(cred.entitlements_json)
            redeemed: dict[str, int] = json.loads(cred.redeemed_json)

            if cred.holder_type == "PROVIDER":
                can_redeem_prov, already_today, target_code, today_iso, status_label = await _check_provider_date_eligibility(
                    db, cred, entitlements, redeemed
                )
                if not can_redeem_prov:
                    if already_today:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=f"Proveedor ya registró su ingreso para hoy ({today_iso}).",
                        )
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=status_label,
                    )
                redeemed[target_code] = int(redeemed.get(target_code, 0)) + 1
            else:
                day_keys = sorted(k[4:] for k in entitlements if k.startswith("DAY_"))
                if day_keys:
                    today_iso = _today_iso_in_tz("America/Lima")
                    if today_iso not in day_keys:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"Entrada válida únicamente para: {', '.join(day_keys)} (hoy es {today_iso}).",
                        )
                target_code, allowed, used = _resolve_entitlement_target(
                    entitlements, redeemed, payload.entitlement_code
                )

                if allowed <= 0:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Credential does not include '{payload.entitlement_code}'.",
                    )
                if used >= allowed:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Entitlement '{target_code}' already fully redeemed ({used}/{allowed}).",
                    )

                redeemed[target_code] = used + 1
                if target_code != payload.entitlement_code:
                    redeemed[payload.entitlement_code] = int(redeemed.get(payload.entitlement_code, 0)) + 1
                if target_code == "ENTRY":
                    non_entry_exclusions = {
                        "PHOTO", "SIGNATURE", "STAFF_ACCESS", "MERCH", "ENTRY",
                        "FOTO", "FIRMA", "FOTO_FIRMA", "VIDEO_SALUDO", "POSTER", "MEET_GREET", "TALLER",
                    }
                    for k in entitlements.keys():
                        if k not in non_entry_exclusions and redeemed.get(k, 0) < entitlements.get(k, 0):
                            redeemed[k] = int(redeemed.get(k, 0)) + 1
                            break

            res = await db.execute(
                update(Credential)
                .where(Credential.id == cred.id, Credential.version == cred.version)
                .values(redeemed_json=json.dumps(redeemed), version=cred.version + 1)
            )
            if res.rowcount != 1:
                await db.rollback()
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Concurrent check-in conflict.")

            now = datetime.now(timezone.utc)
            db.add(
                CheckInLog(
                    tenant_id=cred.tenant_id,
                    event_id=cred.event_id,
                    credential_id=cred.id,
                    entitlement_code=payload.entitlement_code,
                    mode="ONLINE",
                    outcome="GRANTED",
                    gate_id=payload.gate_id,
                    device_id=actor.device_id or payload.device_id,
                    validator_user_id=actor.user_id,
                    client_scan_id=scan_id,
                    scanned_at=now,
                )
            )
            await db.commit()

        remaining_map = _compute_remaining(entitlements, redeemed)
        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="CHECKIN_ONLINE_GRANTED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="credential",
            resource_id=cred.id,
            metadata={"entitlement": payload.entitlement_code, "gate_id": payload.gate_id},
        )
        return CheckInResponse(
            outcome="GRANTED",
            credential_id=cred.id,
            holder_type=cred.holder_type,
            display_name=cred.display_name,
            company_label=cred.company_label,
            valid_day_scope=cred.valid_day_scope,
            dni_last4=cred.dni_last4,
            entitlement_code=payload.entitlement_code,
            remaining_for_code=remaining_map.get(payload.entitlement_code, remaining_map.get(target_code, 0)),
            all_remaining=remaining_map,
            short_code=cred.short_code,
        )

    @app.get(
        "/api/v1/accreditation/events/{event_id}/offline-bundle",
        response_model=OfflineBundleResponse,
    )
    async def download_offline_contingency_bundle(
        event_id: str,
        actor: CurrentActor = Depends(require_validator_module),
        db: AsyncSession = Depends(get_db),
    ) -> OfflineBundleResponse:
        """Download signed contingency snapshot + Ed25519 public key for offline gate operation."""
        query = select(Credential).where(Credential.event_id == event_id)
        if actor.role != Role.SUPERADMIN:
            query = query.where(Credential.tenant_id == actor.tenant_id)
        creds = (await db.scalars(query)).all()

        snapshots = [
            OfflineCredentialSnapshot(
                credential_id=c.id,
                holder_type=c.holder_type,
                display_name=c.display_name,
                company_label=c.company_label,
                valid_day_scope=c.valid_day_scope,
                dni_blind_index=c.dni_blind_index,
                dni_last4=c.dni_last4,
                status=c.status,
                short_code=c.short_code,
                entitlements=json.loads(c.entitlements_json),
                redeemed=json.loads(c.redeemed_json),
            )
            for c in creds
        ]
        snapshot_bytes = json.dumps(
            [s.model_dump() for s in snapshots], sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        digest = hashlib.sha256(snapshot_bytes).hexdigest()
        now = datetime.now(timezone.utc)
        target_tid = creds[0].tenant_id if creds else actor.tenant_id

        bundle_token = jwt.encode(
            {
                "tid": target_tid,
                "eid": event_id,
                "digest": digest,
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(hours=24)).timestamp()),
            },
            qr_priv_key,
            algorithm="EdDSA",
        )
        return OfflineBundleResponse(
            tenant_id=target_tid,
            event_id=event_id,
            generated_at=now,
            qr_public_key_pem=public_key_to_pem(qr_pub_key),
            credentials=snapshots,
            bundle_token=bundle_token,
        )

    @app.post(
        "/api/v1/accreditation/events/{event_id}/offline-sync",
        response_model=OfflineSyncBatchResponse,
    )
    async def sync_offline_checkins(
        event_id: str,
        payload: OfflineSyncBatchRequest,
        actor: CurrentActor = Depends(require_validator_module),
        db: AsyncSession = Depends(get_db),
    ) -> OfflineSyncBatchResponse:
        """Synchronize offline gate scans chronologically, detecting duplicate/conflict redemptions."""
        ordered_scans = sorted(payload.scans, key=lambda s: s.scanned_at)
        granted = conflicts = duplicates_ignored = rejected = 0
        results: list[OfflineSyncResultItem] = []

        for scan in ordered_scans:
            existing_log = await db.scalar(
                select(CheckInLog).where(
                    CheckInLog.event_id == event_id,
                    CheckInLog.client_scan_id == scan.client_scan_id,
                )
            )
            if existing_log is not None:
                duplicates_ignored += 1
                results.append(
                    OfflineSyncResultItem(
                        client_scan_id=scan.client_scan_id,
                        credential_id=existing_log.credential_id,
                        outcome="DUPLICATE_IGNORED",
                        detail="Scan already synchronized.",
                    )
                )
                continue

            try:
                claims = verify_qr_credential(scan.qr_token, qr_pub_key)
            except jwt.InvalidTokenError:
                rejected += 1
                results.append(
                    OfflineSyncResultItem(
                        client_scan_id=scan.client_scan_id,
                        outcome="REJECTED",
                        detail="Invalid or expired QR signature.",
                    )
                )
                continue

            if claims.get("tid") != actor.tenant_id or claims.get("eid") != event_id:
                rejected += 1
                results.append(
                    OfflineSyncResultItem(
                        client_scan_id=scan.client_scan_id,
                        outcome="REJECTED",
                        detail="Tenant or event mismatch.",
                    )
                )
                continue

            cred_id = claims["cid"]
            async with credential_locks[cred_id]:
                cred = await db.scalar(
                    select(Credential).where(
                        Credential.id == cred_id,
                        Credential.tenant_id == actor.tenant_id,
                        Credential.event_id == event_id,
                    )
                )
                if cred is None or cred.status != "ACTIVE":
                    conflicts += 1
                    outcome = "CONFLICT_REVOKED_OR_MISSING"
                    if cred is not None:
                        db.add(
                            CheckInLog(
                                tenant_id=actor.tenant_id,
                                event_id=event_id,
                                credential_id=cred.id,
                                entitlement_code=scan.entitlement_code,
                                mode="OFFLINE_SYNC",
                                outcome=outcome,
                                gate_id=scan.gate_id,
                                device_id=scan.device_id,
                                validator_user_id=actor.user_id,
                                client_scan_id=scan.client_scan_id,
                                scanned_at=scan.scanned_at,
                            )
                        )
                        await db.commit()
                    results.append(
                        OfflineSyncResultItem(
                            client_scan_id=scan.client_scan_id,
                            credential_id=cred_id,
                            outcome=outcome,
                            detail="Credential missing or revoked before sync.",
                        )
                    )
                    continue

                entitlements: dict[str, int] = json.loads(cred.entitlements_json)
                redeemed: dict[str, int] = json.loads(cred.redeemed_json)
                target_code, allowed, used = _resolve_entitlement_target(
                    entitlements, redeemed, scan.entitlement_code
                )

                if used < allowed:
                    redeemed[target_code] = used + 1
                    if target_code != scan.entitlement_code:
                        redeemed[scan.entitlement_code] = int(redeemed.get(scan.entitlement_code, 0)) + 1
                    if target_code == "ENTRY":
                        non_entry_exclusions = {
                            "PHOTO", "SIGNATURE", "STAFF_ACCESS", "MERCH", "ENTRY",
                            "FOTO", "FIRMA", "FOTO_FIRMA", "VIDEO_SALUDO", "POSTER", "MEET_GREET", "TALLER",
                        }
                        for k in entitlements.keys():
                            if k not in non_entry_exclusions and redeemed.get(k, 0) < entitlements.get(k, 0):
                                redeemed[k] = int(redeemed.get(k, 0)) + 1
                                break
                    cred.redeemed_json = json.dumps(redeemed)
                    cred.version += 1
                    outcome = "SYNCED_GRANTED"
                    granted += 1
                    detail = f"Offline check-in consolidated ({target_code})."
                else:
                    outcome = "CONFLICT_DUPLICATE_OFFLINE"
                    conflicts += 1
                    detail = f"Already redeemed ({used}/{allowed}) on another gate."
                    await audit.record(
                        tenant_id=actor.tenant_id,
                        service=cfg.service_name,
                        action="OFFLINE_DUPLICATE_CONFLICT",
                        actor_id=actor.user_id,
                        actor_role=actor.role.value,
                        resource_type="credential",
                        resource_id=cred.id,
                        metadata={
                            "gate_id": scan.gate_id,
                            "device_id": scan.device_id,
                            "entitlement": scan.entitlement_code,
                        },
                    )

                db.add(
                    CheckInLog(
                        tenant_id=actor.tenant_id,
                        event_id=event_id,
                        credential_id=cred.id,
                        entitlement_code=scan.entitlement_code,
                        mode="OFFLINE_SYNC",
                        outcome=outcome,
                        gate_id=scan.gate_id,
                        device_id=scan.device_id,
                        validator_user_id=actor.user_id,
                        client_scan_id=scan.client_scan_id,
                        scanned_at=scan.scanned_at,
                    )
                )
                await db.commit()
                results.append(
                    OfflineSyncResultItem(
                        client_scan_id=scan.client_scan_id,
                        credential_id=cred.id,
                        outcome=outcome,
                        detail=detail,
                    )
                )

        return OfflineSyncBatchResponse(
            processed=len(ordered_scans),
            granted=granted,
            conflicts=conflicts,
            duplicates_ignored=duplicates_ignored,
            rejected=rejected,
            results=results,
        )

    @app.get("/api/v1/accreditation/events/{event_id}/metrics")
    async def get_event_accreditation_metrics(
        event_id: str,
        actor: AuthenticatedActor = Depends(require_validator_module),
        db: AsyncSession = Depends(get_db),
    ) -> dict:
        c_query = select(Credential).where(Credential.event_id == event_id)
        l_query = select(CheckInLog).where(CheckInLog.event_id == event_id)
        co_query = select(AccreditedCompany).where(AccreditedCompany.event_id == event_id)
        if actor.role != Role.SUPERADMIN:
            c_query = c_query.where(Credential.tenant_id == actor.tenant_id)
            l_query = l_query.where(CheckInLog.tenant_id == actor.tenant_id)
            co_query = co_query.where(AccreditedCompany.tenant_id == actor.tenant_id)

        creds = list(await db.scalars(c_query))
        logs = list(await db.scalars(l_query))
        companies = list(await db.scalars(co_query))

        total_active_credentials = sum(1 for c in creds if c.status == "ACTIVE")
        by_holder_type: dict[str, dict[str, int]] = {
            "PARTICIPANT": {"total": 0, "checked_in": 0},
            "STAFF": {"total": 0, "checked_in": 0},
            "PROVIDER": {"total": 0, "checked_in": 0},
        }
        checked_in_entry = 0
        for c in creds:
            if c.status != "ACTIVE":
                continue
            ht = c.holder_type if c.holder_type in by_holder_type else "PARTICIPANT"
            by_holder_type[ht]["total"] += 1
            redeemed = json.loads(c.redeemed_json or "{}")
            has_provider_scan = any(k.startswith("DAY_") and int(v) > 0 for k, v in redeemed.items()) or int(redeemed.get("PROVIDER_ACCESS", 0)) > 0
            if int(redeemed.get("ENTRY", 0)) > 0 or int(redeemed.get("STAFF_ACCESS", 0)) > 0 or has_provider_scan:
                checked_in_entry += 1
                by_holder_type[ht]["checked_in"] += 1

        by_gate: dict[str, int] = defaultdict(int)
        by_entitlement: dict[str, int] = defaultdict(int)
        by_mode: dict[str, int] = defaultdict(int)
        offline_conflicts = 0
        for log in logs:
            by_mode[log.mode] += 1
            if log.outcome in ("GRANTED", "SYNCED_GRANTED"):
                by_gate[log.gate_id] += 1
                by_entitlement[log.entitlement_code] += 1
            elif log.outcome in ("CONFLICT_DUPLICATE_OFFLINE", "CONFLICT_REVOKED_OR_MISSING"):
                offline_conflicts += 1

        total_staff_quota = sum(c.staff_quota for c in companies)
        total_staff_used = sum(c.staff_used for c in companies)

        return {
            "event_id": event_id,
            "total_active_credentials": total_active_credentials,
            "checked_in_entry": checked_in_entry,
            "occupancy_pct": round((checked_in_entry / total_active_credentials * 100), 1)
            if total_active_credentials
            else 0.0,
            "by_holder_type": by_holder_type,
            "by_gate": dict(by_gate),
            "by_entitlement": dict(by_entitlement),
            "by_mode": dict(by_mode),
            "total_scan_events": len(logs),
            "offline_conflicts": offline_conflicts,
            "staff_companies_summary": {
                "companies_count": len(companies),
                "total_quota": total_staff_quota,
                "total_used": total_staff_used,
                "companies": [
                    {
                        "id": c.id,
                        "company_name": c.company_name,
                        "staff_quota": c.staff_quota,
                        "staff_used": c.staff_used,
                        "is_active": c.is_active,
                    }
                    for c in companies
                ],
            },
        }

    @app.get("/internal/accreditation/events/{event_id}/credentials-scan-status")
    async def get_credentials_scan_status_internal(
        event_id: str,
        _: None = Depends(require_internal),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, dict]:
        """Internal endpoint mapping each credential's redemption and scan timestamps."""
        creds = (await db.scalars(select(Credential).where(Credential.event_id == event_id))).all()
        logs = (
            await db.scalars(
                select(CheckInLog)
                .where(CheckInLog.event_id == event_id, CheckInLog.outcome.in_(["GRANTED", "SYNCED_GRANTED"]))
                .order_by(CheckInLog.scanned_at.asc())
            )
        ).all()
        logs_by_cred: dict[str, CheckInLog] = {}
        for l in logs:
            if l.credential_id not in logs_by_cred:
                logs_by_cred[l.credential_id] = l

        status_map: dict[str, dict] = {}
        for c in creds:
            red = json.loads(c.redeemed_json or "{}")
            is_redeemed = any(int(v) > 0 for v in red.values())
            first_log = logs_by_cred.get(c.id)
            status_map[c.id] = {
                "is_redeemed": is_redeemed,
                "scanned_at": _as_utc(first_log.scanned_at).isoformat() if first_log else None,
                "gate_id": first_log.gate_id if first_log else None,
                "created_at": _as_utc(c.created_at).isoformat(),
                "short_code": c.short_code or f"EP-{c.id[:8].upper()}",
            }
        return status_map

    @app.get("/internal/accreditation/events/{event_id}/staff-monitor")
    async def get_event_staff_monitor_internal(
        event_id: str,
        _: None = Depends(require_internal),
        db: AsyncSession = Depends(get_db),
    ) -> list[dict]:
        """Internal endpoint returning all accredited staff credentials for the central monitor."""
        creds = (
            await db.scalars(
                select(Credential).where(Credential.event_id == event_id, Credential.holder_type == "STAFF")
            )
        ).all()
        logs = (
            await db.scalars(
                select(CheckInLog)
                .where(CheckInLog.event_id == event_id, CheckInLog.outcome.in_(["GRANTED", "SYNCED_GRANTED"]))
                .order_by(CheckInLog.scanned_at.asc())
            )
        ).all()
        logs_by_cred: dict[str, CheckInLog] = {}
        for l in logs:
            if l.credential_id not in logs_by_cred:
                logs_by_cred[l.credential_id] = l

        res = []
        for c in creds:
            first_log = logs_by_cred.get(c.id)
            red = json.loads(c.redeemed_json or "{}")
            ent = json.loads(c.entitlements_json or "{}")
            is_redeemed = any(int(v) > 0 for v in red.values())
            res.append(
                {
                    "credential_id": c.id,
                    "holder_ref_id": c.holder_ref_id,
                    "display_name": c.display_name,
                    "company_label": c.company_label,
                    "dni_last4": c.dni_last4,
                    "short_code": c.short_code or f"STF-{c.id[:8].upper()}",
                    "status": c.status,
                    "is_redeemed": is_redeemed,
                    "scanned_at": _as_utc(first_log.scanned_at).isoformat() if first_log else None,
                    "gate_id": first_log.gate_id if first_log else None,
                    "created_at": _as_utc(c.created_at).isoformat(),
                    "entitlements": ent,
                    "redeemed": red,
                    "qr_token": c.qr_token,
                }
            )
        return res

    @app.get("/api/v1/accreditation/events/{event_id}/check-ins")
    async def list_event_checkins(
        event_id: str,
        actor: AuthenticatedActor = Depends(require_validator_module),
        db: AsyncSession = Depends(get_db),
    ) -> list[dict]:
        """List chronological check-in scan events for gate verification auditing."""
        c_query = select(Credential).where(Credential.event_id == event_id)
        l_query = (
            select(CheckInLog)
            .where(CheckInLog.event_id == event_id)
            .order_by(CheckInLog.scanned_at.desc())
            .limit(200)
        )
        if actor.role != Role.SUPERADMIN:
            c_query = c_query.where(Credential.tenant_id == actor.tenant_id)
            l_query = l_query.where(CheckInLog.tenant_id == actor.tenant_id)

        creds = {c.id: c for c in (await db.scalars(c_query)).all()}
        logs = (await db.scalars(l_query)).all()

        res = []
        for l in logs:
            c = creds.get(l.credential_id)
            res.append(
                {
                    "id": l.id,
                    "credential_id": l.credential_id,
                    "display_name": c.display_name if c else "-",
                    "dni_last4": c.dni_last4 if c else "----",
                    "company_label": c.company_label if c else None,
                    "holder_type": c.holder_type if c else "-",
                    "entitlement_code": l.entitlement_code,
                    "gate_id": l.gate_id,
                    "device_id": l.device_id,
                    "mode": l.mode,
                    "outcome": l.outcome,
                    "scanned_at": _as_utc(l.scanned_at).isoformat(),
                    "created_at": _as_utc(c.created_at).isoformat() if c else None,
                }
            )
        return res

    @app.get("/api/v1/accreditation/superadmin/overview")
    async def superadmin_accreditation_overview(
        actor: CurrentActor = Depends(require_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Cross-tenant credentials, check-ins, and staff quota summary for SuperAdmin."""
        creds = (await db.scalars(select(Credential))).all()
        checkins_count = len((await db.scalars(select(CheckInLog.id))).all())
        companies = (await db.scalars(select(AccreditedCompany))).all()
        return {
            "total_credentials": len(creds),
            "active_credentials": sum(1 for c in creds if c.status == "ACTIVE"),
            "total_checkins": checkins_count,
            "total_companies": len(companies),
            "total_staff_quota": sum(int(c.staff_quota or 0) for c in companies),
            "total_staff_used": sum(int(c.staff_used or 0) for c in companies),
        }

    async def _delete_accreditation_cascade(db: AsyncSession, event_id: str) -> None:
        """Delete all accreditation records related to an event in safe FK order."""
        await db.execute(delete(CheckInLog).where(CheckInLog.event_id == event_id))
        await db.execute(delete(Credential).where(Credential.event_id == event_id))
        await db.execute(delete(ProviderAccreditation).where(ProviderAccreditation.event_id == event_id))
        await db.execute(delete(ProviderSheetConfig).where(ProviderSheetConfig.event_id == event_id))
        await db.execute(delete(StaffMember).where(StaffMember.event_id == event_id))
        await db.execute(delete(AccreditedCompany).where(AccreditedCompany.event_id == event_id))

    # ------------------------------------------------------------------
    # Proveedores, Producción & Invitados (Google Sheets Sync & Date-Based Entry)
    # ------------------------------------------------------------------
    def _serialize_provider_sheet_config(cfg_row: ProviderSheetConfig) -> ProviderSheetConfigResponse:
        return ProviderSheetConfigResponse(
            event_id=cfg_row.event_id,
            sheet_url=cfg_row.sheet_url or "",
            sheet_id=cfg_row.sheet_id or "",
            gid=cfg_row.gid or "0",
            timezone_name=cfg_row.timezone_name,
            strict_date_check=cfg_row.strict_date_check,
            allow_reentry_same_day=cfg_row.allow_reentry_same_day,
            last_synced_at=cfg_row.last_synced_at,
            last_sync_count=cfg_row.last_sync_count,
            last_sync_summary=json.loads(cfg_row.last_sync_summary) if cfg_row.last_sync_summary else None,
            guests_sheet_url=cfg_row.guests_sheet_url,
            guests_sheet_id=cfg_row.guests_sheet_id,
            guests_gid=cfg_row.guests_gid,
            guests_last_synced_at=cfg_row.guests_last_synced_at,
            guests_last_sync_count=cfg_row.guests_last_sync_count or 0,
            guests_last_sync_summary=json.loads(cfg_row.guests_last_sync_summary) if cfg_row.guests_last_sync_summary else None,
        )

    @app.get(
        "/api/v1/accreditation/events/{event_id}/providers/config",
        response_model=ProviderSheetConfigResponse | None,
    )
    async def get_provider_sheet_config(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> ProviderSheetConfigResponse | None:
        q = select(ProviderSheetConfig).where(ProviderSheetConfig.event_id == event_id)
        if actor.role != Role.SUPERADMIN:
            q = q.where(ProviderSheetConfig.tenant_id == actor.tenant_id)
        cfg_row = await db.scalar(q.limit(1))
        if not cfg_row:
            return None
        return _serialize_provider_sheet_config(cfg_row)

    @app.put(
        "/api/v1/accreditation/events/{event_id}/providers/config",
        response_model=ProviderSheetConfigResponse,
    )
    async def save_provider_sheet_config(
        event_id: str,
        payload: ProviderSheetConfigRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> ProviderSheetConfigResponse:
        try:
            sheet_id, gid = _parse_google_sheet_url(payload.sheet_url)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

        category = (payload.category or "PROVEEDORES").upper()
        cfg_row = await db.scalar(
            select(ProviderSheetConfig).where(ProviderSheetConfig.event_id == event_id).limit(1)
        )
        if cfg_row is None:
            cfg_row = ProviderSheetConfig(
                tenant_id=actor.tenant_id,
                event_id=event_id,
                sheet_url=payload.sheet_url.strip() if category == "PROVEEDORES" else "",
                sheet_id=sheet_id if category == "PROVEEDORES" else "",
                gid=gid if category == "PROVEEDORES" else "0",
                guests_sheet_url=payload.sheet_url.strip() if category == "INVITADOS" else None,
                guests_sheet_id=sheet_id if category == "INVITADOS" else None,
                guests_gid=gid if category == "INVITADOS" else None,
                timezone_name=payload.timezone_name.strip() or "America/Lima",
                strict_date_check=payload.strict_date_check,
                allow_reentry_same_day=payload.allow_reentry_same_day,
            )
            db.add(cfg_row)
        else:
            if actor.role != Role.SUPERADMIN and cfg_row.tenant_id != actor.tenant_id:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para este evento.")
            if category == "INVITADOS":
                cfg_row.guests_sheet_url = payload.sheet_url.strip()
                cfg_row.guests_sheet_id = sheet_id
                cfg_row.guests_gid = gid
            else:
                cfg_row.sheet_url = payload.sheet_url.strip()
                cfg_row.sheet_id = sheet_id
                cfg_row.gid = gid
            cfg_row.timezone_name = payload.timezone_name.strip() or "America/Lima"
            cfg_row.strict_date_check = payload.strict_date_check
            cfg_row.allow_reentry_same_day = payload.allow_reentry_same_day

        await db.commit()
        await db.refresh(cfg_row)
        return _serialize_provider_sheet_config(cfg_row)

    @app.post("/api/v1/accreditation/events/{event_id}/providers/sync")
    async def sync_providers_from_google_sheets(
        event_id: str,
        payload: ProviderSheetConfigRequest | None = None,
        category: str | None = None,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Fetch live Google Sheets CSV and sync Production/Provider or Invitados credentials with date-based access."""
        eff_category = ((payload.category if payload else None) or category or "PROVEEDORES").upper()
        if eff_category not in ("PROVEEDORES", "INVITADOS"):
            eff_category = "PROVEEDORES"

        cfg_row = await db.scalar(
            select(ProviderSheetConfig).where(ProviderSheetConfig.event_id == event_id).limit(1)
        )
        if payload is not None:
            try:
                sheet_id, gid = _parse_google_sheet_url(payload.sheet_url)
            except ValueError as exc:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
            if cfg_row is None:
                cfg_row = ProviderSheetConfig(
                    tenant_id=actor.tenant_id,
                    event_id=event_id,
                    sheet_url=payload.sheet_url.strip() if eff_category == "PROVEEDORES" else "",
                    sheet_id=sheet_id if eff_category == "PROVEEDORES" else "",
                    gid=gid if eff_category == "PROVEEDORES" else "0",
                    guests_sheet_url=payload.sheet_url.strip() if eff_category == "INVITADOS" else None,
                    guests_sheet_id=sheet_id if eff_category == "INVITADOS" else None,
                    guests_gid=gid if eff_category == "INVITADOS" else None,
                    timezone_name=payload.timezone_name.strip() or "America/Lima",
                    strict_date_check=payload.strict_date_check,
                    allow_reentry_same_day=payload.allow_reentry_same_day,
                )
                db.add(cfg_row)
            else:
                if actor.role != Role.SUPERADMIN and cfg_row.tenant_id != actor.tenant_id:
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No autorizado para este evento.")
                if eff_category == "INVITADOS":
                    cfg_row.guests_sheet_url = payload.sheet_url.strip()
                    cfg_row.guests_sheet_id = sheet_id
                    cfg_row.guests_gid = gid
                else:
                    cfg_row.sheet_url = payload.sheet_url.strip()
                    cfg_row.sheet_id = sheet_id
                    cfg_row.gid = gid
                cfg_row.timezone_name = payload.timezone_name.strip() or "America/Lima"
                cfg_row.strict_date_check = payload.strict_date_check
                cfg_row.allow_reentry_same_day = payload.allow_reentry_same_day
            await db.flush()
        elif cfg_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Primero guarda o envía el enlace de Google Sheets para este evento.",
            )

        target_sheet_id = cfg_row.guests_sheet_id if eff_category == "INVITADOS" else cfg_row.sheet_id
        target_gid = (cfg_row.guests_gid or "0") if eff_category == "INVITADOS" else (cfg_row.gid or "0")
        if not target_sheet_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Primero guarda el enlace de Google Sheets para {eff_category}.",
            )

        export_url = f"https://docs.google.com/spreadsheets/d/{target_sheet_id}/export?format=csv&gid={target_gid}"
        import httpx
        try:
            async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
                resp = await client.get(export_url, headers={"User-Agent": "EventPass-Sync/1.0"})
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"No se pudo conectar con Google Sheets: {exc}",
            ) from exc

        if resp.status_code in (401, 403):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Google Sheets devolvió Acceso Denegado (401/403). Configura la hoja como 'Cualquier persona con el enlace -> Lector'.",
            )
        if resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Error al descargar Google Sheets (HTTP {resp.status_code}).",
            )

        try:
            records = _parse_provider_sheet_csv(resp.content.decode("utf-8", errors="replace"), category=eff_category)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{exc} (Pestaña consultada: gid={target_gid}. Si tu hoja tiene varias pestañas, pega el enlace completo con '#gid=...' de la pestaña correcta.)",
            ) from exc

        eff_tenant_id = cfg_row.tenant_id
        existing_rows = list(
            await db.scalars(
                select(ProviderAccreditation).where(ProviderAccreditation.event_id == event_id)
            )
        )
        by_dni_idx = {r.dni_blind_index: r for r in existing_rows}

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(days=90)
        created_count = 0
        updated_count = 0
        deactivated_count = 0
        skipped_count = 0
        seen_dni_indices: set[str] = set()

        for rec in records:
            try:
                dni_idx = pii_crypto.blind_index_dni(eff_tenant_id, event_id, rec["dni"])
            except ValueError:
                skipped_count += 1
                continue
            seen_dni_indices.add(dni_idx)
            dni_last4 = rec["dni"][-4:] if len(rec["dni"]) >= 4 else rec["dni"]

            entitlements: dict[str, int] = {"PROVIDER_ACCESS": 1}
            for iso_d in rec["authorized_dates"]:
                entitlements[f"DAY_{iso_d}"] = 1
            has_dates = len(rec["authorized_dates"]) > 0

            prov = by_dni_idx.get(dni_idx)
            if prov is None:
                prov = ProviderAccreditation(
                    tenant_id=eff_tenant_id,
                    event_id=event_id,
                    dni_blind_index=dni_idx,
                    dni_encrypted=pii_crypto.encrypt(rec["dni"]),
                    dni_last4=dni_last4,
                    first_name=rec["first_name"][:120],
                    paternal_surname=rec["paternal_surname"][:120],
                    maternal_surname=rec["maternal_surname"][:120],
                    full_name=rec["full_name"][:240],
                    sheet_category=eff_category,
                    company_name=rec["company_name"][:160],
                    location_area=rec["location_area"][:120] if rec["location_area"] else None,
                    responsible_name=rec["responsible_name"][:120] if rec["responsible_name"] else None,
                    authorized_dates_json=json.dumps(rec["authorized_dates"]),
                    authorized_phases_json=json.dumps(rec["authorized_phases"]),
                    valid_day_scope=rec["valid_day_scope"],
                    is_active=has_dates,
                    synced_at=now,
                )
                db.add(prov)
                await db.flush()

                cid = str(uuid.uuid4())
                short_code = _generate_short_code("INV" if eff_category == "INVITADOS" else "PRV")
                qr_token = sign_qr_credential(
                    qr_priv_key,
                    cred_id=cid,
                    tenant_id=eff_tenant_id,
                    event_id=event_id,
                    holder_type="PROVIDER",
                    dni_last4=dni_last4,
                    entitlements=entitlements,
                    expires_at=expires_at,
                )
                cred = Credential(
                    id=cid,
                    tenant_id=eff_tenant_id,
                    event_id=event_id,
                    holder_type="PROVIDER",
                    holder_ref_id=prov.id,
                    display_name=rec["full_name"][:150],
                    company_label=rec["company_name"][:160],
                    dni_last4=dni_last4,
                    dni_blind_index=dni_idx,
                    valid_day_scope=rec["valid_day_scope"],
                    short_code=short_code,
                    entitlements_json=json.dumps(entitlements),
                    redeemed_json="{}",
                    status="ACTIVE" if has_dates else "REVOKED",
                    qr_token=qr_token,
                    expires_at=expires_at,
                )
                db.add(cred)
                prov.credential_id = cid
                by_dni_idx[dni_idx] = prov
                created_count += 1
            else:
                prov.first_name = rec["first_name"][:120]
                prov.paternal_surname = rec["paternal_surname"][:120]
                prov.maternal_surname = rec["maternal_surname"][:120]
                prov.full_name = rec["full_name"][:240]
                prov.sheet_category = eff_category
                prov.company_name = rec["company_name"][:160]
                prov.location_area = rec["location_area"][:120] if rec["location_area"] else None
                prov.responsible_name = rec["responsible_name"][:120] if rec["responsible_name"] else None
                prov.authorized_dates_json = json.dumps(rec["authorized_dates"])
                prov.authorized_phases_json = json.dumps(rec["authorized_phases"])
                prov.valid_day_scope = rec["valid_day_scope"]
                prov.is_active = has_dates
                prov.synced_at = now

                if prov.credential_id:
                    cred = await db.scalar(select(Credential).where(Credential.id == prov.credential_id).limit(1))
                    if cred:
                        cred.display_name = rec["full_name"][:150]
                        cred.company_label = rec["company_name"][:160]
                        cred.valid_day_scope = rec["valid_day_scope"]
                        cred.entitlements_json = json.dumps(entitlements)
                        cred.status = "ACTIVE" if has_dates else "REVOKED"
                updated_count += 1

        # Deactivate records of this same sheet_category removed from this Google Sheet tab
        for dni_idx, prov in by_dni_idx.items():
            prov_cat = (getattr(prov, "sheet_category", "PROVEEDORES") or "PROVEEDORES").upper()
            if prov_cat == eff_category and dni_idx not in seen_dni_indices and prov.is_active:
                prov.is_active = False
                prov.synced_at = now
                if prov.credential_id:
                    await db.execute(
                        update(Credential).where(Credential.id == prov.credential_id).values(status="REVOKED")
                    )
                deactivated_count += 1

        summary = {
            "category": eff_category,
            "total_parsed": len(records),
            "created": created_count,
            "updated": updated_count,
            "deactivated": deactivated_count,
        }
        if eff_category == "INVITADOS":
            cfg_row.guests_last_synced_at = now
            cfg_row.guests_last_sync_count = len(records)
            cfg_row.guests_last_sync_summary = json.dumps(summary)
        else:
            cfg_row.last_synced_at = now
            cfg_row.last_sync_count = len(records)
            cfg_row.last_sync_summary = json.dumps(summary)
        await db.commit()

        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="PROVIDER_SHEET_SYNCED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event_id,
            metadata=summary,
        )
        return {"ok": True, "synced_at": now.isoformat(), **summary}

    @app.get(
        "/api/v1/accreditation/events/{event_id}/providers",
        response_model=list[ProviderAccreditationItem],
    )
    async def list_provider_accreditations(
        event_id: str,
        search: str | None = None,
        date_filter: str | None = None,
        category: str | None = None,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> list[ProviderAccreditationItem]:
        cfg_row = await db.scalar(
            select(ProviderSheetConfig).where(ProviderSheetConfig.event_id == event_id).limit(1)
        )
        tz_name = cfg_row.timezone_name if cfg_row else "America/Lima"
        today_iso = _today_iso_in_tz(tz_name)
        today_key = f"DAY_{today_iso}"

        q = select(ProviderAccreditation).where(ProviderAccreditation.event_id == event_id)
        if actor.role != Role.SUPERADMIN:
            q = q.where(ProviderAccreditation.tenant_id == actor.tenant_id)
        if category and category.upper() in ("PROVEEDORES", "INVITADOS"):
            q = q.where(ProviderAccreditation.sheet_category == category.upper())
        provs = list(await db.scalars(q.order_by(ProviderAccreditation.company_name.asc(), ProviderAccreditation.full_name.asc())))

        cred_ids = [p.credential_id for p in provs if p.credential_id]
        cred_map: dict[str, Credential] = {}
        if cred_ids:
            creds = list(await db.scalars(select(Credential).where(Credential.id.in_(cred_ids))))
            cred_map = {c.id: c for c in creds}

        needle = (search or "").strip().lower()
        items: list[ProviderAccreditationItem] = []
        for p in provs:
            auth_dates: list[str] = json.loads(p.authorized_dates_json or "[]")
            auth_phases: dict[str, str] = json.loads(p.authorized_phases_json or "{}")
            if date_filter and date_filter not in auth_dates:
                continue
            p_cat = (getattr(p, "sheet_category", "PROVEEDORES") or "PROVEEDORES").upper()
            if needle:
                hay = f"{p.full_name} {p.company_name} {p.dni_last4} {p_cat} {p.responsible_name or ''} {p.location_area or ''}".lower()
                if needle not in hay:
                    continue

            cred = cred_map.get(p.credential_id) if p.credential_id else None
            redeemed = json.loads(cred.redeemed_json or "{}") if cred else {}
            checked_dates = sorted(k[4:] for k, v in redeemed.items() if k.startswith("DAY_") and int(v) > 0)
            items.append(
                ProviderAccreditationItem(
                    id=p.id,
                    full_name=p.full_name,
                    first_name=p.first_name,
                    paternal_surname=p.paternal_surname,
                    maternal_surname=p.maternal_surname,
                    dni_last4=p.dni_last4,
                    sheet_category=p_cat,
                    company_name=p.company_name,
                    location_area=p.location_area,
                    responsible_name=p.responsible_name,
                    authorized_dates=auth_dates,
                    authorized_phases=auth_phases,
                    valid_day_scope=p.valid_day_scope,
                    short_code=cred.short_code if cred else None,
                    credential_id=p.credential_id,
                    is_active=p.is_active,
                    checked_in_today=int(redeemed.get(today_key, 0)) > 0,
                    checked_in_dates=checked_dates,
                    synced_at=p.synced_at,
                )
            )
        return items

    @app.post("/api/v1/accreditation/events/{event_id}/providers/reset-date")
    async def reset_provider_date_checkins(
        event_id: str,
        payload: ProviderResetDatesRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Reset daily check-in counter for a specific date (defaults to today) across providers or one provider."""
        cfg_row = await db.scalar(
            select(ProviderSheetConfig).where(ProviderSheetConfig.event_id == event_id).limit(1)
        )
        tz_name = cfg_row.timezone_name if cfg_row else "America/Lima"
        target_date = (payload.target_date or "").strip() or _today_iso_in_tz(tz_name)
        day_key = f"DAY_{target_date}"

        q = select(ProviderAccreditation).where(ProviderAccreditation.event_id == event_id)
        if actor.role != Role.SUPERADMIN:
            q = q.where(ProviderAccreditation.tenant_id == actor.tenant_id)
        if payload.provider_id:
            q = q.where(ProviderAccreditation.id == payload.provider_id)
        if payload.category and payload.category.upper() in ("PROVEEDORES", "INVITADOS"):
            q = q.where(ProviderAccreditation.sheet_category == payload.category.upper())
        provs = list(await db.scalars(q))

        cred_ids = [p.credential_id for p in provs if p.credential_id]
        reset_count = 0
        if cred_ids:
            creds = list(await db.scalars(select(Credential).where(Credential.id.in_(cred_ids))))
            for c in creds:
                redeemed = json.loads(c.redeemed_json or "{}")
                if day_key in redeemed:
                    del redeemed[day_key]
                    c.redeemed_json = json.dumps(redeemed)
                    c.version += 1
                    reset_count += 1
            await db.commit()

        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="PROVIDER_DATE_RESET",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event_id,
            metadata={"target_date": target_date, "reset_count": reset_count},
        )
        return {"ok": True, "target_date": target_date, "reset_count": reset_count}

    @app.post("/api/v1/accreditation/events/{event_id}/credentials/update-validity")
    async def update_event_credentials_validity(
        event_id: str,
        payload: UpdateEventCredentialsValidityRequest,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Extend or update validity dates for all issued QRs/codes in an event without reprinting."""
        q = select(Credential).where(Credential.event_id == event_id)
        if actor.role != Role.SUPERADMIN:
            q = q.where(Credential.tenant_id == actor.tenant_id)
        if payload.holder_type == "PARTICIPANT":
            q = q.where(Credential.holder_type == "PARTICIPANT")
        elif payload.holder_type == "STAFF":
            q = q.where(Credential.holder_type == "STAFF")
        else:
            q = q.where(Credential.holder_type.in_(["PARTICIPANT", "STAFF"]))

        creds = list(await db.scalars(q))
        new_exp = _as_utc(payload.expires_at)
        day_scope = (payload.valid_day_scope or "").strip()
        updated_count = 0

        for c in creds:
            c.expires_at = new_exp
            ent = json.loads(c.entitlements_json or "{}")
            changed_ent = False
            if payload.clear_day_restrictions:
                cleaned = {k: v for k, v in ent.items() if not k.startswith("DAY_")}
                if len(cleaned) != len(ent):
                    ent = cleaned
                    changed_ent = True
                c.valid_day_scope = None
            elif day_scope:
                cleaned = {k: v for k, v in ent.items() if not k.startswith("DAY_")}
                cleaned[f"DAY_{day_scope}"] = 1
                ent = cleaned
                changed_ent = True
                c.valid_day_scope = day_scope
            if changed_ent:
                c.entitlements_json = json.dumps(ent)
            updated_count += 1

        await db.commit()
        await audit.record(
            tenant_id=actor.tenant_id,
            service=cfg.service_name,
            action="CREDENTIALS_VALIDITY_UPDATED",
            actor_id=actor.user_id,
            actor_role=actor.role.value,
            resource_type="event",
            resource_id=event_id,
            metadata={"updated_count": updated_count, "expires_at": new_exp.isoformat()},
        )
        return {"ok": True, "updated_count": updated_count, "expires_at": new_exp.isoformat()}

    async def _reset_event_sales_credentials(db: AsyncSession, event_id: str) -> dict[str, int]:
        """Delete PARTICIPANT (sales/tickets/physical/guestlist/bulk) and REVOKED credentials and their check-in logs."""
        target_cred_ids = list(
            await db.scalars(
                select(Credential.id).where(
                    Credential.event_id == event_id,
                    (Credential.holder_type == "PARTICIPANT") | (Credential.status == "REVOKED"),
                )
            )
        )
        deleted_logs = 0
        deleted_creds = 0
        if target_cred_ids:
            log_res = await db.execute(
                delete(CheckInLog).where(
                    CheckInLog.event_id == event_id,
                    CheckInLog.credential_id.in_(target_cred_ids),
                )
            )
            deleted_logs = int(log_res.rowcount or 0)
            cred_res = await db.execute(
                delete(Credential).where(
                    Credential.event_id == event_id,
                    Credential.id.in_(target_cred_ids),
                )
            )
            deleted_creds = int(cred_res.rowcount or 0)
        return {"deleted_credentials": deleted_creds, "deleted_checkins": deleted_logs}

    @app.delete("/api/v1/accreditation/credentials/{credential_id}")
    async def delete_single_credential(
        credential_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        """Permanently delete a single credential (e.g. revoked or test Staff/Provider/Ticket) and its scan logs."""
        if actor.role not in (Role.ADMIN, Role.SUPERADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Solo un Administrador o SuperAdmin puede eliminar credenciales.",
            )
        q = select(Credential).where(Credential.id == credential_id)
        if actor.role != Role.SUPERADMIN:
            q = q.where(Credential.tenant_id == actor.tenant_id)
        cred = await db.scalar(q.limit(1))
        if cred is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credencial no encontrada.")

        await db.execute(delete(CheckInLog).where(CheckInLog.credential_id == cred.id))
        if cred.holder_type == "STAFF" and cred.holder_ref_id:
            await db.execute(delete(StaffMember).where(StaffMember.id == cred.holder_ref_id))
            if cred.company_id:
                comp = await db.scalar(select(AccreditedCompany).where(AccreditedCompany.id == cred.company_id).limit(1))
                if comp and comp.staff_used > 0:
                    comp.staff_used -= 1
        await db.execute(delete(Credential).where(Credential.id == cred.id))
        await db.commit()
        return {"ok": True, "deleted_credential_id": credential_id}

    @app.post("/internal/accreditation/events/{event_id}/reset-sales-credentials")
    async def reset_sales_credentials_internal(
        event_id: str,
        _: None = Depends(require_internal),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        stats = await _reset_event_sales_credentials(db, event_id)
        await db.commit()
        return {"ok": True, "event_id": event_id, **stats}

    @app.post("/api/v1/accreditation/events/{event_id}/reset-sales-credentials")
    async def reset_sales_credentials_public(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        if actor.role not in (Role.ADMIN, Role.SUPERADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Solo un Administrador o SuperAdmin puede resetear las ventas y QRs.",
            )
        stats = await _reset_event_sales_credentials(db, event_id)
        await db.commit()
        return {"ok": True, "event_id": event_id, **stats}

    @app.delete("/api/v1/accreditation/events/{event_id}")
    async def delete_tenant_event_accreditation(
        event_id: str,
        actor: CurrentActor = Depends(require_admin_or_supervisor),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        """Delete all accreditation records for an organizer event."""
        await _delete_accreditation_cascade(db, event_id)
        await db.commit()
        return {"deleted_event": event_id}

    @app.delete("/api/v1/accreditation/superadmin/events/{event_id}")
    async def superadmin_delete_event_accreditation(
        event_id: str,
        actor: CurrentActor = Depends(require_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        """SuperAdmin endpoint to delete an event's credentials and staff."""
        await _delete_accreditation_cascade(db, event_id)
        await db.commit()
        return {"deleted_event": event_id}

    @app.delete("/api/v1/accreditation/superadmin/tenants/{tenant_id}/events")
    async def superadmin_delete_tenant_accreditation(
        tenant_id: str,
        actor: CurrentActor = Depends(require_superadmin),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, str]:
        """SuperAdmin endpoint to delete all accreditation records belonging to a tenant."""
        await db.execute(delete(CheckInLog).where(CheckInLog.tenant_id == tenant_id))
        await db.execute(delete(Credential).where(Credential.tenant_id == tenant_id))
        await db.execute(delete(ProviderAccreditation).where(ProviderAccreditation.tenant_id == tenant_id))
        await db.execute(delete(ProviderSheetConfig).where(ProviderSheetConfig.tenant_id == tenant_id))
        await db.execute(delete(StaffMember).where(StaffMember.tenant_id == tenant_id))
        await db.execute(delete(AccreditedCompany).where(AccreditedCompany.tenant_id == tenant_id))
        await db.commit()
        return {"deleted_tenant": tenant_id}

    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(create_accreditation_app(), host="0.0.0.0", port=8003)
