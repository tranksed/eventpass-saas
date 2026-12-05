"""Strict Pydantic v2 schemas for accreditation-service."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class CreateAccreditedCompanyRequest(StrictModel):
    event_id: str = Field(min_length=1, max_length=36)
    company_name: str = Field(min_length=2, max_length=160)
    contact_email: str = Field(min_length=5, max_length=255)
    custom_quota: int | None = Field(default=None, ge=1, le=500)
    event_ends_at: datetime | None = None


class AccreditedCompanyResponse(BaseModel):
    company_id: str
    tenant_id: str
    event_id: str
    company_name: str
    staff_quota: int
    staff_used: int
    invite_url: str | None = None
    invite_token: str | None = None
    link_expires_at: datetime


class UpdateCompanyQuotaRequest(StrictModel):
    staff_quota: int = Field(ge=1, le=500)


class RegisterStaffByInviteRequest(StrictModel):
    dni: str = Field(min_length=6, max_length=20)
    full_name: str = Field(min_length=2, max_length=150)
    role_title: str = Field(min_length=2, max_length=100)
    email: str | None = Field(default=None, max_length=255)


class StaffCredentialResponse(BaseModel):
    staff_id: str
    company_id: str
    company_name: str
    display_name: str
    dni_last4: str
    credential_id: str
    qr_token: str
    short_code: str | None = None
    remaining_quota: int


class IssueInternalCredentialRequest(StrictModel):
    tenant_id: str = Field(min_length=1, max_length=36)
    event_id: str = Field(min_length=1, max_length=36)
    order_id: str | None = Field(default=None, max_length=36)
    holder_type: str = Field(pattern=r"^(PARTICIPANT|STAFF)$")
    holder_ref_id: str = Field(min_length=1, max_length=36)
    display_name: str = Field(min_length=1, max_length=150)
    dni_last4: str = Field(min_length=4, max_length=8)
    dni_blind_index: str | None = Field(default=None, max_length=64)
    valid_day_scope: str | None = Field(default=None, max_length=60)
    company_label: str | None = Field(default=None, max_length=160)
    short_code: str | None = Field(default=None, max_length=24)
    entitlements: dict[str, int] = Field(min_length=1)
    expires_at: datetime


class CheckInRequest(StrictModel):
    qr_token: str = Field(default="", max_length=4096)
    code: str | None = Field(default=None, max_length=4096)
    event_id: str | None = Field(default=None, max_length=36)
    entitlement_code: str = Field(default="ENTRY", min_length=1, max_length=40)
    gate_id: str = Field(default="MAIN_GATE", min_length=1, max_length=64)
    device_id: str = Field(default="SCANNER_01", min_length=1, max_length=120)
    client_scan_id: str | None = Field(default=None, max_length=120)


class CredentialLookupRequest(StrictModel):
    code: str = Field(min_length=3, max_length=4096)
    event_id: str | None = Field(default=None, max_length=36)
    gate_id: str | None = Field(default=None, max_length=64)


class CredentialLookupResponse(BaseModel):
    found: bool
    credential_id: str
    qr_token: str
    short_code: str
    display_name: str
    dni_last4: str
    holder_type: str
    company_label: str | None = None
    valid_day_scope: str | None = None
    status: str
    entitlements: dict[str, int]
    redeemed: dict[str, int]
    is_already_redeemed: bool
    can_redeem: bool
    last_scanned_at: str | None = None
    last_gate_id: str | None = None
    item_name: str | None = None
    expires_at: str | None = None


class CheckInResponse(BaseModel):
    outcome: str
    credential_id: str
    holder_type: str
    display_name: str
    company_label: str | None = None
    valid_day_scope: str | None = None
    dni_last4: str
    entitlement_code: str
    remaining_for_code: int
    all_remaining: dict[str, int]
    short_code: str | None = None


class OfflineCredentialSnapshot(BaseModel):
    credential_id: str
    holder_type: str
    display_name: str
    company_label: str | None = None
    valid_day_scope: str | None = None
    dni_blind_index: str | None = None
    dni_last4: str
    status: str
    short_code: str | None = None
    entitlements: dict[str, int]
    redeemed: dict[str, int]


class OfflineBundleResponse(BaseModel):
    tenant_id: str
    event_id: str
    generated_at: datetime
    qr_public_key_pem: str
    credentials: list[OfflineCredentialSnapshot]
    bundle_token: str


class OfflineScanItem(StrictModel):
    client_scan_id: str = Field(min_length=4, max_length=120)
    qr_token: str = Field(min_length=20, max_length=4096)
    entitlement_code: str = Field(default="ENTRY", min_length=1, max_length=40)
    gate_id: str = Field(min_length=1, max_length=64)
    device_id: str = Field(min_length=1, max_length=120)
    scanned_at: datetime


class OfflineSyncBatchRequest(StrictModel):
    scans: list[OfflineScanItem] = Field(min_length=1, max_length=2000)


class OfflineSyncResultItem(BaseModel):
    client_scan_id: str
    credential_id: str | None = None
    outcome: str
    detail: str


class OfflineSyncBatchResponse(BaseModel):
    processed: int
    granted: int
    conflicts: int
    duplicates_ignored: int
    rejected: int
    results: list[OfflineSyncResultItem]


class ProviderSheetConfigRequest(BaseModel):
    sheet_url: str = Field(..., min_length=10, max_length=1000)
    timezone_name: str = Field(default="America/Lima", min_length=3, max_length=64)
    strict_date_check: bool = True
    allow_reentry_same_day: bool = False
    category: str = Field(default="PROVEEDORES", pattern="^(PROVEEDORES|INVITADOS)$")


class ProviderSheetConfigResponse(BaseModel):
    event_id: str
    sheet_url: str = ""
    sheet_id: str = ""
    gid: str = "0"
    timezone_name: str
    strict_date_check: bool
    allow_reentry_same_day: bool
    last_synced_at: datetime | None = None
    last_sync_count: int = 0
    last_sync_summary: dict[str, Any] | None = None
    guests_sheet_url: str | None = None
    guests_sheet_id: str | None = None
    guests_gid: str | None = None
    guests_last_synced_at: datetime | None = None
    guests_last_sync_count: int = 0
    guests_last_sync_summary: dict[str, Any] | None = None


class ProviderResetDatesRequest(BaseModel):
    target_date: str | None = Field(default=None, max_length=20)
    provider_id: str | None = Field(default=None, max_length=36)
    category: str | None = Field(default=None, max_length=32)


class ProviderAccreditationItem(BaseModel):
    id: str
    full_name: str
    first_name: str
    paternal_surname: str
    maternal_surname: str
    dni_last4: str
    sheet_category: str = "PROVEEDORES"
    company_name: str
    location_area: str | None = None
    responsible_name: str | None = None
    authorized_dates: list[str]
    authorized_phases: dict[str, str]
    valid_day_scope: str
    short_code: str | None = None
    credential_id: str | None = None
    is_active: bool
    checked_in_today: bool = False
    checked_in_dates: list[str] = Field(default_factory=list)
    synced_at: datetime | None = None


class UpdateEventCredentialsValidityRequest(StrictModel):
    expires_at: datetime
    valid_day_scope: str | None = Field(default=None, max_length=160)
    clear_day_restrictions: bool = True
    holder_type: str = Field(default="PARTICIPANT", pattern="^(PARTICIPANT|STAFF|ALL)$")

