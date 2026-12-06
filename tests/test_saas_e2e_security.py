"""End-to-end security, RBAC, concurrency, and offline contingency tests.

Spins up all 4 isolated microservices (auth, registration, accreditation, audit)
with 4 independent databases and verifies every security and business invariant.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pyotp
import pytest

from services.accreditation_service.app import create_accreditation_app
from services.accreditation_service.config import AccreditationSettings
from services.accreditation_service.offline_verifier import (
    verify_offline_bundle_integrity,
    verify_qr_in_contingency_mode,
)
from services.accreditation_service.schemas import OfflineBundleResponse
from services.audit_service.app import create_audit_app
from services.audit_service.config import AuditSettings
from services.auth_service.app import create_auth_app
from services.auth_service.config import AuthSettings
from services.registration_service.app import create_registration_app
from services.registration_service.config import RegistrationSettings
from shared_kernel.audit_client import AuditClient
from shared_kernel.crypto import sign_webhook_payload


@pytest.fixture
async def saas_cluster(tmp_path: Path):
    """Boot all 4 isolated microservices with separate DBs and shared public keys."""
    keys_dir = tmp_path / "keys"
    common = {
        "keys_dir": keys_dir,
        "pii_master_key_b64": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        "dni_blind_index_pepper": "test-pepper-secret-value-12345",
        "payment_webhook_secret": "test-webhook-hmac-secret-999",
        "internal_service_token": "test-internal-s2s-token-xyz",
        "rate_limit_requests": 5000,
    }

    auth_app = create_auth_app(
        AuthSettings(database_url=f"sqlite+aiosqlite:///{tmp_path / 'auth.db'}", **common),
    )
    audit_app = create_audit_app(
        AuditSettings(database_url=f"sqlite+aiosqlite:///{tmp_path / 'audit.db'}", **common),
    )

    def make_audit_client():
        return AuditClient(
            base_url="http://audit",
            internal_token=common["internal_service_token"],
            client_factory=lambda: httpx.AsyncClient(
                transport=httpx.ASGITransport(app=audit_app), base_url="http://audit"
            ),
        )

    # Re-bind auth_app audit client via app creation with audit_client
    auth_app = create_auth_app(
        AuthSettings(database_url=f"sqlite+aiosqlite:///{tmp_path / 'auth.db'}", **common),
        audit_client=make_audit_client(),
    )
    accred_app = create_accreditation_app(
        AccreditationSettings(database_url=f"sqlite+aiosqlite:///{tmp_path / 'accred.db'}", **common),
        audit_client=make_audit_client(),
    )
    reg_app = create_registration_app(
        RegistrationSettings(database_url=f"sqlite+aiosqlite:///{tmp_path / 'reg.db'}", **common),
        accreditation_client_factory=lambda: httpx.AsyncClient(
            transport=httpx.ASGITransport(app=accred_app), base_url="http://accred"
        ),
        audit_client=make_audit_client(),
    )

    async with (
        auth_app.router.lifespan_context(auth_app),
        audit_app.router.lifespan_context(audit_app),
        accred_app.router.lifespan_context(accred_app),
        reg_app.router.lifespan_context(reg_app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=auth_app), base_url="http://auth") as auth_c,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=reg_app), base_url="http://reg") as reg_c,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=accred_app), base_url="http://accred") as accred_c,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=audit_app), base_url="http://audit") as audit_c,
    ):
        yield {
            "auth": auth_c,
            "reg": reg_c,
            "accred": accred_c,
            "audit": audit_c,
            "webhook_secret": common["payment_webhook_secret"],
        }


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_full_multitenant_security_quotas_payment_and_offline_sync(saas_cluster):
    auth: httpx.AsyncClient = saas_cluster["auth"]
    reg: httpx.AsyncClient = saas_cluster["reg"]
    accred: httpx.AsyncClient = saas_cluster["accred"]
    audit: httpx.AsyncClient = saas_cluster["audit"]
    webhook_secret: str = saas_cluster["webhook_secret"]

    # 1. Register two isolated SaaS tenants (Company A & Company B)
    r_a = await auth.post(
        "/api/v1/auth/tenants/register",
        json={
            "company_name": "Acme Live Events",
            "company_slug": "acme-events",
            "admin_email": "admin@acme.com",
            "admin_full_name": "Alice Admin",
            "admin_password": "StrongPassword!123",
        },
    )
    assert r_a.status_code == 201, r_a.text
    admin_a_token = r_a.json()["tokens"]["access_token"]

    r_b = await auth.post(
        "/api/v1/auth/tenants/register",
        json={
            "company_name": "Beta Expos",
            "company_slug": "beta-expos",
            "admin_email": "admin@beta.com",
            "admin_full_name": "Bob Beta",
            "admin_password": "StrongPassword!456",
        },
    )
    assert r_b.status_code == 201
    admin_b_token = r_b.json()["tokens"]["access_token"]

    # 2. Admin A creates SUPERVISOR and VALIDATOR + tests MFA setup & login
    sup_res = await auth.post(
        "/api/v1/auth/users",
        headers=_bearer(admin_a_token),
        json={
            "email": "sup@acme.com",
            "full_name": "Sam Supervisor",
            "password": "SupervisorPass!123",
            "role": "SUPERVISOR",
        },
    )
    assert sup_res.status_code == 201

    val_res = await auth.post(
        "/api/v1/auth/users",
        headers=_bearer(admin_a_token),
        json={
            "email": "val@acme.com",
            "full_name": "Victor Validator",
            "password": "ValidatorPass!123",
            "role": "VALIDATOR",
        },
    )
    assert val_res.status_code == 201

    sup_login = await auth.post(
        "/api/v1/auth/login",
        json={"tenant_slug": "acme-events", "email": "sup@acme.com", "password": "SupervisorPass!123"},
    )
    assert sup_login.status_code == 200
    sup_a_token = sup_login.json()["access_token"]

    # Enable MFA on Validator and confirm login requires valid TOTP
    val_login = await auth.post(
        "/api/v1/auth/login",
        json={
            "tenant_slug": "acme-events",
            "email": "val@acme.com",
            "password": "ValidatorPass!123",
            "device_id": "GATE_TABLET_01",
        },
    )
    assert val_login.status_code == 200
    val_a_token = val_login.json()["access_token"]

    mfa_setup = await auth.post("/api/v1/auth/mfa/setup", headers=_bearer(val_a_token))
    assert mfa_setup.status_code == 200
    totp_secret = mfa_setup.json()["secret"]
    totp_code = pyotp.TOTP(totp_secret).now()
    mfa_enable = await auth.post(
        "/api/v1/auth/mfa/enable",
        headers=_bearer(val_a_token),
        json={"totp_code": totp_code},
    )
    assert mfa_enable.status_code == 200

    # Login without MFA code now fails
    val_fail = await auth.post(
        "/api/v1/auth/login",
        json={"tenant_slug": "acme-events", "email": "val@acme.com", "password": "ValidatorPass!123"},
    )
    assert val_fail.status_code == 401

    # Login with valid MFA code succeeds
    val_mfa_ok = await auth.post(
        "/api/v1/auth/login",
        json={
            "tenant_slug": "acme-events",
            "email": "val@acme.com",
            "password": "ValidatorPass!123",
            "mfa_code": pyotp.TOTP(totp_secret).now(),
            "device_id": "GATE_TABLET_01",
        },
    )
    assert val_mfa_ok.status_code == 200
    val_a_token = val_mfa_ok.json()["access_token"]

    # RBAC check: VALIDATOR and SUPERVISOR cannot create events or users
    now = datetime.now(timezone.utc)
    event_payload = {
        "name": "ComicCon Lima 2026",
        "slug": "comiccon-2026",
        "starts_at": (now + timedelta(days=1)).isoformat(),
        "ends_at": (now + timedelta(days=3)).isoformat(),
        "max_purchases_per_dni": 2,
    }
    assert (await reg.post("/api/v1/registration/events", headers=_bearer(val_a_token), json=event_payload)).status_code == 403
    assert (await reg.post("/api/v1/registration/events", headers=_bearer(sup_a_token), json=event_payload)).status_code == 403

    # Invalid DNI limit (0 or 11) rejected by Pydantic validation
    bad_limit = dict(event_payload, max_purchases_per_dni=11)
    assert (await reg.post("/api/v1/registration/events", headers=_bearer(admin_a_token), json=bad_limit)).status_code == 422

    ev_res = await reg.post("/api/v1/registration/events", headers=_bearer(admin_a_token), json=event_payload)
    assert ev_res.status_code == 201
    event_id = ev_res.json()["id"]

    # 3. Create catalog items: ENTRY, PHOTO, SIGNATURE
    entry_item = (
        await reg.post(
            f"/api/v1/registration/events/{event_id}/items",
            headers=_bearer(admin_a_token),
            json={"code": "ENTRY", "name": "General Entry", "item_type": "ENTRY", "price_cents": 5000, "stock_total": 100},
        )
    ).json()
    photo_item = (
        await reg.post(
            f"/api/v1/registration/events/{event_id}/items",
            headers=_bearer(admin_a_token),
            json={"code": "PHOTO", "name": "Meet & Greet Photo", "item_type": "INTERACTION", "price_cents": 8000, "stock_total": 5},
        )
    ).json()
    sign_item = (
        await reg.post(
            f"/api/v1/registration/events/{event_id}/items",
            headers=_bearer(admin_a_token),
            json={"code": "SIGNATURE", "name": "Autograph Signature", "item_type": "INTERACTION", "price_cents": 4000, "stock_total": 50},
        )
    ).json()

    # 3.1 Edit catalog item (Admin / Supervisor) & delete unused item
    update_res = await reg.patch(
        f"/api/v1/registration/events/{event_id}/items/{entry_item['id']}",
        headers=_bearer(admin_a_token),
        json={"name": "General Entry VIP", "price_cents": 5500, "stock_total": 120},
    )
    assert update_res.status_code == 200
    assert update_res.json()["name"] == "General Entry VIP"
    assert update_res.json()["price_cents"] == 5500
    assert update_res.json()["stock_total"] == 120
    assert update_res.json()["stock_available"] == 120

    temp_item = (
        await reg.post(
            f"/api/v1/registration/events/{event_id}/items",
            headers=_bearer(admin_a_token),
            json={"code": "TEMP_BADGE", "name": "Temporary Badge", "item_type": "ENTRY", "price_cents": 1000, "stock_total": 10},
        )
    ).json()
    del_res = await reg.delete(
        f"/api/v1/registration/events/{event_id}/items/{temp_item['id']}",
        headers=_bearer(admin_a_token),
    )
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "deleted"

    # 4. Participant purchases ENTRY + PHOTO + SIGNATURE (Idempotency & DNI limit)
    order_req = {
        "dni": "71234567",
        "full_name": "Carlos Perez",
        "email": "carlos@example.com",
        "items": [
            {"item_id": entry_item["id"], "quantity": 1},
            {"item_id": photo_item["id"], "quantity": 1},
            {"item_id": sign_item["id"], "quantity": 1},
        ],
    }
    o1 = await reg.post(
        f"/api/v1/registration/events/{event_id}/orders",
        headers={"Idempotency-Key": "idem-order-0001"},
        json=order_req,
    )
    assert o1.status_code == 201, o1.text
    order_id = o1.json()["order_id"]

    # Replay same Idempotency-Key -> returns same order idempotently
    o1_replay = await reg.post(
        f"/api/v1/registration/events/{event_id}/orders",
        headers={"Idempotency-Key": "idem-order-0001"},
        json=order_req,
    )
    assert o1_replay.status_code == 201
    assert o1_replay.json()["order_id"] == order_id

    # Same DNI tries to buy 2 more PHOTO (1 + 2 = 3 > limit 2) -> rejected!
    o2_exceed = await reg.post(
        f"/api/v1/registration/events/{event_id}/orders",
        headers={"Idempotency-Key": "idem-order-0002"},
        json={
            "dni": "71234567",
            "full_name": "Carlos Perez",
            "email": "carlos@example.com",
            "items": [{"item_id": photo_item["id"], "quantity": 2}],
        },
    )
    assert o2_exceed.status_code == 409

    # 5. Payment Webhook HMAC verification & QR generation
    wh_body = json.dumps({"order_id": order_id, "payment_reference": "STRIPE_TX_9988", "status": "PAID"}).encode()
    bad_wh = await reg.post(
        "/api/v1/registration/webhooks/payment",
        content=wh_body,
        headers={"X-Webhook-Signature": "deadbeef", "Content-Type": "application/json"},
    )
    assert bad_wh.status_code == 401

    valid_sig = sign_webhook_payload(wh_body, webhook_secret)
    ok_wh = await reg.post(
        "/api/v1/registration/webhooks/payment",
        content=wh_body,
        headers={"X-Webhook-Signature": valid_sig, "Content-Type": "application/json"},
    )
    assert ok_wh.status_code == 200, ok_wh.text
    participant_qr = ok_wh.json()["qr_token"]
    assert participant_qr

    # Anti-IDOR check on order lookup
    assert (await reg.get(f"/api/v1/registration/orders/{order_id}?dni=99999999")).status_code == 403
    assert (await reg.get(f"/api/v1/registration/orders/{order_id}?dni=71234567")).status_code == 200

    # Cannot delete sold item (returns 409)
    assert (
        await reg.delete(
            f"/api/v1/registration/events/{event_id}/items/{entry_item['id']}",
            headers=_bearer(admin_a_token),
        )
    ).status_code == 409

    # Cannot reduce stock_total below already sold quantity (returns 409)
    assert (
        await reg.patch(
            f"/api/v1/registration/events/{event_id}/items/{entry_item['id']}",
            headers=_bearer(admin_a_token),
            json={"stock_total": 0},
        )
    ).status_code == 409

    # 6. Corporate Staff Accreditation Link & Quota Hierarchy (6 -> 10 by Supervisor -> >10 by Admin)
    comp_res = await accred.post(
        "/api/v1/accreditation/companies",
        headers=_bearer(sup_a_token),
        json={
            "event_id": event_id,
            "company_name": "Studio Partner SAC",
            "contact_email": "ops@studiopartner.com",
        },
    )
    assert comp_res.status_code == 201
    comp_data = comp_res.json()
    assert comp_data["staff_quota"] == 6
    company_id = comp_data["company_id"]
    invite_token = comp_data["invite_token"]

    # Register 6 staff via private link
    staff_qrs = []
    for idx in range(6):
        sr = await accred.post(
            f"/api/v1/accreditation/invite/{invite_token}/staff",
            json={
                "dni": f"4000000{idx}",
                "full_name": f"Staff Member {idx}",
                "role_title": "Booth Operator",
            },
        )
        assert sr.status_code == 201, sr.text
        staff_qrs.append(sr.json()["qr_token"])

    # 7th staff blocked at default quota 6
    sr_7 = await accred.post(
        f"/api/v1/accreditation/invite/{invite_token}/staff",
        json={"dni": "40000009", "full_name": "Staff 7", "role_title": "Tech"},
    )
    assert sr_7.status_code == 409

    # Supervisor expands up to 10 -> OK, but 11 -> 403 Forbidden
    assert (
        await accred.patch(
            f"/api/v1/accreditation/companies/{company_id}/quota",
            headers=_bearer(sup_a_token),
            json={"staff_quota": 11},
        )
    ).status_code == 403

    assert (
        await accred.patch(
            f"/api/v1/accreditation/companies/{company_id}/quota",
            headers=_bearer(sup_a_token),
            json={"staff_quota": 10},
        )
    ).status_code == 200

    # 7th staff now succeeds!
    sr_7_ok = await accred.post(
        f"/api/v1/accreditation/invite/{invite_token}/staff",
        json={"dni": "40000009", "full_name": "Staff 7", "role_title": "Tech"},
    )
    assert sr_7_ok.status_code == 201

    # Admin sets custom quota > 10 (e.g., 15) -> succeeds!
    assert (
        await accred.patch(
            f"/api/v1/accreditation/companies/{company_id}/quota",
            headers=_bearer(admin_a_token),
            json={"staff_quota": 15},
        )
    ).status_code == 200

    # 7. Private Validator Module: Online Check-in & Cross-Tenant Rejection
    # Tenant B admin tries to scan Tenant A's QR -> 403 Cross-tenant rejected
    cross_tenant_scan = await accred.post(
        "/api/v1/accreditation/check-in",
        headers=_bearer(admin_b_token),
        json={"qr_token": participant_qr, "entitlement_code": "ENTRY", "gate_id": "GATE_B"},
    )
    assert cross_tenant_scan.status_code == 403

    # Tampered QR rejected
    tampered_qr = participant_qr[:-4] + "AAAA"
    assert (
        await accred.post(
            "/api/v1/accreditation/check-in",
            headers=_bearer(val_a_token),
            json={"qr_token": tampered_qr, "entitlement_code": "ENTRY", "gate_id": "GATE_1"},
        )
    ).status_code == 401

    # Valid online ENTRY check-in -> GRANTED, second ENTRY -> 409 Conflict
    ci_entry = await accred.post(
        "/api/v1/accreditation/check-in",
        headers=_bearer(val_a_token),
        json={"qr_token": participant_qr, "entitlement_code": "ENTRY", "gate_id": "GATE_1"},
    )
    assert ci_entry.status_code == 200
    assert ci_entry.json()["outcome"] == "GRANTED"
    assert ci_entry.json()["remaining_for_code"] == 0

    ci_entry_dup = await accred.post(
        "/api/v1/accreditation/check-in",
        headers=_bearer(val_a_token),
        json={"qr_token": participant_qr, "entitlement_code": "ENTRY", "gate_id": "GATE_2"},
    )
    assert ci_entry_dup.status_code == 409

    # Independent redemption of PHOTO and SIGNATURE interactions
    ci_photo = await accred.post(
        "/api/v1/accreditation/check-in",
        headers=_bearer(val_a_token),
        json={"qr_token": participant_qr, "entitlement_code": "PHOTO", "gate_id": "ZONE_PHOTO"},
    )
    assert ci_photo.status_code == 200
    assert ci_photo.json()["all_remaining"]["SIGNATURE"] == 1

    # 8. Contingency Offline Mode: Download Bundle + Local Verify + Batch Sync + Conflict Detection
    bundle_res = await accred.get(
        f"/api/v1/accreditation/events/{event_id}/offline-bundle",
        headers=_bearer(val_a_token),
    )
    assert bundle_res.status_code == 200
    bundle = OfflineBundleResponse.model_validate(bundle_res.json())
    assert verify_offline_bundle_integrity(bundle) is True

    # Offline verification with zero network using Ed25519 public key
    local_state: dict[str, dict[str, int]] = {}
    staff_qr_0 = staff_qrs[0]
    offline_res_1 = verify_qr_in_contingency_mode(
        qr_token=staff_qr_0, bundle=bundle, local_redeemed_counts=local_state, entitlement_code="ENTRY"
    )
    assert offline_res_1.valid is True
    assert offline_res_1.outcome == "OFFLINE_GRANTED"

    # Same offline device blocks duplicate scan immediately
    offline_res_2 = verify_qr_in_contingency_mode(
        qr_token=staff_qr_0, bundle=bundle, local_redeemed_counts=local_state, entitlement_code="ENTRY"
    )
    assert offline_res_2.valid is False

    # Simulate TWO separate offline devices scanning the SAME staff QR during outage -> sync batch detects conflict
    t0 = datetime.now(timezone.utc)
    sync_res = await accred.post(
        f"/api/v1/accreditation/events/{event_id}/offline-sync",
        headers=_bearer(val_a_token),
        json={
            "scans": [
                {
                    "client_scan_id": "tablet1-scan-001",
                    "qr_token": staff_qr_0,
                    "entitlement_code": "ENTRY",
                    "gate_id": "STAFF_GATE_A",
                    "device_id": "TABLET_1",
                    "scanned_at": t0.isoformat(),
                },
                {
                    "client_scan_id": "tablet2-scan-001",
                    "qr_token": staff_qr_0,
                    "entitlement_code": "ENTRY",
                    "gate_id": "STAFF_GATE_B",
                    "device_id": "TABLET_2",
                    "scanned_at": (t0 + timedelta(seconds=5)).isoformat(),
                },
            ]
        },
    )
    assert sync_res.status_code == 200
    sync_data = sync_res.json()
    assert sync_data["granted"] == 1
    assert sync_data["conflicts"] == 1
    assert sync_data["results"][1]["outcome"] == "CONFLICT_DUPLICATE_OFFLINE"

    # 9. Verify Immutable Hash-Chained Audit Trail
    chain_res = await audit.get("/api/v1/audit/verify-chain", headers=_bearer(admin_a_token))
    assert chain_res.status_code == 200
    assert chain_res.json()["intact"] is True
    assert chain_res.json()["total_entries"] >= 5


async def test_concurrency_no_overselling_and_dni_limit_enforced(saas_cluster):
    """Simulate concurrent burst purchases targeting limited stock and DNI quota."""
    auth: httpx.AsyncClient = saas_cluster["auth"]
    reg: httpx.AsyncClient = saas_cluster["reg"]

    r_a = await auth.post(
        "/api/v1/auth/tenants/register",
        json={
            "company_name": "Burst Events",
            "company_slug": "burst-events",
            "admin_email": "admin@burst.com",
            "admin_full_name": "Burst Admin",
            "admin_password": "StrongPassword!123",
        },
    )
    admin_token = r_a.json()["tokens"]["access_token"]
    now = datetime.now(timezone.utc)
    ev = (
        await reg.post(
            "/api/v1/registration/events",
            headers=_bearer(admin_token),
            json={
                "name": "Limited VIP Session",
                "slug": "vip-session",
                "starts_at": (now + timedelta(days=1)).isoformat(),
                "ends_at": (now + timedelta(days=2)).isoformat(),
                "max_purchases_per_dni": 2,
            },
        )
    ).json()

    item = (
        await reg.post(
            f"/api/v1/registration/events/{ev['id']}/items",
            headers=_bearer(admin_token),
            json={"code": "VIP_PHOTO", "name": "VIP Photo", "item_type": "INTERACTION", "price_cents": 10000, "stock_total": 3},
        )
    ).json()

    # 10 concurrent requests from DIFFERENT DNIs competing for stock_total=3
    async def buy_one(idx: int):
        return await reg.post(
            f"/api/v1/registration/events/{ev['id']}/orders",
            headers={"Idempotency-Key": f"burst-stock-{idx:04d}"},
            json={
                "dni": f"800000{idx:02d}",
                "full_name": f"Buyer {idx}",
                "email": f"buyer{idx}@example.com",
                "items": [{"item_id": item["id"], "quantity": 1}],
            },
        )

    responses = await asyncio.gather(*(buy_one(i) for i in range(10)))
    created = [r for r in responses if r.status_code == 201]
    rejected = [r for r in responses if r.status_code == 409]
    assert len(created) == 3
    assert len(rejected) == 7


async def test_rrpp_codes_guest_list_bulk_metrics_and_complaints(saas_cluster):
    """Verify RR.PP. courtesy codes, Guest List 1-click QR, Excel/CSV bulk jobs, Metrics+XLSX, and Peru Complaints."""
    auth: httpx.AsyncClient = saas_cluster["auth"]
    reg: httpx.AsyncClient = saas_cluster["reg"]
    accred: httpx.AsyncClient = saas_cluster["accred"]

    r_a = await auth.post(
        "/api/v1/auth/tenants/register",
        json={
            "company_name": "Lima Fest SAC",
            "company_slug": "lima-fest",
            "admin_email": "admin@limafest.pe",
            "admin_full_name": "Admin Lima",
            "admin_password": "StrongPassword!123",
        },
    )
    assert r_a.status_code == 201
    admin_token = r_a.json()["tokens"]["access_token"]

    now = datetime.now(timezone.utc)
    ev = (
        await reg.post(
            "/api/v1/registration/events",
            headers=_bearer(admin_token),
            json={
                "name": "Lima Electronic Night",
                "slug": "lima-electronic",
                "venue": "Arena 1 Costa Verde, Lima",
                "brand_color": "#22d3ee",
                "timezone_name": "America/Lima",
                "starts_at": (now + timedelta(days=1)).isoformat(),
                "ends_at": (now + timedelta(days=2)).isoformat(),
                "max_purchases_per_dni": 5,
            },
        )
    ).json()
    event_id = ev["id"]

    item = (
        await reg.post(
            f"/api/v1/registration/events/{event_id}/items",
            headers=_bearer(admin_token),
            json={"code": "ENTRY", "name": "General Dancefloor", "item_type": "ENTRY", "price_cents": 9000, "stock_total": 100},
        )
    ).json()

    # 1. RR.PP. Promoter & Courtesy Code Batch + Redemption -> QR Check-In
    prom_res = await reg.post(
        f"/api/v1/registration/events/{event_id}/promoters",
        headers=_bearer(admin_token),
        json={"name": "Promotor Vibe", "code_prefix": "VIBE", "email": "vibe@rrpp.pe"},
    )
    assert prom_res.status_code == 201
    promoter_id = prom_res.json()["id"]

    batch_res = await reg.post(
        f"/api/v1/registration/events/{event_id}/codes/batch",
        headers=_bearer(admin_token),
        json={"catalog_item_id": item["id"], "promoter_id": promoter_id, "quantity": 3},
    )
    assert batch_res.status_code == 201
    code_str = batch_res.json()[0]["code"]
    assert code_str.startswith("VIBE-")

    redeem_res = await reg.post(
        "/api/v1/registration/public/redeem-code",
        json={
            "event_id": event_id,
            "code": code_str,
            "dni": "75001122",
            "full_name": "Andrea Quiroz",
            "email": "andrea@example.pe",
        },
    )
    assert redeem_res.status_code == 200, redeem_res.text
    code_qr = redeem_res.json()["qr_token"]

    # Double redemption blocked
    dup_redeem = await reg.post(
        "/api/v1/registration/public/redeem-code",
        json={
            "event_id": event_id,
            "code": code_str,
            "dni": "75001123",
            "full_name": "Other User",
            "email": "other@example.pe",
        },
    )
    assert dup_redeem.status_code == 409

    # Check in courtesy QR
    ci = await accred.post(
        "/api/v1/accreditation/check-in",
        headers=_bearer(admin_token),
        json={"qr_token": code_qr, "entitlement_code": "ENTRY", "gate_id": "DOOR_VIP"},
    )
    assert ci.status_code == 200
    assert ci.json()["outcome"] == "GRANTED"

    # 2. Guest List public request + 1-click approval -> QR issued
    gl_req = await reg.post(
        f"/api/v1/registration/events/{event_id}/guest-list/request",
        json={
            "catalog_item_id": item["id"],
            "dni": "75009988",
            "full_name": "DJ Invitado",
            "email": "dj@press.pe",
            "note": "Prensa Oficial",
        },
    )
    assert gl_req.status_code == 201
    entry_id = gl_req.json()["id"]
    assert gl_req.json()["status"] == "PENDING"

    gl_approve = await reg.post(
        f"/api/v1/registration/guest-list/{entry_id}/decision",
        headers=_bearer(admin_token),
        json={"decision": "APPROVE"},
    )
    assert gl_approve.status_code == 200
    assert gl_approve.json()["status"] == "APPROVED"
    assert gl_approve.json()["qr_token"]

    # 3. Bulk CSV import background job + Template .xlsx download
    tpl_res = await reg.get("/api/v1/registration/bulk-template.xlsx", headers=_bearer(admin_token))
    assert tpl_res.status_code == 200
    assert "spreadsheetml" in tpl_res.headers["content-type"]

    csv_bytes = (
        "dni,full_name,email,item_code\n"
        "76110001,Invitado Uno,uno@corp.pe,ENTRY\n"
        "76110002,Invitado Dos,dos@corp.pe,ENTRY\n"
    ).encode("utf-8")
    bulk_res = await reg.post(
        f"/api/v1/registration/events/{event_id}/bulk-import",
        headers=_bearer(admin_token),
        files={"file": ("invitados.csv", csv_bytes, "text/csv")},
    )
    assert bulk_res.status_code == 202
    assert bulk_res.json()["total_rows"] == 2

    # Wait briefly for FastAPI BackgroundTasks to complete
    await asyncio.sleep(0.3)
    jobs_res = await reg.get(f"/api/v1/registration/events/{event_id}/bulk-jobs", headers=_bearer(admin_token))
    assert jobs_res.status_code == 200
    jobs = jobs_res.json()
    assert len(jobs) == 1
    assert jobs[0]["status"] == "COMPLETED"
    assert jobs[0]["succeeded_rows"] == 2

    # 4. Registration + Accreditation Metrics & .xlsx Export
    reg_metrics = (await reg.get(f"/api/v1/registration/events/{event_id}/metrics", headers=_bearer(admin_token))).json()
    assert reg_metrics["courtesy_codes"]["redeemed"] == 1
    assert reg_metrics["guest_list"]["approved"] == 1
    assert reg_metrics["orders_paid"] >= 4  # 1 code + 1 guest + 2 bulk

    acc_metrics = (await accred.get(f"/api/v1/accreditation/events/{event_id}/metrics", headers=_bearer(admin_token))).json()
    assert acc_metrics["total_active_credentials"] >= 4
    assert acc_metrics["checked_in_entry"] == 1
    assert acc_metrics["by_gate"]["DOOR_VIP"] == 1

    xlsx_res = await reg.get(
        f"/api/v1/registration/events/{event_id}/metrics/export.xlsx",
        headers=_bearer(admin_token),
    )
    assert xlsx_res.status_code == 200
    assert xlsx_res.content[:2] == b"PK"

    # 5. Peru Libro de Reclamaciones
    comp_pub = await reg.post(
        "/api/v1/registration/public/complaints",
        json={
            "tenant_id": r_a.json()["tenant_id"],
            "event_id": event_id,
            "dni": "75001122",
            "full_name": "Andrea Quiroz",
            "email": "andrea@example.pe",
            "claim_type": "RECLAMO",
            "detail": "Demora en validación de entrada en puerta VIP.",
        },
    )
    assert comp_pub.status_code == 201
    assert comp_pub.json()["complaint_code"].startswith("LR-")

    comp_list = await reg.get("/api/v1/registration/complaints", headers=_bearer(admin_token))
    assert comp_list.status_code == 200
    assert len(comp_list.json()) == 1

    # 6. Consolidated Tickets Monitor across orders, RR.PP. courtesy codes & guest list
    mon_res = await reg.get(f"/api/v1/registration/events/{event_id}/tickets-monitor", headers=_bearer(admin_token))
    assert mon_res.status_code == 200, mon_res.text
    mon_data = mon_res.json()
    assert mon_data["summary"]["by_channel"]["CORTESIAS_RRPP"]["total"] >= 1
    assert mon_data["summary"]["by_channel"]["GUEST_LIST"]["total"] >= 1


async def test_superadmin_platform_control_and_impersonation(saas_cluster):
    """Verify SuperAdmin setup/login, tenant provisioning, suspend/reactivate, impersonation to create event, and global overviews."""
    auth: httpx.AsyncClient = saas_cluster["auth"]
    reg: httpx.AsyncClient = saas_cluster["reg"]
    accred: httpx.AsyncClient = saas_cluster["accred"]
    audit: httpx.AsyncClient = saas_cluster["audit"]

    # 1. Status starts uninitialized; first setup succeeds; second setup -> 409
    st0 = (await auth.get("/api/v1/auth/superadmin/status")).json()
    assert st0["initialized"] is False

    setup_res = await auth.post(
        "/api/v1/auth/superadmin/setup",
        json={
            "email": "root@eventpass.pe",
            "full_name": "Master Platform Admin",
            "password": "SuperMaster!Password99",
        },
    )
    assert setup_res.status_code == 201, setup_res.text

    dup_setup = await auth.post(
        "/api/v1/auth/superadmin/setup",
        json={
            "email": "other@eventpass.pe",
            "full_name": "Rogue",
            "password": "SuperMaster!Password99",
        },
    )
    assert dup_setup.status_code == 409

    # 2. Login & create tenant via SuperAdmin
    login_res = await auth.post(
        "/api/v1/auth/superadmin/login",
        json={"email": "root@eventpass.pe", "password": "SuperMaster!Password99"},
    )
    assert login_res.status_code == 200
    sa_token = login_res.json()["access_token"]

    sa_tenant = await auth.post(
        "/api/v1/auth/superadmin/tenants",
        headers=_bearer(sa_token),
        json={
            "company_name": "SuperManaged SAC",
            "company_slug": "supermanaged",
            "admin_email": "owner@supermanaged.pe",
            "admin_full_name": "Owner SuperManaged",
            "admin_password": "StrongPassword!123",
        },
    )
    assert sa_tenant.status_code == 201
    tenant_id = sa_tenant.json()["tenant_id"]

    # 3. Suspend blocks tenant login; reactivate restores it
    susp = await auth.patch(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}/status",
        headers=_bearer(sa_token),
        json={"is_active": False},
    )
    assert susp.status_code == 200
    assert (
        await auth.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "supermanaged",
                "email": "owner@supermanaged.pe",
                "password": "StrongPassword!123",
            },
        )
    ).status_code == 401

    react = await auth.patch(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}/status",
        headers=_bearer(sa_token),
        json={"is_active": True},
    )
    assert react.status_code == 200

    # 3.b Test SuperAdmin tenant edit (name, slug)
    up_ten = await auth.patch(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}",
        headers=_bearer(sa_token),
        json={"name": "Norte Fest Renombrado", "slug": "norte-fest-renombrado"},
    )
    assert up_ten.status_code == 200
    assert up_ten.json()["name"] == "Norte Fest Renombrado"
    assert up_ten.json()["slug"] == "norte-fest-renombrado"

    # 3.c Test SuperAdmin list tenant users
    t_users = await auth.get(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}/users",
        headers=_bearer(sa_token),
    )
    assert t_users.status_code == 200
    users_list = t_users.json()
    assert len(users_list) == 1
    admin_user_id = users_list[0]["id"]
    admin_email = users_list[0]["email"]

    # 3.d Test SuperAdmin reset tenant admin password
    reset_res = await auth.post(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}/users/{admin_user_id}/reset-password",
        headers=_bearer(sa_token),
        json={"new_password": "NewAdminPass2026!"},
    )
    assert reset_res.status_code == 200
    assert reset_res.json()["ok"] is True

    # Old password fails now
    assert (
        await auth.post(
            "/api/v1/auth/login",
            json={"tenant_slug": "norte-fest-renombrado", "email": admin_email, "password": "TenantPass123!"},
        )
    ).status_code == 401

    # New password succeeds
    new_login = await auth.post(
        "/api/v1/auth/login",
        json={"tenant_slug": "norte-fest-renombrado", "email": admin_email, "password": "NewAdminPass2026!"},
    )
    assert new_login.status_code == 200, new_login.text

    # 3.e Test SuperAdmin create new user inside tenant
    create_u_res = await auth.post(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}/users",
        headers=_bearer(sa_token),
        json={
            "full_name": "Supervisor Puerta",
            "email": "supervisor@nortefest.pe",
            "password": "SupervisorPass2026!",
            "role": "SUPERVISOR",
        },
    )
    assert create_u_res.status_code == 201
    new_u_id = create_u_res.json()["id"]

    # 3.f Test SuperAdmin update user
    update_u_res = await auth.patch(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}/users/{new_u_id}",
        headers=_bearer(sa_token),
        json={"full_name": "Supervisor Jefe de Puerta"},
    )
    assert update_u_res.status_code == 200
    assert update_u_res.json()["full_name"] == "Supervisor Jefe de Puerta"

    # 3.g Test SuperAdmin delete secondary user
    del_u_res = await auth.delete(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}/users/{new_u_id}",
        headers=_bearer(sa_token),
    )
    assert del_u_res.status_code == 200

    # 4. Impersonate -> ADMIN token creates Event -> shows in global overviews & pause toggle
    imp = await auth.post(
        f"/api/v1/auth/superadmin/tenants/{tenant_id}/impersonate",
        headers=_bearer(sa_token),
    )
    assert imp.status_code == 200
    imp_token = imp.json()["access_token"]

    now = datetime.now(timezone.utc)
    ev_res = await reg.post(
        "/api/v1/registration/events",
        headers=_bearer(imp_token),
        json={
            "name": "Festival Impersonado",
            "slug": "festival-impersonado",
            "venue": "Costa Verde, Lima",
            "timezone_name": "America/Lima",
            "starts_at": (now + timedelta(hours=2)).isoformat(),
            "ends_at": (now + timedelta(days=2)).isoformat(),
            "max_purchases_per_dni": 6,
        },
    )
    assert ev_res.status_code == 201, ev_res.text
    event_id = ev_res.json()["id"]

    # Add catalog item so overview stock_total / stock_sold aggregation is exercised
    item_res = await reg.post(
        f"/api/v1/registration/events/{event_id}/items",
        headers=_bearer(imp_token),
        json={"code": "ENTRY", "name": "General", "item_type": "ENTRY", "price_cents": 8000, "stock_total": 100},
    )
    assert item_res.status_code == 201, item_res.text

    # Normal ADMIN cannot call superadmin endpoints -> 403
    assert (await reg.get("/api/v1/registration/superadmin/overview", headers=_bearer(imp_token))).status_code == 403

    # SuperAdmin overviews succeed
    sa_reg = await reg.get("/api/v1/registration/superadmin/overview", headers=_bearer(sa_token))
    assert sa_reg.status_code == 200
    matched = [e for e in sa_reg.json()["events"] if e["id"] == event_id]
    assert len(matched) == 1
    assert matched[0]["tickets_capacity"] == 100
    assert matched[0]["tickets_sold"] == 0

    sa_ev_pause = await reg.patch(
        f"/api/v1/registration/superadmin/events/{event_id}/status",
        headers=_bearer(sa_token),
        json={"is_active": False},
    )
    assert sa_ev_pause.status_code == 200
    assert sa_ev_pause.json()["is_active"] is False

    # Reactivate event for order test
    sa_ev_resume = await reg.patch(
        f"/api/v1/registration/superadmin/events/{event_id}/status",
        headers=_bearer(sa_token),
        json={"is_active": True},
    )
    assert sa_ev_resume.status_code == 200
    assert sa_ev_resume.json()["is_active"] is True

    sa_acc = await accred.get("/api/v1/accreditation/superadmin/overview", headers=_bearer(sa_token))
    assert sa_acc.status_code == 200
    assert "total_credentials" in sa_acc.json()

    sa_audit = await audit.get("/api/v1/audit/superadmin/events?limit=20", headers=_bearer(sa_token))
    assert sa_audit.status_code == 200
    assert len(sa_audit.json()) >= 1

    # Create an order and verify list_event_orders works, then delete event & tenant
    item_id = item_res.json()["id"]
    ord_res = await reg.post(
        f"/api/v1/registration/events/{event_id}/orders",
        headers={"Idempotency-Key": "sa-test-ord-1"},
        json={
            "full_name": "Comprador Prueba",
            "dni": "44556677",
            "email": "comprador@example.com",
            "payment_method": "YAPE",
            "items": [{"item_id": item_id, "quantity": 1}],
        },
    )
    assert ord_res.status_code == 201, ord_res.text

    orders_list = await reg.get(f"/api/v1/registration/events/{event_id}/orders", headers=_bearer(imp_token))
    assert orders_list.status_code == 200, orders_list.text
    assert len(orders_list.json()) == 1
    assert orders_list.json()[0]["dni_last4"] == "****6677"
    assert orders_list.json()[0]["full_name"] == "Comprador Prueba"

    del_ev = await reg.delete(f"/api/v1/registration/superadmin/events/{event_id}", headers=_bearer(sa_token))
    assert del_ev.status_code == 200, del_ev.text
    assert del_ev.json()["deleted"] == event_id

    sa_reg_after = await reg.get("/api/v1/registration/superadmin/overview", headers=_bearer(sa_token))
    assert not any(e["id"] == event_id for e in sa_reg_after.json()["events"])

    del_ten = await auth.delete(f"/api/v1/auth/superadmin/tenants/{tenant_id}", headers=_bearer(sa_token))
    assert del_ten.status_code == 200, del_ten.text
    assert del_ten.json()["deleted"] == tenant_id

    sa_tenants_after = await auth.get("/api/v1/auth/superadmin/tenants", headers=_bearer(sa_token))
    assert not any(t["id"] == tenant_id for t in sa_tenants_after.json())


@pytest.mark.asyncio
async def test_device_limit_24h_session_and_ip_login_monitor(saas_cluster):
    auth = saas_cluster["auth"]

    # 1. Register tenant + admin
    reg_res = await auth.post(
        "/api/v1/auth/tenants/register",
        json={
            "company_name": "Device Guard Org",
            "company_slug": "device-guard-org",
            "admin_email": "admin@deviceguard.pe",
            "admin_full_name": "Admin Guard",
            "admin_password": "StrongPassword123!",
        },
    )
    assert reg_res.status_code == 201, reg_res.text
    admin_token = reg_res.json()["tokens"]["access_token"]

    # 2. Create a VALIDATOR user
    val_res = await auth.post(
        "/api/v1/auth/users",
        headers=_bearer(admin_token),
        json={
            "email": "validador@deviceguard.pe",
            "full_name": "Validador Puerta",
            "password": "ValPassword123!",
            "role": "VALIDATOR",
            "require_email_confirmation": False,
        },
    )
    assert val_res.status_code == 201, val_res.text

    # 3. Log in from 3 distinct devices with different IPs
    val_tokens = {}
    for idx in (1, 2, 3):
        r = await auth.post(
            "/api/v1/auth/login",
            headers={"X-Forwarded-For": f"200.10.20.{idx}"},
            json={
                "tenant_slug": "device-guard-org",
                "email": "validador@deviceguard.pe",
                "password": "ValPassword123!",
                "device_id": f"dev-{idx}",
            },
        )
        assert r.status_code == 200, r.text
        val_tokens[f"dev-{idx}"] = r.json()

    # 4. Re-login on dev-1 should rotate cleanly without exceeding limit
    r_same = await auth.post(
        "/api/v1/auth/login",
        headers={"X-Forwarded-For": "200.10.20.1"},
        json={
            "tenant_slug": "device-guard-org",
            "email": "validador@deviceguard.pe",
            "password": "ValPassword123!",
            "device_id": "dev-1",
        },
    )
    assert r_same.status_code == 200, r_same.text
    val_tokens["dev-1"] = r_same.json()

    # Validator can list its own tenant's events for the scanner dropdown
    reg = saas_cluster["reg"]
    val_events_res = await reg.get("/api/v1/registration/events", headers=_bearer(val_tokens["dev-1"]["access_token"]))
    assert val_events_res.status_code == 200, val_events_res.text

    # 5. 4th device is blocked with 403
    r4 = await auth.post(
        "/api/v1/auth/login",
        headers={"X-Forwarded-For": "200.10.20.4"},
        json={
            "tenant_slug": "device-guard-org",
            "email": "validador@deviceguard.pe",
            "password": "ValPassword123!",
            "device_id": "dev-4",
        },
    )
    assert r4.status_code == 403, r4.text

    # 6. Check login-monitor before & after refresh (24h expires_at preserved)
    mon_before = await auth.get("/api/v1/auth/login-monitor", headers=_bearer(admin_token))
    assert mon_before.status_code == 200, mon_before.text
    data_before = mon_before.json()
    dev2_before = next(s for s in data_before["active_sessions"] if s["device_id"] == "dev-2")
    assert dev2_before["ip_address"] == "200.10.20.2"
    assert any(
        lg["status"] == "BLOCKED_DEVICE_LIMIT" and lg["ip_address"] == "200.10.20.4"
        for lg in data_before["recent_logins"]
    )

    ref_res = await auth.post(
        "/api/v1/auth/refresh",
        headers={"X-Forwarded-For": "200.10.20.22"},
        json={"refresh_token": val_tokens["dev-2"]["refresh_token"], "device_id": "dev-2"},
    )
    assert ref_res.status_code == 200, ref_res.text

    mon_after = await auth.get("/api/v1/auth/login-monitor", headers=_bearer(admin_token))
    assert mon_after.status_code == 200
    dev2_after = next(s for s in mon_after.json()["active_sessions"] if s["device_id"] == "dev-2")
    assert dev2_after["ip_address"] == "200.10.20.22"
    assert dev2_after["expires_at"] == dev2_before["expires_at"]

    # 7. Admin disconnects dev-3 remotely -> dev-4 can now log in
    dev3_sess = next(s for s in mon_after.json()["active_sessions"] if s["device_id"] == "dev-3")
    del_sess = await auth.delete(
        f"/api/v1/auth/sessions/{dev3_sess['id']}",
        headers=_bearer(admin_token),
    )
    assert del_sess.status_code == 200, del_sess.text

    r4_ok = await auth.post(
        "/api/v1/auth/login",
        headers={"X-Forwarded-For": "200.10.20.4"},
        json={
            "tenant_slug": "device-guard-org",
            "email": "validador@deviceguard.pe",
            "password": "ValPassword123!",
            "device_id": "dev-4",
        },
    )
    assert r4_ok.status_code == 200, r4_ok.text
    dev4_refresh = r4_ok.json()["refresh_token"]

    # 8. ADMIN is exempt from the 3-device limit
    for idx in (1, 2, 3, 4):
        ra = await auth.post(
            "/api/v1/auth/login",
            headers={"X-Forwarded-For": f"190.5.5.{idx}"},
            json={
                "tenant_slug": "device-guard-org",
                "email": "admin@deviceguard.pe",
                "password": "StrongPassword123!",
                "device_id": f"adm-{idx}",
            },
        )
        assert ra.status_code == 200, ra.text

    # 9. Logout revokes refresh token immediately
    lo = await auth.post("/api/v1/auth/logout", json={"refresh_token": dev4_refresh, "device_id": "dev-4"})
    assert lo.status_code == 200
    ref_revoked = await auth.post("/api/v1/auth/refresh", json={"refresh_token": dev4_refresh, "device_id": "dev-4"})
    assert ref_revoked.status_code == 401


