"""Tests for order editing/deletion, accreditation links, and branded email ticketing."""

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from httpx import ASGITransport, AsyncClient

from services.accreditation_service.app import create_accreditation_app
from services.accreditation_service.config import AccreditationSettings
from services.registration_service.app import create_registration_app
from services.registration_service.config import RegistrationSettings
from shared_kernel.crypto import PIIEncryptor, ensure_ed25519_keypair, issue_jwt, mask_dni
from shared_kernel.email_service import (
    generate_qr_with_logo,
    render_ticket_email_html,
    send_email_async,
)
from shared_kernel.security import Role


@pytest.fixture
def keys_dir(tmp_path: Path) -> Path:
    kdir = tmp_path / "keys"
    kdir.mkdir()
    ensure_ed25519_keypair(kdir, "jwt")
    ensure_ed25519_keypair(kdir, "qr")
    return kdir


@pytest.mark.asyncio
async def test_email_service_rendering(tmp_path: Path):
    """Test generating styled QR code with center badge and rendering email HTML."""
    qr_bytes = generate_qr_with_logo("eventpass_test_qr_token_9988", brand_color="#06b6d4")
    assert len(qr_bytes) > 500
    assert qr_bytes.startswith(b"\x89PNG")

    html = render_ticket_email_html(
        event_name="Expo Tech 2026",
        buyer_name="Carlos Gomez",
        dni_last4="7890",
        order_id="ord-abc-123",
        items_summary="1x VIP, 1x MEET & GREET",
        total_soles="250.00",
        venue="Jockey Plaza",
        venue_address="Av. Javier Prado Este 4200",
        starts_at_str="15/12/2026 18:00",
        brand_color="#06b6d4",
    )
    assert "Expo Tech 2026" in html
    assert "Carlos Gomez" in html
    assert "cid:ticket_qr" in html
    assert "250.00" in html

    settings = RegistrationSettings(data_dir=tmp_path / "data", smtp_host="")
    res = await send_email_async(
        settings,
        to_email="comprador@ejemplo.com",
        subject="Tus Entradas",
        html_body=html,
        qr_png_bytes=qr_bytes,
    )
    assert res["status"] == "simulated"
    assert res["recipient"] == "comprador@ejemplo.com"


@pytest.mark.asyncio
async def test_accreditation_company_links_and_lifecycle(tmp_path: Path, keys_dir: Path):
    """Test creating accredited company, viewing decrypted links, regenerating links, and deletion."""
    settings = AccreditationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path}/accred.db",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
    )
    app = create_accreditation_app(settings)
    priv_jwt, _ = ensure_ed25519_keypair(keys_dir, "jwt")
    token, _ = issue_jwt(
        priv_jwt,
        subject="admin-1",
        tenant_id="tenant-accred",
        role="ADMIN",
        ttl_minutes=60,
    )
    headers = {"Authorization": f"Bearer {token}"}

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Create accredited company
            create_res = await client.post(
                "/api/v1/accreditation/companies",
                json={
                    "event_id": "event-1",
                    "company_name": "Sponsor Tech SAC",
                    "contact_email": "sponsor@tech.pe",
                    "custom_quota": 8,
                },
                headers=headers,
            )
            assert create_res.status_code == 201
            data = create_res.json()
            assert data["company_name"] == "Sponsor Tech SAC"
            assert data["staff_quota"] == 8
            assert data["invite_token"] is not None
            assert "/acreditacion?token=" in data["invite_url"]
            cid = data["company_id"]
            old_token = data["invite_token"]

            # 2. List companies and verify link is visible and decryptable
            list_res = await client.get("/api/v1/accreditation/companies", headers=headers)
            assert list_res.status_code == 200
            companies = list_res.json()
            assert len(companies) == 1
            assert companies[0]["invite_token"] == old_token
            assert companies[0]["invite_url"] == f"/acreditacion?token={old_token}"

            # 3. Regenerate invite link
            regen_res = await client.post(
                f"/api/v1/accreditation/companies/{cid}/regenerate-link",
                headers=headers,
            )
            assert regen_res.status_code == 200
            new_data = regen_res.json()
            assert new_data["invite_token"] is not None
            assert new_data["invite_token"] != old_token

            # 4. Delete accredited company
            del_res = await client.delete(
                f"/api/v1/accreditation/companies/{cid}",
                headers=headers,
            )
            assert del_res.status_code == 200
            assert del_res.json()["status"] == "deleted"

            # 5. Verify list is empty
            list_res2 = await client.get("/api/v1/accreditation/companies", headers=headers)
            assert len(list_res2.json()) == 0


@pytest.mark.asyncio
async def test_order_edit_delete_and_email(tmp_path: Path, keys_dir: Path):
    """Test editing an order, sending tickets email, and deleting order with inventory restoration."""
    accred_settings = AccreditationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path}/accred.db",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
    )
    accred_app = create_accreditation_app(accred_settings)

    def accred_factory():
        return AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test")

    reg_settings = RegistrationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path}/reg.db",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
    )
    reg_app = create_registration_app(reg_settings, accreditation_client_factory=accred_factory)

    priv_jwt, _ = ensure_ed25519_keypair(keys_dir, "jwt")
    token, _ = issue_jwt(
        priv_jwt,
        subject="admin-1",
        tenant_id="tenant-orders",
        role="ADMIN",
        ttl_minutes=60,
    )
    headers = {"Authorization": f"Bearer {token}"}

    async with accred_app.router.lifespan_context(accred_app):
        async with reg_app.router.lifespan_context(reg_app):
            async with AsyncClient(transport=ASGITransport(app=reg_app), base_url="http://test") as client:
                # 1. Create Event
                now = datetime.now(timezone.utc)
                ev_res = await client.post(
                    "/api/v1/registration/events",
                    json={
                        "name": "Festival de Verano 2026",
                        "slug": "festival-verano",
                        "starts_at": (now + timedelta(days=5)).isoformat(),
                        "ends_at": (now + timedelta(days=6)).isoformat(),
                        "max_purchases_per_dni": 5,
                    },
                    headers=headers,
                )
                assert ev_res.status_code == 201
                event_id = ev_res.json()["id"]

                # 2. Create Catalog Item
                item_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/items",
                    json={
                        "code": "GEN",
                        "name": "Entrada General",
                        "item_type": "ENTRY",
                        "price_cents": 5000,
                        "stock_total": 20,
                    },
                    headers=headers,
                )
                assert item_res.status_code == 201
                item_id = item_res.json()["id"]

                # 3. Create Order
                order_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/orders",
                    json={
                        "dni": "44556677",
                        "full_name": "Pedro Castillo",
                        "email": "pedro@test.pe",
                        "items": [{"item_id": item_id, "quantity": 2}],
                    },
                    headers={"idempotency-key": "idemp-test-order-1"},
                )
                assert order_res.status_code == 201, order_res.text
                order_id = order_res.json()["order_id"]
                assert order_res.json()["status"] == "PENDING"

                # Check stock reserved = 2
                items_check = await client.get(f"/api/v1/registration/events/{event_id}/items")
                assert items_check.json()[0]["stock_reserved"] == 2
                assert items_check.json()[0]["stock_sold"] == 0

                # 4. Edit Order (Update Buyer details & set status to PAID)
                edit_res = await client.patch(
                    f"/api/v1/registration/orders/{order_id}",
                    json={
                        "full_name": "Pedro Actualizado",
                        "email": "pedro.nuevo@test.pe",
                        "status": "PAID",
                        "payment_method": "YAPE",
                    },
                    headers=headers,
                )
                assert edit_res.status_code == 200
                assert edit_res.json()["status"] == "ok"
                assert edit_res.json()["order_status"] == "PAID"

                # Check stock transferred to sold
                items_check2 = await client.get(f"/api/v1/registration/events/{event_id}/items")
                assert items_check2.json()[0]["stock_reserved"] == 0
                assert items_check2.json()[0]["stock_sold"] == 2

                # Verify updated name and email in list
                orders_list = await client.get(f"/api/v1/registration/events/{event_id}/orders", headers=headers)
                assert orders_list.status_code == 200
                orders_data = orders_list.json()
                assert len(orders_data) == 1
                assert orders_data[0]["full_name"] == "Pedro Actualizado"
                assert orders_data[0]["email"] == "pedro.nuevo@test.pe"
                assert orders_data[0]["payment_method"] == "YAPE"
                assert orders_data[0]["status"] == "PAID"

                # 5. Send order ticket email with branded QR
                email_res = await client.post(
                    f"/api/v1/registration/orders/{order_id}/send-email",
                    headers=headers,
                )
                assert email_res.status_code == 200
                assert email_res.json()["status"] == "ok"
                assert email_res.json()["recipient"] == "pedro.nuevo@test.pe"

                # 6. Delete order permanently and verify stock is restored and DNI freed
                del_res = await client.delete(f"/api/v1/registration/orders/{order_id}", headers=headers)
                assert del_res.status_code == 200
                assert del_res.json()["status"] == "deleted"

                # Stock sold must be restored to 0
                items_check3 = await client.get(f"/api/v1/registration/events/{event_id}/items")
                assert items_check3.json()[0]["stock_sold"] == 0
                assert items_check3.json()[0]["stock_reserved"] == 0

                # Orders list must now be empty
                orders_list2 = await client.get(f"/api/v1/registration/events/{event_id}/orders", headers=headers)
                assert len(orders_list2.json()) == 0

                # Now test that the same DNI can buy again (since previous order was deleted during tests)
                reorder_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/orders",
                    json={
                        "dni": "44556677",
                        "full_name": "Pedro Test Nuevamente",
                        "email": "pedro@test.pe",
                        "items": [{"item_id": item_id, "quantity": 1}],
                    },
                    headers={"idempotency-key": "idemp-test-order-2"},
                )
                assert reorder_res.status_code == 201
                assert reorder_res.json()["status"] == "PENDING"


@pytest.mark.asyncio
async def test_smtp_config_lifecycle(tmp_path: Path, keys_dir: Path):
    """Test retrieving, updating and testing tenant SMTP settings."""
    reg_settings = RegistrationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path}/reg_smtp.db",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
    )
    reg_app = create_registration_app(reg_settings)
    priv_jwt, _ = ensure_ed25519_keypair(keys_dir, "jwt")
    token, _ = issue_jwt(
        priv_jwt,
        subject="admin-smtp",
        tenant_id="tenant-smtp-1",
        role="ADMIN",
        ttl_minutes=60,
    )
    headers = {"Authorization": f"Bearer {token}"}

    async with reg_app.router.lifespan_context(reg_app):
        async with AsyncClient(transport=ASGITransport(app=reg_app), base_url="http://test") as client:
            # 1. Default config
            get_res = await client.get("/api/v1/registration/email-config", headers=headers)
            assert get_res.status_code == 200
            data = get_res.json()
            assert data["tenant_id"] == "tenant-smtp-1"
            assert data["has_password"] is False

            # 2. Update config
            put_res = await client.put(
                "/api/v1/registration/email-config",
                json={
                    "smtp_enabled": True,
                    "smtp_host": "smtp.mailgun.org",
                    "smtp_port": 587,
                    "smtp_user": "postmaster@eventpass.pe",
                    "smtp_password": "super-secret-password-123",
                    "smtp_from_email": "tickets@eventpass.pe",
                    "smtp_from_name": "EventPass Notificaciones",
                    "smtp_use_tls": True,
                    "smtp_use_ssl": False,
                },
                headers=headers,
            )
            assert put_res.status_code == 200
            updated = put_res.json()
            assert updated["smtp_host"] == "smtp.mailgun.org"
            assert updated["has_password"] is True
            assert updated["smtp_from_name"] == "EventPass Notificaciones"

            # 3. Test email dispatch (falls back gracefully to simulation if host unreachable)
            test_res = await client.post(
                "/api/v1/registration/email-config/test",
                json={"recipient_email": "destinatario@test.pe"},
                headers=headers,
            )
            assert test_res.status_code == 200
            res_data = test_res.json()
            assert "recipient" in res_data
            assert res_data["recipient"] == "destinatario@test.pe"


@pytest.mark.asyncio
async def test_promoters_and_courtesy_codes_validity_and_lifecycle(tmp_path: Path, keys_dir: Path):
    """Test promoters CRUD, code batches with day/time validity, and expiration checks."""
    accred_settings = AccreditationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path}/accred2.db",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
    )
    accred_app = create_accreditation_app(accred_settings)

    def accred_factory():
        return AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test")

    reg_settings = RegistrationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path}/reg2.db",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
    )
    reg_app = create_registration_app(reg_settings, accreditation_client_factory=accred_factory)

    priv_jwt, _ = ensure_ed25519_keypair(keys_dir, "jwt")
    token, _ = issue_jwt(
        priv_jwt,
        subject="admin-prom",
        tenant_id="tenant-prom",
        role="ADMIN",
        ttl_minutes=60,
    )
    headers = {"Authorization": f"Bearer {token}"}

    async with accred_app.router.lifespan_context(accred_app):
        async with reg_app.router.lifespan_context(reg_app):
            async with AsyncClient(transport=ASGITransport(app=reg_app), base_url="http://test") as client:
                now = datetime.now(timezone.utc)
                ev_res = await client.post(
                    "/api/v1/registration/events",
                    json={
                        "name": "Concierto Rock 2026",
                        "slug": "concierto-rock",
                        "starts_at": (now + timedelta(days=2)).isoformat(),
                        "ends_at": (now + timedelta(days=3)).isoformat(),
                    },
                    headers=headers,
                )
                assert ev_res.status_code == 201
                event_id = ev_res.json()["id"]

                item_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/items",
                    json={
                        "code": "VIP",
                        "name": "Zona VIP Rock",
                        "item_type": "ENTRY",
                        "price_cents": 12000,
                        "stock_total": 50,
                    },
                    headers=headers,
                )
                assert item_res.status_code == 201
                item_id = item_res.json()["id"]

                # 1. Create promoter
                prom_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/promoters",
                    json={
                        "name": "Agencia RockFest",
                        "code_prefix": "ROCK",
                        "email": "rrpp@rockfest.pe",
                    },
                    headers=headers,
                )
                assert prom_res.status_code == 201
                promoter_id = prom_res.json()["id"]

                # 2. Update promoter
                patch_res = await client.patch(
                    f"/api/v1/registration/promoters/{promoter_id}",
                    json={
                        "name": "Agencia RockFest Oficial",
                        "code_prefix": "ROCKVIP",
                        "email": "contacto@rockfest.pe",
                    },
                    headers=headers,
                )
                assert patch_res.status_code == 200
                assert patch_res.json()["name"] == "Agencia RockFest Oficial"
                assert patch_res.json()["code_prefix"] == "ROCKVIP"

                # 3. Generate courtesy codes with validity day and 48-hour expiration
                batch_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/codes/batch",
                    json={
                        "catalog_item_id": item_id,
                        "promoter_id": promoter_id,
                        "quantity": 3,
                        "valid_day": "Día 1 - Apertura",
                        "validity_hours": 48,
                    },
                    headers=headers,
                )
                assert batch_res.status_code == 201
                codes = batch_res.json()
                assert len(codes) == 3
                assert codes[0]["valid_day"] == "Día 1 - Apertura"
                assert codes[0]["expires_at"] is not None
                assert codes[0]["item_name"] == "Zona VIP Rock"
                assert codes[0]["promoter_name"] == "Agencia RockFest Oficial"

                # 4. List codes
                list_codes = await client.get(f"/api/v1/registration/events/{event_id}/codes", headers=headers)
                assert list_codes.status_code == 200
                assert len(list_codes.json()) == 3

                # 5. Update code valid day
                code_to_update = codes[0]["id"]
                upd_code = await client.patch(
                    f"/api/v1/registration/codes/{code_to_update}",
                    json={"valid_day": "Pase Completo"},
                    headers=headers,
                )
                assert upd_code.status_code == 200
                assert upd_code.json()["valid_day"] == "Pase Completo"

                # 6. Delete unredeemed code
                code_to_del = codes[1]["id"]
                del_code = await client.delete(f"/api/v1/registration/codes/{code_to_del}", headers=headers)
                assert del_code.status_code == 200
                assert del_code.json()["status"] == "deleted"

                # 7. Create already-expired code to verify expiration check during redemption
                exp_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/codes/batch",
                    json={
                        "catalog_item_id": item_id,
                        "promoter_id": promoter_id,
                        "quantity": 1,
                        "valid_day": "Día 1",
                        "expires_at": (now - timedelta(hours=2)).isoformat(),
                    },
                    headers=headers,
                )
                assert exp_res.status_code == 201
                expired_code = exp_res.json()[0]["code"]

                redeem_fail = await client.post(
                    "/api/v1/registration/public/redeem-code",
                    json={
                        "event_id": event_id,
                        "code": expired_code,
                        "dni": "77889900",
                        "full_name": "Juan Expirado",
                        "email": "juan@test.pe",
                    },
                )
                assert redeem_fail.status_code == 409
                assert "expirado" in redeem_fail.json()["detail"].lower()

                # 8. Delete promoter
                del_prom = await client.delete(f"/api/v1/registration/promoters/{promoter_id}", headers=headers)
                assert del_prom.status_code == 200
                assert del_prom.json()["status"] == "deleted"


@pytest.mark.asyncio
async def test_physical_thermal_ticket_batches(tmp_path: Path, keys_dir: Path):
    """Test generating physical thermal ticket batches with sequential numbering and scannable QRs."""
    accred_settings = AccreditationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path}/accred3.db",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
    )
    accred_app = create_accreditation_app(accred_settings)

    def accred_factory():
        return AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test")

    reg_settings = RegistrationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path}/reg3.db",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
    )
    reg_app = create_registration_app(reg_settings, accreditation_client_factory=accred_factory)

    priv_jwt, _ = ensure_ed25519_keypair(keys_dir, "jwt")
    token, _ = issue_jwt(
        priv_jwt,
        subject="admin-thermal",
        tenant_id="tenant-thermal",
        role="ADMIN",
        ttl_minutes=60,
    )
    headers = {"Authorization": f"Bearer {token}"}

    async with accred_app.router.lifespan_context(accred_app):
        async with reg_app.router.lifespan_context(reg_app):
            async with AsyncClient(transport=ASGITransport(app=reg_app), base_url="http://test") as client:
                now = datetime.now(timezone.utc)
                ev_res = await client.post(
                    "/api/v1/registration/events",
                    json={
                        "name": "Feria Gastronómica Lima 2026",
                        "slug": "feria-gastro",
                        "starts_at": (now + timedelta(days=1)).isoformat(),
                        "ends_at": (now + timedelta(days=2)).isoformat(),
                        "venue": "Costa Verde, San Miguel",
                    },
                    headers=headers,
                )
                assert ev_res.status_code == 201
                event_id = ev_res.json()["id"]

                item_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/items",
                    json={
                        "code": "GASTRO",
                        "name": "Pase General Gastronomía",
                        "item_type": "ENTRY",
                        "price_cents": 3500,
                        "stock_total": 100,
                    },
                    headers=headers,
                )
                assert item_res.status_code == 201
                item_id = item_res.json()["id"]

                # 1. Create physical ticket batch (5 units, 80mm roll, sequential prefix GASTRO)
                batch_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/physical-tickets/batches",
                    json={
                        "catalog_item_id": item_id,
                        "batch_name": "Boletería Puerta Principal",
                        "quantity": 5,
                        "prefix": "GAST",
                        "start_sequence": 1,
                        "paper_width": "80mm",
                    },
                    headers=headers,
                )
                assert batch_res.status_code == 201
                batch_data = batch_res.json()
                batch_id = batch_data["id"]
                assert batch_data["quantity"] == 5
                assert batch_data["start_sequence"] == 1
                assert batch_data["end_sequence"] == 5

                # Verify stock reserved (not marked sold until redeemed at door)
                items_res = await client.get(f"/api/v1/registration/events/{event_id}/items")
                assert items_res.json()[0]["stock_sold"] == 0
                assert items_res.json()[0]["stock_reserved"] == 5

                # Dashboard metrics must NOT count unredeemed physical tickets as paid revenue
                metrics_res = await client.get(f"/api/v1/registration/events/{event_id}/metrics", headers=headers)
                assert metrics_res.status_code == 200
                m_data = metrics_res.json()
                assert m_data["total_revenue_cents"] == 0
                assert m_data["physical_reconciliation"]["issued_count"] == 5
                assert m_data["physical_reconciliation"]["redeemed_count"] == 0

                # 2. List physical ticket batches
                list_res = await client.get(
                    f"/api/v1/registration/events/{event_id}/physical-tickets/batches",
                    headers=headers,
                )
                assert list_res.status_code == 200
                assert len(list_res.json()) == 1

                # 3. Retrieve batch detail with serialized tickets and valid QRs
                detail_res = await client.get(
                    f"/api/v1/registration/physical-tickets/batches/{batch_id}",
                    headers=headers,
                )
                assert detail_res.status_code == 200
                detail = detail_res.json()
                assert detail["event_name"] == "Feria Gastronómica Lima 2026"
                assert len(detail["tickets"]) == 5
                first_ticket = detail["tickets"][0]
                assert first_ticket["ticket_number"] == "GAST-0001"
                assert first_ticket["qr_token"] != ""
                assert first_ticket["credential_id"] != ""
                assert first_ticket["security_code"].startswith("TK-")
                assert first_ticket["short_code"].startswith("TK-")
                sec_code = first_ticket["security_code"]
                last_ticket = detail["tickets"][4]
                assert last_ticket["ticket_number"] == "GAST-0005"
                assert last_ticket["security_code"].startswith("TK-")

                # 3.1 Validate the physical ticket at the gate using the random secure short code (Code 128 / Compact QR / Manual)
                async with AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test") as accred_client:
                    lookup_res = await accred_client.post(
                        "/api/v1/accreditation/lookup-credential",
                        json={
                            "code": sec_code,
                            "event_id": event_id,
                            "gate_id": "PUERTA_PRINCIPAL",
                        },
                        headers=headers,
                    )
                    assert lookup_res.status_code == 200, lookup_res.text
                    assert lookup_res.json()["short_code"] == sec_code

                    checkin_res = await accred_client.post(
                        "/api/v1/accreditation/check-in",
                        json={
                            "code": sec_code,
                            "entitlement_code": "ENTRY",
                            "gate_id": "PUERTA_PRINCIPAL",
                        },
                        headers=headers,
                    )
                    assert checkin_res.status_code == 200, checkin_res.text
                    assert checkin_res.json()["outcome"] == "GRANTED"

                    # Double check-in must be rejected with 409
                    dup_res = await accred_client.post(
                        "/api/v1/accreditation/check-in",
                        json={
                            "code": sec_code,
                            "entitlement_code": "ENTRY",
                            "gate_id": "PUERTA_PRINCIPAL",
                        },
                        headers=headers,
                    )
                    assert dup_res.status_code == 409

                # 4. Delete batch and verify stock is restored
                del_res = await client.delete(
                    f"/api/v1/registration/physical-tickets/batches/{batch_id}",
                    headers=headers,
                )
                assert del_res.status_code == 200
                assert del_res.json()["status"] == "deleted"

                # Check stock returned
                items_restored = await client.get(f"/api/v1/registration/events/{event_id}/items")
                assert items_restored.json()[0]["stock_sold"] == 0
                assert items_restored.json()[0]["stock_reserved"] == 0

                # 5. Backward Compatibility: issue a ticket with ONLY {"GNRALSAB": 1} (legacy format)
                # and verify that validating with entitlement_code="ENTRY" succeeds seamlessly!
                async with AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test") as accred_client:
                    legacy_issue = await accred_client.post(
                        "/internal/accreditation/credentials/issue",
                        json={
                            "tenant_id": "tenant-thermal",
                            "event_id": event_id,
                            "order_id": None,
                            "holder_type": "PARTICIPANT",
                            "holder_ref_id": "legacy-ref-001",
                            "display_name": "Entrada Legacy GNRALSAB",
                            "dni_last4": "1234",
                            "entitlements": {"GNRALSAB": 1},
                            "expires_at": (now + timedelta(days=2)).isoformat(),
                        },
                        headers={"X-Internal-Service-Token": accred_settings.internal_service_token},
                    )
                    assert legacy_issue.status_code == 201
                    legacy_qr = legacy_issue.json()["qr_token"]

                    # Scanning this legacy ticket at PUERTA_PRINCIPAL checking 'ENTRY' must SUCCEED!
                    legacy_checkin = await accred_client.post(
                        "/api/v1/accreditation/check-in",
                        json={
                            "qr_token": legacy_qr,
                            "entitlement_code": "ENTRY",
                            "gate_id": "PUERTA_PRINCIPAL",
                        },
                        headers=headers,
                    )
                    assert legacy_checkin.status_code == 200, legacy_checkin.text
                    assert legacy_checkin.json()["outcome"] == "GRANTED"

                # 6. Centralized Tickets Monitor & Two-Step Short Code Validation:
                # Create a physical ticket batch so tickets exist in the active event
                new_batch_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/physical-tickets/batches",
                    json={
                        "catalog_item_id": item_id,
                        "batch_name": "Lote Monitor Taquilla",
                        "quantity": 3,
                        "prefix": "MON",
                        "start_sequence": 1,
                        "paper_width": "80mm",
                    },
                    headers=headers,
                )
                assert new_batch_res.status_code == 201

                monitor_res = await client.get(
                    f"/api/v1/registration/events/{event_id}/tickets-monitor",
                    headers=headers,
                )
                assert monitor_res.status_code == 200, monitor_res.text
                monitor_data = monitor_res.json()
                assert "summary" in monitor_data
                assert "tickets" in monitor_data
                assert monitor_data["summary"]["total_tickets"] == 3
                assert monitor_data["summary"]["by_channel"]["TAQUILLA_FISICA"]["total"] == 3

                # Issue a new ticket with short code
                async with AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test") as accred_client:
                    short_issue = await accred_client.post(
                        "/internal/accreditation/credentials/issue",
                        json={
                            "tenant_id": "tenant-thermal",
                            "event_id": event_id,
                            "order_id": None,
                            "holder_type": "PARTICIPANT",
                            "holder_ref_id": "short-ref-001",
                            "display_name": "Juan Perez",
                            "dni_last4": "5678",
                            "short_code": "EP-9F4K-2B",
                            "entitlements": {"ENTRY": 1},
                            "expires_at": (now + timedelta(days=2)).isoformat(),
                        },
                        headers={"X-Internal-Service-Token": accred_settings.internal_service_token},
                    )
                    assert short_issue.status_code == 201
                    assert short_issue.json()["short_code"] == "EP-9F4K-2B"

                    # Two-step: Step 1 Pre-validation lookup with short code
                    lookup_res = await accred_client.post(
                        "/api/v1/accreditation/lookup-credential",
                        json={"code": "EP-9F4K-2B", "event_id": event_id},
                        headers=headers,
                    )
                    assert lookup_res.status_code == 200, lookup_res.text
                    lookup_data = lookup_res.json()
                    assert lookup_data["found"] is True
                    assert lookup_data["display_name"] == "Juan Perez"
                    assert lookup_data["can_redeem"] is True
                    assert lookup_data["is_already_redeemed"] is False

                    # Two-step: Step 2 Operator confirms check-in via short code
                    checkin_short = await accred_client.post(
                        "/api/v1/accreditation/check-in",
                        json={
                            "code": "EP-9F4K-2B",
                            "entitlement_code": "ENTRY",
                            "gate_id": "PUERTA_SUR",
                        },
                        headers=headers,
                    )
                    assert checkin_short.status_code == 200, checkin_short.text
                    assert checkin_short.json()["outcome"] == "GRANTED"
                    assert checkin_short.json()["short_code"] == "EP-9F4K-2B"

                    # Subsequent lookup shows is_already_redeemed is True / cannot redeem again
                    lookup_again = await accred_client.post(
                        "/api/v1/accreditation/lookup-credential",
                        json={"code": "EP-9F4K-2B", "event_id": event_id},
                        headers=headers,
                    )
                    assert lookup_again.status_code == 200
                    assert lookup_again.json()["can_redeem"] is False

                # 7. Peruvian DNI & Barcode Scanner Lookup with Authorized Day (dia_valido)
                pii_crypto = PIIEncryptor(accred_settings.pii_master_key_b64, accred_settings.dni_blind_index_pepper)
                async with AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test") as accred_client:
                    dni_sample = "74123456"
                    dni_idx = pii_crypto.blind_index_dni("tenant-thermal", event_id, dni_sample)
                    dni_issue = await accred_client.post(
                        "/internal/accreditation/credentials/issue",
                        json={
                            "tenant_id": "tenant-thermal",
                            "event_id": event_id,
                            "order_id": None,
                            "holder_type": "STAFF",
                            "holder_ref_id": "staff-dni-001",
                            "display_name": "Carlos Mendoza",
                            "company_label": "Stand Oficial ComicCon",
                            "dni_last4": "3456",
                            "dni_blind_index": dni_idx,
                            "valid_day_scope": "Sábado",
                            "short_code": "STF-7412",
                            "entitlements": {"ENTRY": 1, "STAFF_ACCESS": 1},
                            "expires_at": (now + timedelta(days=2)).isoformat(),
                        },
                        headers={"X-Internal-Service-Token": accred_settings.internal_service_token},
                    )
                    assert dni_issue.status_code == 201

                    # 7.1 Pre-validation lookup passing raw 8-digit DNI
                    dni_lookup = await accred_client.post(
                        "/api/v1/accreditation/lookup-credential",
                        json={"code": dni_sample, "event_id": event_id},
                        headers=headers,
                    )
                    assert dni_lookup.status_code == 200, dni_lookup.text
                    dni_data = dni_lookup.json()
                    assert dni_data["found"] is True
                    assert dni_data["display_name"] == "Carlos Mendoza"
                    assert dni_data["company_label"] == "Stand Oficial ComicCon"
                    assert dni_data["valid_day_scope"] == "Sábado"
                    assert dni_data["can_redeem"] is True

                    # 7.2 Pre-validation lookup passing raw 2D barcode payload (e.g. scanner text containing DNI)
                    scanner_payload = f"PE|DNI|{dni_sample}|MENDOZA|CARLOS"
                    barcode_lookup = await accred_client.post(
                        "/api/v1/accreditation/lookup-credential",
                        json={"code": scanner_payload, "event_id": event_id},
                        headers=headers,
                    )
                    assert barcode_lookup.status_code == 200, barcode_lookup.text
                    assert barcode_lookup.json()["valid_day_scope"] == "Sábado"

                    # 7.3 Door admission check-in via DNI
                    dni_checkin = await accred_client.post(
                        "/api/v1/accreditation/check-in",
                        json={
                            "code": dni_sample,
                            "event_id": event_id,
                            "entitlement_code": "ENTRY",
                            "gate_id": "PUERTA_STAFF",
                        },
                        headers=headers,
                    )
                    assert dni_checkin.status_code == 200, dni_checkin.text
                    assert dni_checkin.json()["outcome"] == "GRANTED"
                    assert dni_checkin.json()["valid_day_scope"] == "Sábado"

                # 8. Reset event sales & generated participant QRs while preserving event & catalog item
                reset_res = await client.post(
                    f"/api/v1/registration/events/{event_id}/reset-sales",
                    headers=headers,
                )
                assert reset_res.status_code == 200, reset_res.text
                reset_data = reset_res.json()
                assert reset_data["ok"] is True
                assert reset_data["deleted_physical_tickets"] >= 3
                assert reset_data["deleted_credentials"] >= 3

                items_after_reset = await client.get(f"/api/v1/registration/events/{event_id}/items")
                assert items_after_reset.status_code == 200
                assert len(items_after_reset.json()) == 1
                assert items_after_reset.json()[0]["stock_sold"] == 0


@pytest.mark.asyncio
async def test_provider_google_sheets_sync_and_date_validation(tmp_path: Path, keys_dir: Path, monkeypatch):
    """Test Google Sheets CSV parsing, provider sync, strict date check-in, and daily reset."""
    from datetime import date, timedelta
    from services.accreditation_service.app import (
        _parse_provider_sheet_csv,
        _today_iso_in_tz,
        create_accreditation_app,
    )
    from services.accreditation_service.config import AccreditationSettings

    today_iso = _today_iso_in_tz("America/Lima")
    tomorrow_iso = (date.fromisoformat(today_iso) + timedelta(days=1)).isoformat()

    sample_csv = (
        "ACREDITACIÓN DE PRODUCCIÓN,,,,,,,,\n"
        ",,,,,,,MONTAJE,,EVENTO,DESMONTAJE\n"
        f"UBICACIÓN,EMPRESA,RESPONSABLE,NOMBRE,APELLIDO PATERNO,APELLIDO MATERNO,DNI,{today_iso},{tomorrow_iso},2026-12-05,2026-12-07\n"
        "CORPORATIVO,INDRIVE,JUAN JOSE,,,,,\n"
        "CORPORATIVO,INDRIVE (PANTALLAS),JUAN JOSE,LUIS ANGEL,BETANCOURT,CHAVEZ,73443349,X,X,,\n"
        "CORPORATIVO,STANDS PRO,ANA,MARIA,LOPEZ,DIAZ,9907277,,X,,X\n"
    )
    parsed = _parse_provider_sheet_csv(sample_csv)
    assert len(parsed) == 2
    assert parsed[0]["dni"] == "73443349"
    assert parsed[0]["full_name"] == "LUIS ANGEL BETANCOURT CHAVEZ"
    assert parsed[0]["authorized_dates"] == sorted([today_iso, tomorrow_iso])
    assert parsed[0]["authorized_phases"][today_iso] == "MONTAJE"
    assert parsed[1]["dni"] == "09907277"  # 7-digit DNI zero-padded to 8
    assert parsed[1]["authorized_phases"]["2026-12-07"] == "DESMONTAJE"

    accred_settings = AccreditationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'accred_prov.db'}",
        keys_dir=keys_dir,
        internal_service_token="test-internal-token",
    )
    accred_app = create_accreditation_app(accred_settings)
    jwt_priv, _ = ensure_ed25519_keypair(keys_dir, "jwt")
    token, _ = issue_jwt(
        jwt_priv,
        subject="admin-prov-1",
        tenant_id="tenant-prov",
        role="ADMIN",
        ttl_minutes=60,
    )
    headers = {"Authorization": f"Bearer {token}"}
    event_id = "evt-prov-1"

    guests_csv = (
        f",,EVENTO,\n"
        f"INVITADO POR,NOMBRE,APELLIDO PATERNO,DNI,{today_iso}\n"
        f"GERENCIA,Lucia,Mendoza,55443322,X\n"
    )

    class _FakeResp:
        def __init__(self, payload_bytes: bytes):
            self.status_code = 200
            self.content = payload_bytes

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            return False
        async def get(self, url, headers=None):
            if "gid=999888" in url:
                return _FakeResp(guests_csv.encode("utf-8"))
            return _FakeResp(sample_csv.encode("utf-8"))

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)

    async with accred_app.router.lifespan_context(accred_app):
        async with AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test") as client:
            sync_res = await client.post(
                f"/api/v1/accreditation/events/{event_id}/providers/sync",
                json={
                    "sheet_url": "https://docs.google.com/spreadsheets/d/14HHNnqRRdL8LPMIMt34XTLZH0leyf83KxFLxM3LVDOk/edit?gid=1608565486",
                    "timezone_name": "America/Lima",
                    "strict_date_check": True,
                    "allow_reentry_same_day": False,
                },
                headers=headers,
            )
            assert sync_res.status_code == 200, sync_res.text
            assert sync_res.json()["created"] == 2

            # List providers
            list_res = await client.get(
                f"/api/v1/accreditation/events/{event_id}/providers",
                headers=headers,
            )
            assert list_res.status_code == 200
            provs = list_res.json()
            assert len(provs) == 2

            # Provider 1 (73443349) IS authorized today -> lookup can_redeem=True, check-in GRANTED
            lk1 = await client.post(
                "/api/v1/accreditation/lookup-credential",
                json={"code": "73443349", "event_id": event_id},
                headers=headers,
            )
            assert lk1.status_code == 200, lk1.text
            assert lk1.json()["can_redeem"] is True
            assert lk1.json()["holder_type"] == "PROVIDER"

            ck1 = await client.post(
                "/api/v1/accreditation/check-in",
                json={"code": "73443349", "event_id": event_id, "entitlement_code": "ENTRY", "gate_id": "PUERTA_11"},
                headers=headers,
            )
            assert ck1.status_code == 200, ck1.text
            assert ck1.json()["outcome"] == "GRANTED"

            # Second check-in same day must be blocked with 409
            ck1_dup = await client.post(
                "/api/v1/accreditation/check-in",
                json={"code": "73443349", "event_id": event_id, "entitlement_code": "ENTRY", "gate_id": "PUERTA_11"},
                headers=headers,
            )
            assert ck1_dup.status_code == 409

            # Reset today's date -> check-in succeeds again
            rst_res = await client.post(
                f"/api/v1/accreditation/events/{event_id}/providers/reset-date",
                json={"target_date": today_iso},
                headers=headers,
            )
            assert rst_res.status_code == 200
            assert rst_res.json()["reset_count"] == 1

            ck1_after = await client.post(
                "/api/v1/accreditation/check-in",
                json={"code": "73443349", "event_id": event_id, "entitlement_code": "ENTRY", "gate_id": "PUERTA_11"},
                headers=headers,
            )
            assert ck1_after.status_code == 200

            # Provider 2 (09907277) is NOT authorized today -> lookup can_redeem=False, check-in 403
            lk2 = await client.post(
                "/api/v1/accreditation/lookup-credential",
                json={"code": "09907277", "event_id": event_id},
                headers=headers,
            )
            assert lk2.status_code == 200, lk2.text
            assert lk2.json()["can_redeem"] is False
            assert "NO HABILITADO HOY" in lk2.json()["status"]

            ck2 = await client.post(
                "/api/v1/accreditation/check-in",
                json={"code": "09907277", "event_id": event_id, "entitlement_code": "ENTRY", "gate_id": "PUERTA_11"},
                headers=headers,
            )
            assert ck2.status_code == 403

            # Sync second tab (INVITADOS, gid=999888) in the same Google Sheet
            sync_guests = await client.post(
                f"/api/v1/accreditation/events/{event_id}/providers/sync",
                json={
                    "sheet_url": "https://docs.google.com/spreadsheets/d/14HHNnqRRdL8LPMIMt34XTLZH0leyf83KxFLxM3LVDOk/edit?gid=999888#gid=999888",
                    "timezone_name": "America/Lima",
                    "strict_date_check": True,
                    "allow_reentry_same_day": False,
                    "category": "INVITADOS",
                },
                headers=headers,
            )
            assert sync_guests.status_code == 200, sync_guests.text
            assert sync_guests.json()["category"] == "INVITADOS"
            assert sync_guests.json()["created"] == 1
            assert sync_guests.json()["deactivated"] == 0

            # Unified list shows 3 records (2 PROVEEDORES + 1 INVITADOS)
            all_res = await client.get(f"/api/v1/accreditation/events/{event_id}/providers", headers=headers)
            assert all_res.status_code == 200
            all_rows = all_res.json()
            assert len(all_rows) == 3
            assert sum(1 for r in all_rows if r["sheet_category"] == "PROVEEDORES") == 2
            assert sum(1 for r in all_rows if r["sheet_category"] == "INVITADOS") == 1

            # Filtered list ?category=INVITADOS returns only guests
            g_res = await client.get(
                f"/api/v1/accreditation/events/{event_id}/providers?category=INVITADOS",
                headers=headers,
            )
            assert g_res.status_code == 200
            assert len(g_res.json()) == 1
            assert g_res.json()[0]["full_name"] == "Lucia Mendoza"
            assert g_res.json()[0]["sheet_category"] == "INVITADOS"

            # Config preserves both sheet URLs
            cfg_res = await client.get(f"/api/v1/accreditation/events/{event_id}/providers/config", headers=headers)
            assert cfg_res.status_code == 200
            assert cfg_res.json()["gid"] == "1608565486"
            assert cfg_res.json()["guests_gid"] == "999888"


@pytest.mark.asyncio
async def test_multi_provider_email_config_and_delivery(tmp_path: Path, keys_dir: Path, monkeypatch):
    """Test Microsoft 365 (Graph API), Google Workspace (Gmail API), and Custom API (Resend) email modes."""
    from services.registration_service.app import create_registration_app
    from services.registration_service.config import RegistrationSettings
    import httpx

    reg_settings = RegistrationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'reg_email_modes.db'}",
        keys_dir=keys_dir,
        data_dir=tmp_path / "data",
        internal_service_token="test-internal-token",
    )
    reg_app = create_registration_app(reg_settings)
    priv_jwt, _ = ensure_ed25519_keypair(keys_dir, "jwt")
    token, _ = issue_jwt(
        priv_jwt,
        subject="admin-mail",
        tenant_id="tenant-mail",
        role="ADMIN",
        ttl_minutes=60,
    )
    headers = {"Authorization": f"Bearer {token}"}

    called_urls: list[str] = []

    class _FakeResp:
        def __init__(self, status_code=200, payload=None):
            self.status_code = status_code
            self._payload = payload or {"access_token": "tok-123", "id": "msg-1"}
            self.text = "ok"
        def json(self):
            return self._payload

    class _FakeAsyncClient:
        def __init__(self, *a, **kw):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False
        async def post(self, url, **kw):
            called_urls.append(url)
            if "sendMail" in url:
                return _FakeResp(202)
            return _FakeResp(200)

    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)

    async with reg_app.router.lifespan_context(reg_app):
        async with AsyncClient(transport=ASGITransport(app=reg_app), base_url="http://test") as client:
            # 1. Microsoft 365 -> Graph API
            put_m365 = await client.put(
                "/api/v1/registration/email-config",
                json={
                    "smtp_enabled": True,
                    "email_provider": "MICROSOFT_365",
                    "connection_mode": "GRAPH_API",
                    "smtp_from_email": "tickets@miempresa.pe",
                    "smtp_from_name": "EventPass M365",
                    "oauth_tenant_id": "tenant-guid-123",
                    "oauth_client_id": "client-id-123",
                    "oauth_client_secret": "super-secret-m365",
                },
                headers=headers,
            )
            assert put_m365.status_code == 200, put_m365.text
            assert put_m365.json()["connection_mode"] == "GRAPH_API"
            assert put_m365.json()["has_client_secret"] is True

            test_m365 = await client.post(
                "/api/v1/registration/email-config/test",
                json={"recipient_email": "dest@prueba.pe"},
                headers=headers,
            )
            assert test_m365.status_code == 200
            assert test_m365.json()["status"] == "delivered"
            assert test_m365.json()["provider"] == "microsoft_graph_api"
            assert any("graph.microsoft.com" in u for u in called_urls)

            # 2. Google Workspace -> Gmail API
            called_urls.clear()
            put_gws = await client.put(
                "/api/v1/registration/email-config",
                json={
                    "smtp_enabled": True,
                    "email_provider": "GOOGLE_WORKSPACE",
                    "connection_mode": "GMAIL_API",
                    "smtp_from_email": "tickets@miempresa.pe",
                    "smtp_from_name": "EventPass GWS",
                    "oauth_client_id": "google-client-id",
                    "oauth_client_secret": "google-secret",
                    "oauth_refresh_token": "1//refresh-token-xyz",
                },
                headers=headers,
            )
            assert put_gws.status_code == 200, put_gws.text
            assert put_gws.json()["has_refresh_token"] is True

            test_gws = await client.post(
                "/api/v1/registration/email-config/test",
                json={"recipient_email": "dest@prueba.pe"},
                headers=headers,
            )
            assert test_gws.status_code == 200
            assert test_gws.json()["status"] == "delivered"
            assert test_gws.json()["provider"] == "gmail_api"
            assert any("gmail.googleapis.com" in u for u in called_urls)

            # 3. Other -> Custom API (Resend)
            called_urls.clear()
            put_res = await client.put(
                "/api/v1/registration/email-config",
                json={
                    "smtp_enabled": True,
                    "email_provider": "OTHER",
                    "connection_mode": "CUSTOM_API",
                    "smtp_from_email": "tickets@miempresa.pe",
                    "smtp_from_name": "EventPass Resend",
                    "api_provider_preset": "RESEND",
                    "api_key": "re_test_123456",
                },
                headers=headers,
            )
            assert put_res.status_code == 200, put_res.text
            assert put_res.json()["has_api_key"] is True

            test_res = await client.post(
                "/api/v1/registration/email-config/test",
                json={"recipient_email": "dest@prueba.pe"},
                headers=headers,
            )
            assert test_res.status_code == 200
            assert test_res.json()["status"] == "delivered"
            assert test_res.json()["provider"] == "api:resend"
            assert any("api.resend.com" in u for u in called_urls)


@pytest.mark.asyncio
async def test_email_confirmations_and_manuals(tmp_path: Path, keys_dir: Path, monkeypatch):
    """Test sub-admin/supervisor/validator email confirmation, password change alert, and Staff/RRPP manuals."""
    from services.auth_service.app import create_auth_app
    from services.auth_service.config import AuthSettings
    from services.accreditation_service.app import create_accreditation_app
    from services.accreditation_service.config import AccreditationSettings
    import services.auth_service.app as auth_mod
    import services.accreditation_service.app as accred_mod

    sent_emails: list[dict] = []

    async def _fake_dispatch(reg_url, internal_tok, tenant_id, to_email, subject, html_body, qr_token=None):
        sent_emails.append({"tenant_id": tenant_id, "to": to_email, "subject": subject, "html": html_body})
        return {"status": "delivered"}

    monkeypatch.setattr(auth_mod, "dispatch_tenant_email_internal", _fake_dispatch)
    monkeypatch.setattr(accred_mod, "dispatch_tenant_email_internal", _fake_dispatch)

    auth_settings = AuthSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'auth_confirm.db'}",
        keys_dir=keys_dir,
        internal_service_token="test-internal-token",
    )
    auth_app = create_auth_app(auth_settings)
    accred_settings = AccreditationSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'accred_manual.db'}",
        keys_dir=keys_dir,
        internal_service_token="test-internal-token",
    )
    accred_app = create_accreditation_app(accred_settings)

    async with auth_app.router.lifespan_context(auth_app):
        async with AsyncClient(transport=ASGITransport(app=auth_app), base_url="http://test") as client:
            reg = await client.post(
                "/api/v1/auth/tenants/register",
                json={
                    "company_name": "Org Mail Test",
                    "company_slug": "org-mail",
                    "admin_full_name": "Admin Principal",
                    "admin_email": "admin@orgmail.pe",
                    "admin_password": "AdminPassword!123",
                },
            )
            assert reg.status_code == 201
            admin_token = reg.json()["tokens"]["access_token"]
            tenant_id = reg.json()["tenant_id"]

            # Create SUPERVISOR requiring email confirmation
            sup = await client.post(
                "/api/v1/auth/users",
                headers={"Authorization": f"Bearer {admin_token}"},
                json={
                    "email": "sup@orgmail.pe",
                    "full_name": "Sup Mail",
                    "password": "SupPassword!123",
                    "role": "SUPERVISOR",
                    "require_email_confirmation": True,
                },
            )
            assert sup.status_code == 201
            assert sup.json()["email_verified"] is False

            # Let background task run
            await asyncio.sleep(0.05)
            sup_emails = [e for e in sent_emails if e["to"] == "sup@orgmail.pe"]
            assert len(sup_emails) == 1
            assert "confirm-email?token=" in sup_emails[0]["html"]

            # Login BEFORE confirming must be blocked (403)
            bad_login = await client.post(
                "/api/v1/auth/login",
                json={"tenant_slug": "org-mail", "email": "sup@orgmail.pe", "password": "SupPassword!123"},
            )
            assert bad_login.status_code == 403

            # Extract confirmation token from email HTML and confirm
            import re
            m = re.search(r"confirm-email\?token=([A-Za-z0-9_\-]+)", sup_emails[0]["html"])
            assert m is not None
            confirm_res = await client.get(f"/api/v1/auth/confirm-email?token={m.group(1)}")
            assert confirm_res.status_code == 200
            assert "Correo Confirmado" in confirm_res.text

            # Login AFTER confirming succeeds
            ok_login = await client.post(
                "/api/v1/auth/login",
                json={"tenant_slug": "org-mail", "email": "sup@orgmail.pe", "password": "SupPassword!123"},
            )
            assert ok_login.status_code == 200
            sup_token = ok_login.json()["access_token"]

            # Change password sends notification email
            chg = await client.post(
                "/api/v1/auth/change-password",
                headers={"Authorization": f"Bearer {sup_token}"},
                json={"current_password": "SupPassword!123", "new_password": "NewSupPassword!456"},
            )
            assert chg.status_code == 200
            await asyncio.sleep(0.05)
            assert any("Cambio de Contraseña" in e["html"] for e in sent_emails if e["to"] == "sup@orgmail.pe")

    # Test Accreditation Staff invite link + manual email
    async with accred_app.router.lifespan_context(accred_app):
        async with AsyncClient(transport=ASGITransport(app=accred_app), base_url="http://test") as client:
            comp = await client.post(
                "/api/v1/accreditation/companies",
                headers={"Authorization": f"Bearer {admin_token}"},
                json={
                    "event_id": "evt-mail-1",
                    "company_name": "Sponsor Stand Alpha",
                    "contact_email": "rrhh@alpha.pe",
                },
            )
            assert comp.status_code == 201
            await asyncio.sleep(0.05)
            alpha_emails = [e for e in sent_emails if e["to"] == "rrhh@alpha.pe"]
            assert len(alpha_emails) == 1
            assert "Manual Resumido" in alpha_emails[0]["html"]
            assert "/acreditacion?token=" in alpha_emails[0]["html"]
