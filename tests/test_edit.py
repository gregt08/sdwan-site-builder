"""Edit-saved-site tests (issue #35): PUT /api/sites/{code} + self-exclusion.

An edit must never be reported as a conflict with ITSELF (same LAN, VLAN,
code and Mist code are all legitimate on a re-save) while every OTHER saved
site, reserved range and live network still collides exactly like before.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    seed_src = PROJECT_ROOT / "data" / "seed.json"
    if seed_src.is_file():
        shutil.copy(seed_src, tmp_path / "seed.json")
    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


def site(**overrides) -> dict:
    """A valid baseline site (unique code/lan/vlan unless overridden)."""
    base = {
        "name": "Riverbend",
        "code": "RVB1",
        "address": "42 Canal Rd, Riverbend, OH",
        "country_code": "US",
        "timezone": "America/New_York",
        "lat": 39.5,
        "lng": -84.2,
        "notes": "",
        "lan_cidr": "192.168.40.0/24",
        "vlan": 40,
        "edge_ha": True,
        "hpe_sse": True,
        "mist_onboarding": True,
        "ids_mode": "ips_lookaside",
        "advanced_security_license": True,
        "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
        "region": "NorthAmerica",
        "base_license_tier": "Unlimited",
        "wan_labels": {"ec01": "18,19", "ec02": "19,18"},
    }
    base.update(overrides)
    if "vrrp" not in overrides and base.get("edge_ha", True):
        parts = str(base.get("lan_cidr") or "").split("/")[0].split(".")
        vip = ".".join(parts[:3] + ["1"]) if len(parts) == 4 else "192.168.1.1"
        base["vrrp"] = {
            "instances": [
                {"side": "lan", "vlan": base.get("vlan") or 1, "vip": vip}
            ]
        }
    return base


def save(client: TestClient, *sites: dict):
    return client.post("/api/sites", json={"sites": list(sites)})


def put(client: TestClient, code: str, *sites: dict):
    return client.put(f"/api/sites/{code}", json={"sites": list(sites)})


# ------------------------------------------------------------------ happy path
def test_edit_updates_saved_site_in_place(client: TestClient, tmp_path: Path):
    assert save(client, site()).status_code == 200
    resp = put(client, "RVB1", site(name="Riverbend Two", notes="edited"))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["valid"] is True
    assert body["updated"] == "RVB1"

    # manifest rewritten at the SAME path — no duplicate files
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["site"]["name"] == "Riverbend Two"
    assert m["site"]["notes"] == "edited"
    assert list(tmp_path.glob("sites/*.json")) == [tmp_path / "sites" / "RVB1.json"]

    # still listed exactly once, with the new name
    listing = client.get("/api/sites").json()["sites"]
    assert [row["code"] for row in listing] == ["RVB1"]
    assert listing[0]["name"] == "Riverbend Two"


def test_edit_keeping_own_lan_vlan_and_code_is_not_a_conflict(client: TestClient):
    """THE regression #35 fixes: an identical re-save must be legal."""
    assert save(client, site()).status_code == 200
    resp = put(client, "RVB1", site())
    assert resp.status_code == 200, resp.text


def test_edit_changed_lan_still_saved_and_updated(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = put(client, "RVB1", site(
        lan_cidr="192.168.71.0/24", vlan=71,
        vrrp={"instances": [{"side": "lan", "vlan": 71,
                             "vip": "192.168.71.1"}]},
    ))
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["lan"]["cidr"] == "192.168.71.0/24"
    assert m["lan"]["vlan"] == 71


# ------------------------------------------------------- conflicts vs others
def test_edit_still_conflicts_with_another_saved_site(client: TestClient):
    assert save(client, site()).status_code == 200
    other = site(name="Other", code="OTH1", lan_cidr="192.168.60.0/24", vlan=60)
    other["vrrp"] = {"instances": [{"side": "lan", "vlan": 60,
                                    "vip": "192.168.60.1"}]}
    assert save(client, other).status_code == 200
    resp = put(client, "RVB1", site(lan_cidr="192.168.60.0/24"))
    assert resp.status_code == 400
    errors = resp.json()["errors"]["0"]
    assert any("OTH1" in msg for msg in errors.get("lan_cidr", []))


def test_edit_still_conflicts_with_another_saved_vlan(client: TestClient):
    assert save(client, site()).status_code == 200
    other = site(name="Other", code="OTH1", lan_cidr="192.168.61.0/24", vlan=60)
    other["vrrp"] = {"instances": [{"side": "lan", "vlan": 60,
                                    "vip": "192.168.61.1"}]}
    assert save(client, other).status_code == 200
    resp = put(client, "RVB1", site(
        lan_cidr="192.168.62.0/24", vlan=60,
        vrrp={"instances": [{"side": "lan", "vlan": 60,
                             "vip": "192.168.62.1"}]},
    ))
    assert resp.status_code == 400
    errors = resp.json()["errors"]["0"]
    assert any("already used by saved site OTH1" in msg
               for msg in errors.get("vlan", []))


def test_edit_still_rejects_reserved_subnet(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = put(client, "RVB1", site(lan_cidr="192.168.254.0/24"))
    assert resp.status_code == 400
    errors = resp.json()["errors"]["0"]
    assert any("reserved" in msg for msg in errors.get("lan_cidr", []))


# -------------------------------------------------------------------- rejections
def test_edit_unknown_code_is_404(client: TestClient):
    resp = put(client, "NOPE1", site(code="NOPE1"))
    assert resp.status_code == 404


def test_edit_invalid_code_in_url_is_404(client: TestClient):
    resp = put(client, "bad!", site())
    assert resp.status_code == 404


def test_edit_rejects_code_change(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = put(client, "RVB1", site(code="NEW1"))
    assert resp.status_code == 400
    assert "cannot be changed" in resp.json()["detail"]


def test_edit_rejects_multi_site_body(client: TestClient):
    assert save(client, site()).status_code == 200
    other = site(name="Other", code="OTH1", lan_cidr="192.168.60.0/24", vlan=60)
    other["vrrp"] = {"instances": [{"side": "lan", "vlan": 60,
                                    "vip": "192.168.60.1"}]}
    resp = put(client, "RVB1", site(), other)
    assert resp.status_code == 400


def test_edit_empty_body_is_400(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = put(client, "RVB1")
    assert resp.status_code == 400


def test_edit_invalid_payload_returns_field_errors(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = put(client, "RVB1", site(region="NotARegion"))
    assert resp.status_code == 400
    body = resp.json()
    assert body["valid"] is False
    assert "region" in body["errors"]["0"]


# ------------------------------------------------- validate endpoints (exclude)
def test_batch_validate_excludes_the_edited_site(client: TestClient):
    assert save(client, site()).status_code == 200
    # without exclude: the site collides with itself (code + LAN)
    resp = client.post("/api/validate", json={"sites": [site()]})
    assert resp.status_code == 200
    assert resp.json()["valid"] is False
    # with exclude: clean
    resp = client.post("/api/validate?exclude=RVB1", json={"sites": [site()]})
    assert resp.status_code == 200
    assert resp.json()["valid"] is True


def test_batch_validate_ignores_malformed_exclude(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = client.post("/api/validate?exclude=not-a-code", json={"sites": [site()]})
    assert resp.json()["valid"] is False


def test_live_lan_check_excludes_the_edited_site(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = client.get("/api/validate/lan?cidr=192.168.40.0/24")
    assert resp.status_code == 200
    assert resp.json()["valid"] is False  # saved site occupies it
    resp = client.get("/api/validate/lan?cidr=192.168.40.0/24&exclude=RVB1")
    assert resp.status_code == 200
    body = resp.json()
    assert body["valid"] is True
    # the exclusion never touches reserved entries
    resp = client.get("/api/validate/lan?cidr=192.168.254.0/24&exclude=RVB1")
    assert resp.json()["valid"] is False


def test_live_lan_check_ignores_malformed_exclude(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = client.get("/api/validate/lan?cidr=192.168.40.0/24&exclude=DROP TABLE")
    assert resp.status_code == 200
    assert resp.json()["valid"] is False


# ------------------------------------------------------------- interface mode
def test_edit_interface_mode_site_roundtrip(client: TestClient):
    base = site()
    base["interfaces"] = [
        {"name": "lan0", "role": "lan", "vlan": 40,
         "cidr": "192.168.40.0/24", "dhcp": False, "gateway": None,
         "label": "", "vrrp": True, "vip": ""},
        {"name": "wan0", "role": "wan", "vlan": 92,
         "cidr": "192.168.92.0/24", "dhcp": False, "gateway": None,
         "label": "LOCAL_INET", "vrrp": False, "vip": ""},
    ]
    base.pop("vrrp", None)
    assert save(client, base).status_code == 200

    edited = dict(base)
    edited["interfaces"] = [
        dict(base["interfaces"][0]),
        {**base["interfaces"][1], "label": "LOCAL_INET2"},
    ]
    resp = put(client, "RVB1", edited)
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert [i["name"] for i in m["interfaces"]] == ["lan0", "wan0"]
    assert m["interfaces"][1]["label"] == "LOCAL_INET2"
    # the derived LAN VRRP instance survives the edit (server re-derives)
    assert m["vrrp"]["instances"][0]["vip"] == "192.168.40.1"


def test_edit_interface_mode_keeps_own_lan(client: TestClient):
    base = site()
    # [ALP1 2026-12-09] a LAN-only interface spec is now rejected (the
    # orch refuses a LAN-only inline-router body) — the round-trip
    # fixture carries a WAN row like every legal router-mode site.
    base["interfaces"] = [
        {"name": "lan0", "role": "lan", "vlan": 40,
         "cidr": "192.168.40.0/24", "dhcp": False, "gateway": None,
         "label": "", "vrrp": True, "vip": ""},
        # [2026-12-12] a DHCP WAN is legal ONLY standalone (the orch's
        # edge-HA apply cannot index an address-less interface) — this
        # round-trip site is edge_ha, so the WAN carries a real subnet.
        {"name": "wan0", "role": "wan", "vlan": 92,
         "cidr": "192.168.92.0/24", "dhcp": False, "gateway": None,
         "label": "LOCAL_INET", "vrrp": False, "vip": ""},
    ]
    base.pop("vrrp", None)
    assert save(client, base).status_code == 200
    resp = put(client, "RVB1", base)  # identical re-save
    assert resp.status_code == 200, resp.text


# ------------------------------------------------- POST behavior is unchanged
def test_post_save_still_rejects_already_saved_code(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = save(client, site())
    assert resp.status_code == 400
    assert any("already saved" in msg
               for msg in resp.json()["errors"]["0"].get("code", []))
