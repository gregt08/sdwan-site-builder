"""API tests for SD-WAN Site Builder (pytest + FastAPI TestClient).

Run from the project root:  python -m pytest tests/
Each test gets a fresh tmp DATA_DIR (seed.json is copied in so the file-based
seed loader is exercised as well as the hardcoded fallback).
"""
from __future__ import annotations

import io
import json
import shutil
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]

MANIFEST_KEYS = [
    "schema_version", "generated_utc", "site", "lan", "edge_ha", "vrrp",
    "wan_labels", "region", "template_groups", "base_license_tier",
    "advanced_security_license", "ids_mode", "hpe_sse", "mist_onboarding",
]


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
    return base


def save(client: TestClient, *sites: dict):
    return client.post("/api/sites", json={"sites": list(sites)})


# --------------------------------------------------------------------- basics
def test_health(client: TestClient):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_seed_endpoint(client: TestClient):
    resp = client.get("/api/seed")
    assert resp.status_code == 200
    seed = resp.json()
    cidrs = {s["cidr"] for s in seed["subnets"]}
    assert "192.168.248.0/24" in cidrs and "169.254.0.0/16" in cidrs
    assert len(seed["subnets"]) == 7
    assert set(seed["taken_codes"]) == {"SPR1", "SUN1", "YOD1", "PITT1"}


def test_index_serves_single_page_app(client: TestClient):
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.text
    assert "SD-WAN Site Builder" in body
    assert "Apply to all" in body
    assert body.count("<html") == 1


# ----------------------------------------------------------------- valid save
def test_valid_save_and_manifest_shape(client: TestClient, tmp_path: Path):
    resp = save(client, site())
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["valid"] is True
    assert data["saved"] == [
        {"index": 0, "code": "RVB1", "status": "saved"}
    ]
    assert (tmp_path / "sites" / "RVB1.json").is_file()

    manifest_resp = client.get("/api/sites/RVB1/manifest")
    assert manifest_resp.status_code == 200
    m = manifest_resp.json()

    # key order must match the contract exactly
    assert list(m.keys()) == MANIFEST_KEYS
    assert m["schema_version"] == 1
    assert m["site"]["geocode_needed"] is False
    assert m["site"]["lat"] == 39.5 and m["site"]["lng"] == -84.2
    assert m["lan"] == {
        "cidr": "192.168.40.0/24", "vlan": 40, "gateway": "192.168.40.1",
        "ec01_ip": "192.168.40.2", "ec02_ip": "192.168.40.3",
    }
    assert m["edge_ha"] is True
    assert m["vrrp"] == {"group": 40, "ec01_priority": 200, "ec02_priority": 128}
    assert m["wan_labels"] == {"ec01": ["18", "19"], "ec02": ["19", "18"]}
    assert m["base_license_tier"] == {"display": "Unlimited", "bandwidth": 1000000000}
    assert m["template_groups"] == ["Default Template Group", "SEC", "PEER-PRIORITY"]
    assert m["ids_mode"] == "ips_lookaside"
    assert m["hpe_sse"] is True and m["mist_onboarding"] is True

    # listed in the saved-sites table feed
    listing = client.get("/api/sites").json()["sites"]
    assert [row["code"] for row in listing] == ["RVB1"]
    assert listing[0]["lan"] == "192.168.40.0/24"


def test_blank_lat_lng_sets_geocode_needed(client: TestClient):
    resp = save(client, site(lat=None, lng=None))
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["site"]["lat"] is None and m["site"]["lng"] is None
    assert m["site"]["geocode_needed"] is True


# ----------------------------------------------------------- collision checks
def test_lan_collision_with_seed(client: TestClient, tmp_path: Path):
    body = {"sites": [site(lan_cidr="192.168.248.0/24", vlan=248, code="COL1")]}
    validated = client.post("/api/validate", json=body).json()
    assert validated["valid"] is False
    msgs = validated["errors"]["0"]["lan_cidr"]
    assert any("reserved subnet 192.168.248.0/24" in m for m in msgs)

    # Save refuses the batch too (no partial write)
    resp = save(client, site(lan_cidr="192.168.248.0/24", vlan=248, code="COL1"))
    assert resp.status_code == 400
    assert "0" in resp.json()["errors"]
    assert list((tmp_path / "sites").glob("*.json")) == []  # nothing persisted


def test_lan_must_be_24_inside_192_168(client: TestClient):
    for bad, expect in [
        ("10.20.30.0/24", "inside 192.168.0.0/16"),
        ("192.168.50.0/25", "must be a /24"),
        ("192.168.50.0/33", "not a valid"),
        ("", "required"),
    ]:
        validated = client.post(
            "/api/validate", json={"sites": [site(lan_cidr=bad, code="BAD1")]}
        ).json()
        assert validated["valid"] is False, bad
        assert any(expect in m for m in validated["errors"]["0"]["lan_cidr"]), bad


def test_lan_collision_between_submission_sites(client: TestClient):
    body = {"sites": [
        site(code="AAA1", lan_cidr="192.168.60.0/24", vlan=60),
        site(code="BBB1", lan_cidr="192.168.60.0/24", vlan=61),
    ]}
    validated = client.post("/api/validate", json=body).json()
    assert set(validated["errors"]) == {"0", "1"}
    assert any("more than one site" in m
               for m in validated["errors"]["1"]["lan_cidr"])


def test_lan_collision_with_saved_site(client: TestClient):
    assert save(client, site()).status_code == 200
    validated = client.post("/api/validate", json={
        "sites": [site(code="OTH1", lan_cidr="192.168.40.0/24", vlan=41)]
    }).json()
    assert "overlaps saved site RVB1" in validated["errors"]["0"]["lan_cidr"][0]


# ---------------------------------------------------------------- code rules
def test_duplicate_code_within_submission(client: TestClient):
    body = {"sites": [
        site(code="DUP1", lan_cidr="192.168.40.0/24", vlan=40),
        site(code="DUP1", lan_cidr="192.168.41.0/24", vlan=41),
    ]}
    validated = client.post("/api/validate", json=body).json()
    assert set(validated["errors"]) == {"0", "1"}
    for idx in ("0", "1"):
        assert any("more than once" in m for m in validated["errors"][idx]["code"])
    resp = save(client, *body["sites"])
    assert resp.status_code == 400


def test_code_format_and_reserved_codes(client: TestClient):
    for bad_code, expect in [
        ("SPR1", "already taken"),
        ("ab", "3-6 characters"),
        ("TOOLONG9", "3-6 characters"),
        ("SP 1", "3-6 characters"),
        ("", "required"),
    ]:
        validated = client.post(
            "/api/validate", json={"sites": [site(code=bad_code, lan_cidr="192.168.70.0/24", vlan=70)]}
        ).json()
        assert validated["valid"] is False, bad_code
        assert any(expect in m for m in validated["errors"]["0"]["code"]), bad_code


def test_code_already_saved_is_rejected(client: TestClient):
    assert save(client, site()).status_code == 200
    resp = save(client, site(name="Riverbend II", lan_cidr="192.168.41.0/24", vlan=41))
    assert resp.status_code == 400
    assert any("already saved" in m for m in resp.json()["errors"]["0"]["code"])


# ------------------------------------------------------------------ VLAN rules
def test_vlan_conflict_within_submission(client: TestClient):
    body = {"sites": [
        site(code="AAA1", lan_cidr="192.168.80.0/24", vlan=300),
        site(code="BBB1", lan_cidr="192.168.81.0/24", vlan=300),
    ]}
    validated = client.post("/api/validate", json=body).json()
    assert set(validated["errors"]) == {"0", "1"}
    assert "more than one site" in validated["errors"]["1"]["vlan"][0]


def test_vlan_conflict_with_saved_site_and_range(client: TestClient):
    assert save(client, site()).status_code == 200  # vlan 40
    validated = client.post("/api/validate", json={
        "sites": [site(code="OTH1", lan_cidr="192.168.90.0/24", vlan=40)]
    }).json()
    assert "already used by saved site RVB1" in validated["errors"]["0"]["vlan"][0]

    for bad_vlan in (0, 4095, None):
        validated = client.post("/api/validate", json={
            "sites": [site(code="RNG1", lan_cidr="192.168.91.0/24", vlan=bad_vlan)]
        }).json()
        assert "vlan" in validated["errors"]["0"], bad_vlan


# --------------------------------------------------------------- Edge HA off
def test_edge_ha_off_manifest_shape(client: TestClient, tmp_path: Path):
    resp = save(client, site(
        code="SG1", name="Single Gateway", edge_ha=False,
        lan_cidr="192.168.100.0/24", vlan=100,
        # junk in EC02/VRRP fields must be silently dropped, not validated
        ec02_ip="not-an-ip", vrrp_group=99999, ec02_priority=500,
    ))
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/SG1/manifest").json()

    assert list(m.keys()) == MANIFEST_KEYS
    assert m["edge_ha"] is False
    assert m["lan"]["ec02_ip"] is None
    assert m["lan"]["gateway"] == "192.168.100.1"
    assert m["lan"]["ec01_ip"] == "192.168.100.2"
    assert m["vrrp"] is None
    # everything else still present
    assert m["site"]["code"] == "SG1"
    assert m["mist_onboarding"] is True

    stored = json.loads((tmp_path / "sites" / "SG1.json").read_text())
    assert stored["vrrp"] is None and stored["lan"]["ec02_ip"] is None


# ------------------------------------------------------------ IDS/AdvSec rule
def test_ids_without_advanced_license_is_warning_not_error(client: TestClient):
    body = {"sites": [site(ids_mode="ips_inline", advanced_security_license=False)]}
    validated = client.post("/api/validate", json=body).json()
    assert validated["valid"] is True, validated
    assert validated["errors"] == {}
    assert validated["warnings"]["0"]["ids_mode"] == [
        "IPS/IDS modes require the Advanced Security license"
    ]

    # warning must not block the save
    resp = save(client, site(ids_mode="ids", advanced_security_license=False))
    assert resp.status_code == 200, resp.text
    assert resp.json()["warnings"]["0"]["ids_mode"][0].startswith("IPS/IDS modes")

    # ids_mode "off" with no license -> no warning
    clean = client.post("/api/validate", json={
        "sites": [site(ids_mode="off", advanced_security_license=False,
                       code="OFF1", lan_cidr="192.168.110.0/24", vlan=110)]
    }).json()
    assert clean["warnings"] == {}


# ----------------------------------------------------------------- overrides
def test_ip_overrides_must_stay_inside_subnet(client: TestClient):
    body = {"sites": [site(gateway_ip="192.168.40.1", ec01_ip="10.0.0.5")]}
    validated = client.post("/api/validate", json=body).json()
    assert "outside 192.168.40.0/24" in validated["errors"]["0"]["ec01_ip"][0]

    body = {"sites": [site(gateway_ip="192.168.40.1", ec01_ip="192.168.40.1")]}
    validated = client.post("/api/validate", json=body).json()
    assert any("conflicts with" in m for m in validated["errors"]["0"]["ec01_ip"])

    body = {"sites": [site(gateway_ip="192.168.40.0")]}  # network address
    validated = client.post("/api/validate", json=body).json()
    assert "usable host address" in validated["errors"]["0"]["gateway_ip"][0]

    # valid override -> derived order otherwise
    assert save(client, site(ec01_ip="192.168.40.9")).status_code == 200
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["lan"] == {"cidr": "192.168.40.0/24", "vlan": 40,
                        "gateway": "192.168.40.1", "ec01_ip": "192.168.40.9",
                        "ec02_ip": "192.168.40.3"}


def test_missing_required_fields(client: TestClient):
    validated = client.post("/api/validate", json={"sites": [site(
        name="", address="", code="", lan_cidr="", vlan=None
    )]}).json()
    fields = set(validated["errors"]["0"])
    assert {"name", "address", "code", "lan_cidr", "vlan"} <= fields


# ------------------------------------------------------------------- export
def test_export_zip_contents(client: TestClient):
    assert save(client,
                site(code="AAA1", name="Alpha", lan_cidr="192.168.120.0/24", vlan=120),
                site(code="BBB2", name="Bravo", lan_cidr="192.168.121.0/24", vlan=121),
                ).status_code == 200

    resp = client.get("/api/export")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/zip")
    assert "attachment" in resp.headers["content-disposition"]

    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        names = sorted(zf.namelist())
        assert names == ["AAA1_manifest.json", "BBB2_manifest.json"]
        for name, code in zip(names, ["AAA1", "BBB2"]):
            m = json.loads(zf.read(name))
            assert list(m.keys()) == MANIFEST_KEYS
            assert m["site"]["code"] == code


def test_export_empty_is_404(client: TestClient):
    assert client.get("/api/export").status_code == 404


# ----------------------------------------------------------------- delete
def test_delete_and_404(client: TestClient):
    assert save(client, site()).status_code == 200
    assert client.delete("/api/sites/RVB1").status_code == 200
    assert client.get("/api/sites/RVB1/manifest").status_code == 404
    assert client.delete("/api/sites/RVB1").status_code == 404
    # traversal / malformed codes never resolve to a path
    assert client.get("/api/sites/badcode/manifest").status_code == 404
    assert client.delete("/api/sites/badcode").status_code == 404


# ------------------------------------------------- review-gate regressions
def test_submission_over_ten_sites_rejected(client: TestClient):
    """Server-side cap on the batch: 11 sites -> 422, nothing written."""
    batch = {
        "sites": [
            site(code=f"CR{i:02d}", lan_cidr=f"192.168.{100 + i}.0/24", vlan=100 + i)
            for i in range(11)
        ]
    }
    resp = client.post("/api/sites", json=batch)
    assert resp.status_code == 422


def test_corrupt_manifest_files_never_break_endpoints(client: TestClient, tmp_path: Path):
    """A wrong-shape or non-UTF-8 file in sites/ must not 500 list/validate/export."""
    sites_dir = tmp_path / "sites"
    sites_dir.mkdir(parents=True, exist_ok=True)
    (sites_dir / "JUNK1.json").write_text("[1, 2, 3]", encoding="utf-8")
    (sites_dir / "JUNK2.json").write_bytes(b"\xff\xfe\x00bad utf8")
    save(client, site())  # one real site
    assert client.get("/api/sites").status_code == 200
    assert client.post("/api/validate", json={"sites": [site(code="ZZZ9",
            lan_cidr="192.168.90.0/24", vlan=90)]}).status_code == 200
    resp = client.get("/api/export")
    assert resp.status_code == 200
    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        assert zf.namelist() == ["RVB1_manifest.json"]  # junk files skipped


def test_oversized_body_rejected(client: TestClient):
    """Content-Length over the 2 MB middleware cap -> 413."""
    big = site()
    big["notes"] = "x" * (3 * 1024 * 1024)
    resp = client.post("/api/sites", json={"sites": [big]})
    assert resp.status_code == 413


def test_bool_vlan_is_rejected_not_coerced(client: TestClient):
    """``vlan: true`` must not silently become VLAN 1."""
    bad = site()
    bad["vlan"] = True
    resp = client.post("/api/sites", json={"sites": [bad]})
    assert resp.status_code == 422


def test_save_response_leaks_no_paths(client: TestClient):
    resp = save(client, site())
    assert resp.status_code == 200
    assert "path" not in resp.text  # no absolute filesystem paths in responses


def test_wan_labels_default_to_names_in_manifest(client: TestClient):
    """Issue #10: absent wan_labels -> LOCAL_INET / LOCAL_INET2 name pairs,
    peer order deliberately swapped on ec02."""
    payload = site()
    payload.pop("wan_labels")  # rely on schema defaults
    assert save(client, payload).status_code == 200, "save failed"
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["wan_labels"] == {
        "ec01": ["LOCAL_INET", "LOCAL_INET2"],
        "ec02": ["LOCAL_INET2", "LOCAL_INET"],
    }


def test_wan_label_rules_reject_bad_names(client: TestClient):
    """1-2 labels per appliance; each 2-32 chars of A-Z, 0-9, _ or -."""
    bad_pairs = [
        {"ec01": "local_inet", "ec02": "LOCAL_INET2"},          # lowercase
        {"ec01": "WAN LAN!", "ec02": "LOCAL_INET2"},            # illegal char
        {"ec01": "A", "ec02": "LOCAL_INET2"},                   # too short
        {"ec01": "LOCAL_INET", "ec02": "X" * 33},               # too long
        {"ec01": "A,B,C", "ec02": "LOCAL_INET2"},               # 3 labels
        {"ec01": "", "ec02": "LOCAL_INET2"},                    # 0 labels
    ]
    for labels in bad_pairs:
        validated = client.post(
            "/api/validate", json={"sites": [site(wan_labels=labels)]}
        ).json()
        assert validated["valid"] is False, labels
        msgs = validated["errors"]["0"]["wan_labels"]
        assert any("WAN ec01" in m or "WAN ec02" in m for m in msgs), labels
        resp = save(client, site(wan_labels=labels))
        assert resp.status_code == 400, labels

    # valid custom names pass both gates
    good = {"ec01": ["MPLS_PRIMARY", "INET-BACKUP_2"], "ec02": ["INET-BACKUP_2"]}
    validated = client.post(
        "/api/validate", json={"sites": [site(wan_labels=good)]}
    ).json()
    assert validated["valid"] is True, validated
    assert save(client, site(wan_labels=good)).status_code == 200
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["wan_labels"] == good


# ----------------------------------------------------------------- geocoding
def test_geocode_endpoint_success(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    """Fake geocoder: POST /api/geocode returns the geocode dict unchanged."""
    from app import geocode as geocode_module

    calls: list[str] = []

    def fake(address: str):
        calls.append(address)
        return {
            "lat": 39.5, "lng": -84.2,
            "display_name": "42 Canal Rd, Riverbend, OH",
            "provenance": "Nominatim street-level centroid - confirm if precision matters",
        }

    monkeypatch.setattr(geocode_module, "geocode", fake)
    resp = client.post("/api/geocode", json={"address": "  42 Canal Rd, Riverbend, OH "})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["lat"] == 39.5 and data["lng"] == -84.2
    assert data["display_name"] == "42 Canal Rd, Riverbend, OH"
    assert data["provenance"] == (
        "Nominatim street-level centroid - confirm if precision matters"
    )
    assert calls == ["42 Canal Rd, Riverbend, OH"]  # trimmed before lookup


def test_geocode_endpoint_no_result_is_404(client: TestClient,
                                           monkeypatch: pytest.MonkeyPatch):
    from app import geocode as geocode_module

    monkeypatch.setattr(geocode_module, "geocode", lambda address: None)
    resp = client.post("/api/geocode", json={"address": "nowhere kansas"})
    assert resp.status_code == 404
    detail = resp.json()["detail"]
    assert "no geocode result" in detail and "nowhere kansas" in detail


def test_geocode_endpoint_blank_address_is_404(client: TestClient):
    resp = client.post("/api/geocode", json={"address": "   "})
    assert resp.status_code == 404
    assert "address is required" in resp.json()["detail"]
    assert client.post("/api/geocode", json={}).status_code == 404


def test_geocode_endpoint_errors_never_leak_stack_traces(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    """A broken geocoder must surface as a clean 404 detail, not a 500."""
    from app import geocode as geocode_module

    def boom(address: str):
        raise RuntimeError("connect timeout: secret internal host:8443")

    monkeypatch.setattr(geocode_module, "geocode", boom)
    resp = client.post("/api/geocode", json={"address": "1 Main St"})
    assert resp.status_code == 404
    body = resp.text
    assert "Traceback" not in body and "secret internal host" not in body
    assert "geocoding failed" in resp.json()["detail"]


def test_geocode_cache_hit_skips_http(client: TestClient,
                                      monkeypatch: pytest.MonkeyPatch):
    """Second lookup of the same normalized address is served from
    $DATA_DIR/geocache.json — the HTTP fetcher runs exactly once."""
    from app import geocode as geocode_module

    hits: list[str] = []

    def fake_fetch(address: str):
        hits.append(address)
        return {
            "lat": 30.09, "lng": -95.45,
            "display_name": "Spring, TX",
            "provenance": geocode_module.PROVENANCE,
        }

    monkeypatch.setattr(geocode_module, "_fetch", fake_fetch)

    first = geocode_module.geocode("1701 E Mossy Oaks Rd,   Spring, TX")
    second = geocode_module.geocode("1701 E mossy oaks rd, spring, tx")
    assert first is not None and second is not None
    assert first["lat"] == 30.09 and second["lat"] == 30.09
    assert first["provenance"] == geocode_module.PROVENANCE
    assert len(hits) == 1  # normalized-address cache hit, no second HTTP call

    cache_file = tmp_cache_path(client)
    assert cache_file.is_file()
    cached = json.loads(cache_file.read_text(encoding="utf-8"))
    assert "1701 e mossy oaks rd, spring, tx" in cached


def test_geocode_corrupt_cache_is_tolerated(client: TestClient,
                                            monkeypatch: pytest.MonkeyPatch):
    """A corrupt geocache.json must neither break the read nor the write."""
    from app import geocode as geocode_module

    cache_file = tmp_cache_path(client)
    cache_file.write_text("{ not json at all", encoding="utf-8")
    monkeypatch.setattr(
        geocode_module, "_fetch",
        lambda address: {"lat": 1.0, "lng": 2.0, "display_name": "x",
                         "provenance": geocode_module.PROVENANCE},
    )
    result = geocode_module.geocode("1 Test Lane")
    assert result is not None and result["lat"] == 1.0
    reloaded = json.loads(cache_file.read_text(encoding="utf-8"))
    assert "1 test lane" in reloaded


def tmp_cache_path(client: TestClient) -> Path:
    """$DATA_DIR/geocache.json for the fixture's tmp DATA_DIR."""
    import os

    return Path(os.environ["DATA_DIR"]) / "geocache.json"
