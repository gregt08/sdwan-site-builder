"""API tests for SD-WAN Site Builder (pytest + FastAPI TestClient).

Run from the project root:  python -m pytest tests/
Each test gets a fresh tmp DATA_DIR (seed.json is copied in so the file-based
seed loader is exercised as well as the hardcoded fallback).
"""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]

MANIFEST_KEYS = [
    "schema_version", "generated_utc", "site", "lan", "edge_ha",
    "deployment_type", "vrrp", "wan_labels", "region", "template_groups",
    "base_license_tier", "advanced_security_license", "ids_mode", "hpe_sse",
    "mist_onboarding",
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
    if "vrrp" not in overrides:
        # schema v2 (issue #9): HA deployments need >= 1 VRRP instance —
        # default to one lan-side instance whose VIP is the LAN gateway.
        deployment = base.get("deployment_type")
        if deployment is None:
            deployment = "edge_ha" if base.get("edge_ha", True) else "standalone"
        if deployment != "standalone":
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


# --------------------------------------------------------------------- basics
def test_health(client: TestClient):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


@pytest.mark.parametrize("with_seed_file", [False, True], ids=["default", "tracked-file"])
def test_seed_endpoint(client: TestClient, tmp_path: Path, with_seed_file: bool):
    if not with_seed_file:
        (tmp_path / "seed.json").unlink()
    resp = client.get("/api/seed")
    assert resp.status_code == 200
    seed = resp.json()
    assert seed["subnets"] == [
        {"cidr": "192.168.3.0/24", "label": "Pittsgrove"},
        {"cidr": "192.168.253.0/24", "label": "Yoder"},
        {"cidr": "192.168.92.0/24", "label": "lab WAN INET segment"},
        {"cidr": "192.168.254.0/24", "label": "lab mgmt"},
        {"cidr": "169.254.0.0/16", "label": "HA links"},
    ]
    assert set(seed["taken_codes"]) == {"YOD1", "PITT1"}


def test_seed_file_can_add_retired_holds(client: TestClient, tmp_path: Path):
    additions = {
        "subnets": [
            {"cidr": "192.168.248.0/24", "label": "Local Spring"},
            {"cidr": "192.168.249.0/24", "label": "Local Sunnyvale"},
            {"cidr": "192.168.3.0/24", "label": "Duplicate"},
        ],
        "taken_codes": ["SPR1", "SUN1", "YOD1"],
    }
    (tmp_path / "seed.json").write_text(json.dumps(additions), encoding="utf-8")
    seed = client.get("/api/seed").json()
    assert seed["subnets"][-2:] == additions["subnets"][:2]
    assert seed["subnets"][0]["label"] == "Pittsgrove"
    assert seed["taken_codes"] == ["YOD1", "PITT1", "SPR1", "SUN1"]
    for code, octet in [("SPR1", 248), ("SUN1", 249)]:
        candidate = site(code=code, lan_cidr=f"192.168.{octet}.0/24", vlan=octet)
        errors = client.post("/api/validate", json={"sites": [candidate]}).json()["errors"]["0"]
        assert any("already taken" in message for message in errors["code"])
        assert any("reserved subnet" in message for message in errors["lan_cidr"])


def test_seed_display_uses_api_response(client: TestClient):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available for the JS logic test")
    html = client.get("/").text
    assert 'id="seedList"' in html
    assert "loadSeed();" in html
    esc = html[html.index("function esc(v){"):html.index("function opts(", html.index("function esc(v){"))]
    loader = html[html.index("async function loadSeed(){"):html.index("/* -------------------------------------------------------------------- init */")]
    seed = client.get("/api/seed").json()
    harness = (
        "const el = {};\n"
        "const document = {getElementById: id => {"
        "if (id !== 'seedList') throw Error(id); return el;}};\n"
        f"const seed = {json.dumps(seed)};\n"
        "const fetch = async url => {"
        "if (url !== '/api/seed') throw Error(url);"
        "return {json: async () => seed};};\n"
        + esc + loader
        + "\nloadSeed().then(() => console.log(el.innerHTML));"
    )
    proc = subprocess.run([node, "-e", harness], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    for text in ("192.168.3.0/24", "Pittsgrove", "169.254.0.0/16", "YOD1", "PITT1"):
        assert text in proc.stdout
    for text in ("192.168.248.0/24", "192.168.249.0/24", "Spring", "Sunnyvale", "SPR1", "SUN1"):
        assert text not in proc.stdout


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
    assert m["schema_version"] == 2
    assert m["site"]["geocode_needed"] is False
    assert m["site"]["lat"] == 39.5 and m["site"]["lng"] == -84.2
    assert m["lan"] == {
        "cidr": "192.168.40.0/24", "vlan": 40, "gateway": "192.168.40.1",
        "ec01_ip": "192.168.40.2", "ec02_ip": "192.168.40.3",
    }
    assert m["edge_ha"] is True
    assert m["deployment_type"] == "edge_ha"
    assert m["vrrp"] == {
        "instances": [
            {"side": "lan", "vlan": 40, "vip": "192.168.40.1", "group": 40}
        ],
        "ec01_priority": 200,
        "ec02_priority": 128,
    }
    assert m["wan_labels"] == {"ec01": ["18", "19"], "ec02": ["19", "18"]}
    assert m["base_license_tier"] == {"display": "Unlimited", "bandwidth": 1000000000}
    assert m["template_groups"] == ["Default Template Group", "SEC", "PEER-PRIORITY"]
    assert m["ids_mode"] == "ips_lookaside"
    assert m["hpe_sse"] is True and m["mist_onboarding"] is True

    # listed in the saved-sites table feed
    listing = client.get("/api/sites").json()["sites"]
    assert [row["code"] for row in listing] == ["RVB1"]
    assert listing[0]["lan"] == "192.168.40.0/24"


def test_blank_lat_lng_is_geocoded_at_save(client: TestClient):
    """[Greg 2026-12-13] a site's location must RESOLVE before it is saved.

    The orchestrator geocodes the address into the appliance location; a
    site saved without coordinates used to reach the appliance as 0,0 and
    needed a manual repair.  Save now geocodes and stores the result.
    """
    resp = save(client, site(lat=None, lng=None))
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["site"]["lat"] == 39.5934 and m["site"]["lng"] == -75.1749
    assert m["site"]["geocode_needed"] is False


def test_a_city_centroid_is_not_a_valid_site_address(client: TestClient):
    """A city+zip geocodes — to the middle of town, not to a site.

    ("Elmer, NJ 08318" clears the street-number rule, so this exercises
    the precision gate rather than the shape gate.)
    """
    resp = save(client, site(address="Elmer, NJ 08318", lat=None, lng=None))
    assert resp.status_code == 400, resp.text
    detail = resp.json()["errors"]["0"]["address"][0]
    assert "centroid" in detail and "street address" in detail


def test_an_address_that_does_not_geocode_is_rejected(client: TestClient):
    """'Elmer, NJ' (the TST1 address) is not a site address."""
    resp = save(client, site(address="Elmer, NJ", lat=None, lng=None))
    assert resp.status_code == 400, resp.text
    body = resp.json()
    assert "address" in body["errors"]["0"]


def test_a_city_only_site_never_reaches_the_build(client: TestClient):
    """The rejection is at SAVE, so no 0,0 manifest can exist."""
    save(client, site(address="Elmer, NJ", lat=None, lng=None))
    assert client.get("/api/sites/RVB1/manifest").status_code == 404


# ------------------------------------------------------- ECOS version pin
def test_ecos_version_pin_persists_through_save(client: TestClient):
    """[ALP1 live 2026-12-11] the pin must survive the save path — before
    the schema carried the field, PUT silently DROPPED it and only a
    hand-edit of the stored manifest could set it."""
    resp = save(client, site(ecos_version="9.7.2.1_110353"))
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["ecos_version"] == "9.7.2.1_110353"


def test_ecos_version_absent_keeps_manifest_shape(client: TestClient):
    """Unset pin -> the key is ABSENT, never a null — an unpinned site
    renders the byte-identical manifest it always did."""
    resp = save(client, site())
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert "ecos_version" not in m


def test_ecos_version_survives_edit_resave(client: TestClient, tmp_path: Path):
    """A re-save carrying the pin keeps it — the form now round-trips
    the loaded value, so editing a site no longer erases the pin."""
    assert save(client, site(ecos_version="9.7.2.1_110353")).status_code == 200
    edit = client.put("/api/sites/RVB1",
                      json={"sites": [site(ecos_version=" 9.7.2.1_110353 ")]})
    assert edit.status_code == 200, edit.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["ecos_version"] == "9.7.2.1_110353"   # trimmed, not dropped


# ----------------------------------------------------------- collision checks
def test_lan_collision_with_seed(client: TestClient, tmp_path: Path):
    body = {"sites": [site(lan_cidr="192.168.253.0/24", vlan=253, code="COL1")]}
    validated = client.post("/api/validate", json=body).json()
    assert validated["valid"] is False
    msgs = validated["errors"]["0"]["lan_cidr"]
    assert any("reserved subnet 192.168.253.0/24" in m for m in msgs)

    # Save refuses the batch too (no partial write)
    resp = save(client, site(lan_cidr="192.168.253.0/24", vlan=253, code="COL1"))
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


@pytest.mark.parametrize(("code", "octet"), [("SPR1", 248), ("SUN1", 249)])
@pytest.mark.parametrize("source", ["unifi", "orchestrator"])
def test_retired_subnet_live_claim_blocks_reuse(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    code: str, octet: int, source: str,
):
    from app import main

    cidr = f"192.168.{octet}.0/24"
    occupied = [{"cidr": cidr, "source": source, "label": "Live claim"}]
    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "options": {"mist_codes": [], "orchestrator_codes": []},
        "code_claims": [], "code_inventory_complete": True,
        "occupied": occupied, "lan_complete": True, "identity_complete": True,
        "verified": {},
    })
    monkeypatch.setattr(main.OPTIONS, "lan_evidence", lambda *args, **kwargs: {
        "occupied": occupied, "lan_complete": True,
    })
    picker = client.get("/api/validate/lan", params={"cidr": cidr}).json()
    assert picker["verdict"] == "OCCUPIED"
    assert picker["conflicts"][0]["source"] == source
    candidate = site(code=code, lan_cidr=cidr, vlan=octet)
    for response in (client.post("/api/validate", json={"sites": [candidate]}),
                     save(client, candidate)):
        body = response.json()
        assert not body["valid"]
        assert any("Live claim" in message for message in body["errors"]["0"]["lan_cidr"])
    assert not (tmp_path / "sites" / f"{code}.json").exists()


@pytest.mark.parametrize(("code", "octet"), [("SPR1", 248), ("SUN1", 249)])
def test_retired_subnet_incomplete_inventory_blocks_reuse(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    code: str, octet: int,
):
    from app import main

    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "options": {"mist_codes": [], "orchestrator_codes": []},
        "code_claims": [], "code_inventory_complete": True,
        "occupied": [], "lan_complete": False, "identity_complete": True,
        "verified": {},
    })
    monkeypatch.setattr(main.OPTIONS, "lan_evidence", lambda *args, **kwargs: {
        "occupied": [], "lan_complete": False,
    })
    cidr = f"192.168.{octet}.0/24"
    assert client.get("/api/validate/lan", params={"cidr": cidr}).json()["verdict"] == "UNKNOWN"
    candidate = site(code=code, lan_cidr=cidr, vlan=octet)
    for response in (client.post("/api/validate", json={"sites": [candidate]}),
                     save(client, candidate)):
        assert main.LAN_UNKNOWN in response.json()["errors"]["0"]["lan_cidr"]
    assert not (tmp_path / "sites" / f"{code}.json").exists()


@pytest.mark.parametrize(("code", "octet"), [("SPR1", 248), ("SUN1", 249)])
def test_retired_code_orchestrator_claim_blocks_reuse(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    code: str, octet: int,
):
    from app import main

    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "options": {"mist_codes": [], "orchestrator_codes": [code]},
        "code_claims": [{"source": "orchestrator", "site_code": code, "owner_code": code}],
        "code_inventory_complete": True, "occupied": [], "lan_complete": True,
        "identity_complete": True, "verified": {},
    })
    candidate = site(code=code, lan_cidr=f"192.168.{octet}.0/24", vlan=octet)
    for response in (client.post("/api/validate", json={"sites": [candidate]}),
                     save(client, candidate)):
        assert any("already exists on an Orchestrator appliance" in message
                   for message in response.json()["errors"]["0"]["code"])
    assert not (tmp_path / "sites" / f"{code}.json").exists()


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
        ("YOD1", "already taken"),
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


@pytest.mark.parametrize(("code", "octet"), [("SPR1", 248), ("SUN1", 249)])
def test_stale_code_reuse_requires_complete_mist_inventory(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    code: str, octet: int,
):
    """SPR1/SUN1 are stale code reservations: live inventory must verify reuse."""
    from app import main
    from app.validate import RESERVED_SUBNETS, SEED_SUBNETS, SEED_TAKEN_CODES, load_seed

    evidence_events: list[tuple[str, bool]] = []

    def complete_snapshot(_data_dir, *, validation=False):
        evidence_events.append(("snapshot", True))
        return {
            "options": {"mist_codes": [], "orchestrator_codes": []},
            "code_claims": [],
            "code_inventory_complete": True,
            "occupied": [],
            "lan_complete": True,
            "identity_complete": True,
            "verified": {},
        }

    monkeypatch.setattr(main.OPTIONS, "snapshot", complete_snapshot)
    build_manifest = main.build_manifest

    def build_after_inventory(candidate):
        assert evidence_events[-1] == ("snapshot", True)
        return build_manifest(candidate)

    monkeypatch.setattr(main, "build_manifest", build_after_inventory)
    candidate = site(code=code, lan_cidr=f"192.168.{octet}.0/24", vlan=octet)
    validated = client.post("/api/validate", json={"sites": [candidate]}).json()
    assert validated["valid"] is True, validated["errors"]
    assert save(client, candidate).status_code == 200
    assert evidence_events == [("snapshot", True), ("snapshot", True)]
    assert (tmp_path / "sites" / f"{code}.json").is_file()

    seed = load_seed(tmp_path)
    assert not ({"SPR1", "SUN1"} & set(SEED_TAKEN_CODES))
    assert not ({"SPR1", "SUN1"} & set(seed["taken_codes"]))
    assert not ({"SPR1", "SUN1"} & set(json.loads(
        (PROJECT_ROOT / "data" / "seed.json").read_text(encoding="utf-8")
    )["taken_codes"]))
    assert [entry["cidr"] for entry in seed["subnets"]] == [
        entry["cidr"] for entry in SEED_SUBNETS
    ]
    assert [entry["cidr"] for entry in RESERVED_SUBNETS] == [
        "192.168.254.0/24", "192.168.2.0/24", "192.168.92.0/24",
        "192.168.93.0/24", "169.254.0.0/16",
    ]


@pytest.mark.parametrize(("code", "octet"), [("SPR1", 248), ("SUN1", 249)])
def test_stale_code_inventory_collision_blocks_validate_and_save(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    code: str, octet: int,
):
    from app import main

    def complete_snapshot(_data_dir, *, validation=False):
        return {
            "options": {"mist_codes": [code], "orchestrator_codes": []},
            "code_claims": [],
            "code_inventory_complete": True,
            "occupied": [],
            "lan_complete": True,
            "identity_complete": True,
            "verified": {},
        }

    monkeypatch.setattr(main.OPTIONS, "snapshot", complete_snapshot)
    candidate = site(code=code, lan_cidr=f"192.168.{octet}.0/24", vlan=octet)
    validated = client.post("/api/validate", json={"sites": [candidate]}).json()
    assert validated["valid"] is False
    assert any("already exists in Mist" in message
               for message in validated["errors"]["0"]["code"])

    saved = save(client, candidate)
    assert saved.status_code == 400
    assert any("already exists in Mist" in message
               for message in saved.json()["errors"]["0"]["code"])
    assert not (tmp_path / "sites" / f"{code}.json").exists()


@pytest.mark.parametrize(("code", "octet"), [("SPR1", 248), ("SUN1", 249)])
def test_stale_code_without_complete_inventory_is_unverified(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    code: str, octet: int,
):
    """Missing live evidence is not treated as either free or statically taken."""
    from app import main

    def incomplete_snapshot(_data_dir, *, validation=False):
        return {
            "options": {},
            "code_claims": [],
            "code_inventory_complete": False,
            "occupied": [],
            "lan_complete": True,
            "identity_complete": False,
            "verified": {},
        }

    monkeypatch.setattr(main.OPTIONS, "snapshot", incomplete_snapshot)
    candidate = site(code=code, lan_cidr=f"192.168.{octet}.0/24", vlan=octet)
    expected = "Cannot verify site identity because Mist inventory is incomplete"

    validated = client.post("/api/validate", json={"sites": [candidate]}).json()
    assert validated["valid"] is False
    assert expected in validated["errors"]["0"]["code"]

    saved = save(client, candidate)
    assert saved.status_code == 400
    assert expected in saved.json()["errors"]["0"]["code"]
    assert not (tmp_path / "sites" / f"{code}.json").exists()


@pytest.mark.parametrize(("claims", "codes", "allowed"), [
    ([{"source": "orchestrator", "site_code": "spr1"}], ["SPR1"], False),
    ([], ["spr1"], False),
    (None, ["SPR1"], False),
    ([{"source": "orchestrator", "site_code": "SPR1"}], [], False),
    ([{"source": "orchestrator", "site_code": "SPR1", "owner_code": "OTHER"}], ["SPR1"], False),
    ([{"source": "orchestrator", "site_code": "spr1", "owner_code": "SPR1"}], ["SPR1"], True),
    ([{"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"}] * 2,
     ["SPR1", "SPR1"], True),
    ([{"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"},
      {"source": "orchestrator", "site_code": "SPR1"}], ["SPR1", "SPR1"], False),
    ([{"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"}],
     ["SPR1", "SPR1"], False),
    ([{"source": "unifi", "site_code": "SPR1", "owner_code": "SPR1"}], ["SPR1"], False),
])
@pytest.mark.parametrize("editing", [False, True])
def test_orchestrator_code_claims_gate_validate_and_save(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    claims, codes, allowed: bool, editing: bool,
):
    from app import main

    candidate = site(code="SPR1")
    path = tmp_path / "sites" / "SPR1.json"
    if editing:
        assert save(client, candidate).status_code == 200
    before = path.read_bytes() if path.exists() else None
    candidate["notes"] = "updated"
    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "options": {"mist_codes": [], "orchestrator_codes": codes},
        "code_claims": claims,
        "occupied": [],
        "lan_complete": True,
        "identity_complete": True,
        "code_inventory_complete": True,
        "verified": {},
    })
    admitted = editing and allowed
    validated = client.post("/api/validate" + ("?exclude=SPR1" if editing else ""),
                            json={"sites": [candidate]})
    saved = (client.put("/api/sites/SPR1", json={"sites": [candidate]})
             if editing else save(client, candidate))
    assert saved.status_code == (200 if admitted else 400), saved.text
    for response in (validated, saved):
        body = response.json()
        assert body["valid"] is admitted, body
        if not admitted:
            assert any("already exists on an Orchestrator appliance" in message
                       for message in body["errors"]["0"]["code"])
            assert set(body["errors"]["0"]) == {"code"}
    if admitted:
        assert json.loads(path.read_text())["site"]["notes"] == "updated"
    else:
        assert (path.read_bytes() if path.exists() else None) == before


@pytest.mark.parametrize("completeness", [{}, {"code_inventory_complete": False},
                                         {"code_inventory_complete": None},
                                         {"code_inventory_complete": 1}])
def test_orchestrator_code_inventory_must_be_explicitly_complete(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, completeness,
):
    from app import main

    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "options": {"mist_codes": [], "orchestrator_codes": []},
        "code_claims": [], "occupied": [], "lan_complete": True,
        "identity_complete": True, "verified": {}, **completeness,
    })
    candidates = [site(code="SPR1"), site(code="SUN1", lan_cidr="192.168.41.0/24", vlan=41)]
    for response in (client.post("/api/validate", json={"sites": candidates}),
                     save(client, *candidates)):
        body = response.json()
        assert not body["valid"]
        for index in ("0", "1"):
            assert body["errors"][index]["code"] == [
                "Cannot verify site code availability because Orchestrator inventory is incomplete"
            ]
    assert response.status_code == 400
    assert not list((tmp_path / "sites").glob("*.json"))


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
    """Legacy ``edge_ha: false`` input -> standalone (issue #9 mapping)."""
    resp = save(client, site(
        code="SG1", name="Single Gateway", edge_ha=False,
        lan_cidr="192.168.100.0/24", vlan=100,
        # junk in EC02/VRRP fields must be silently dropped, not validated
        ec02_ip="not-an-ip", vrrp_group=99999, ec02_priority=500,
    ))
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/SG1/manifest").json()

    assert list(m.keys()) == MANIFEST_KEYS
    assert m["schema_version"] == 2
    assert m["deployment_type"] == "standalone"
    assert m["edge_ha"] is False
    assert m["lan"]["ec02_ip"] is None
    assert m["lan"]["gateway"] == "192.168.100.1"
    assert m["lan"]["ec01_ip"] == "192.168.100.1"
    assert m["vrrp"] is None
    # everything else still present
    assert m["site"]["code"] == "SG1"
    assert m["mist_onboarding"] is True

    stored = json.loads((tmp_path / "sites" / "SG1.json").read_text())
    assert stored["vrrp"] is None and stored["lan"]["ec02_ip"] is None
    assert stored["deployment_type"] == "standalone"


# --------------------------------------------- deployment_type (issue #9)
def test_manifest_shape_all_three_deployment_types(client: TestClient,
                                                   tmp_path: Path):
    # 1) edge_ha (default): both appliances, lan-side VRRP instance
    assert save(client, site()).status_code == 200
    edge = client.get("/api/sites/RVB1/manifest").json()
    assert list(edge.keys()) == MANIFEST_KEYS
    assert edge["deployment_type"] == "edge_ha" and edge["edge_ha"] is True
    assert edge["lan"]["ec02_ip"] == "192.168.40.3"
    assert edge["vrrp"]["instances"][0]["side"] == "lan"

    # 2) traditional_ha: ec02 kept, derived edge_ha is False, wan instances
    trad = site(
        code="PIT2", name="Pittsgrove Yard", lan_cidr="192.168.50.0/24",
        vlan=50, deployment_type="traditional_ha",
        vrrp={"instances": [
            {"side": "wan", "vlan": 10, "vip": "10.254.0.1"},   # group -> vlan
            {"side": "wan", "vlan": 11, "vip": "10.254.0.10", "group": 11},
        ]},
    )
    assert save(client, trad).status_code == 200, trad
    m = client.get("/api/sites/PIT2/manifest").json()
    assert list(m.keys()) == MANIFEST_KEYS
    assert m["schema_version"] == 2
    assert m["deployment_type"] == "traditional_ha"
    assert m["edge_ha"] is False  # derived: true only for edge_ha
    assert m["lan"]["ec02_ip"] == "192.168.50.3"
    assert m["vrrp"] == {
        "instances": [
            {"side": "wan", "vlan": 10, "vip": "10.254.0.1", "group": 10},
            {"side": "wan", "vlan": 11, "vip": "10.254.0.10", "group": 11},
        ],
        "ec01_priority": 200,
        "ec02_priority": 128,
    }

    # 3) standalone: vrrp + ec02 dropped entirely (even if provided)
    single = site(
        code="SGL2", name="Single Appliance", lan_cidr="192.168.60.0/24",
        vlan=60, deployment_type="standalone", ec02_ip="not-an-ip",
        vrrp={"instances": [{"side": "lan", "vlan": 999, "vip": "9.9.9.9"}]},
    )
    assert save(client, single).status_code == 200, single
    s = client.get("/api/sites/SGL2/manifest").json()
    assert list(s.keys()) == MANIFEST_KEYS
    assert s["deployment_type"] == "standalone" and s["edge_ha"] is False
    assert s["vrrp"] is None
    assert s["lan"]["ec02_ip"] is None
    stored = json.loads((tmp_path / "sites" / "SGL2.json").read_text())
    assert stored["vrrp"] is None and stored["lan"]["ec02_ip"] is None

    # the saved-sites feed carries the deployment type too
    rows = {r["code"]: r for r in client.get("/api/sites").json()["sites"]}
    assert rows["RVB1"]["deployment_type"] == "edge_ha"
    assert rows["PIT2"]["deployment_type"] == "traditional_ha"
    assert rows["SGL2"]["deployment_type"] == "standalone"


def test_legacy_edge_ha_boolean_maps_to_deployment_type(client: TestClient):
    """``edge_ha`` bool is legacy input: true -> edge_ha, false -> standalone,
    and an explicit deployment_type always wins over it."""
    assert save(client, site(
        code="LEG1", edge_ha=False, lan_cidr="192.168.70.0/24", vlan=70,
    )).status_code == 200
    m = client.get("/api/sites/LEG1/manifest").json()
    assert m["deployment_type"] == "standalone" and m["edge_ha"] is False

    assert save(client, site(
        code="LEG2", edge_ha=True, lan_cidr="192.168.71.0/24", vlan=71,
    )).status_code == 200
    m = client.get("/api/sites/LEG2/manifest").json()
    assert m["deployment_type"] == "edge_ha" and m["edge_ha"] is True

    # explicit deployment_type beats a contradicting legacy boolean
    assert save(client, site(
        code="LEG3", deployment_type="traditional_ha", edge_ha=True,
        lan_cidr="192.168.72.0/24", vlan=72,
    )).status_code == 200
    m = client.get("/api/sites/LEG3/manifest").json()
    assert m["deployment_type"] == "traditional_ha" and m["edge_ha"] is False

    assert save(client, site(
        code="LEG4", deployment_type="edge_ha", edge_ha=False,
        lan_cidr="192.168.73.0/24", vlan=73,
    )).status_code == 200
    m = client.get("/api/sites/LEG4/manifest").json()
    assert m["deployment_type"] == "edge_ha" and m["edge_ha"] is True

    # unknown deployment_type is a hard 422, not a silent coercion
    bad = site(deployment_type="active_active",
               lan_cidr="192.168.74.0/24", vlan=74, code="LEG5")
    assert save(client, bad).status_code == 422


def test_vrrp_multi_instance_validation(client: TestClient):
    """>= 1 instance with a valid IPv4 VIP for HA types; group defaults to
    vlan; priorities come from the vrrp block."""
    pitt1_style = site(
        code="TRD1", deployment_type="traditional_ha",
        lan_cidr="192.168.80.0/24", vlan=80,
        vrrp={
            "instances": [
                {"side": "wan", "vlan": 10, "vip": "10.254.0.1"},
                {"side": "wan", "vlan": 11, "vip": "10.254.0.10"},
                {"side": "lan", "vlan": 80, "vip": "192.168.80.1", "group": 80},
            ],
            "ec01_priority": 150,
            "ec02_priority": 100,
        },
    )
    validated = client.post("/api/validate", json={"sites": [pitt1_style]}).json()
    assert validated["valid"] is True, validated
    assert save(client, pitt1_style).status_code == 200
    m = client.get("/api/sites/TRD1/manifest").json()
    assert [i["group"] for i in m["vrrp"]["instances"]] == [10, 11, 80]
    assert m["vrrp"]["ec01_priority"] == 150
    assert m["vrrp"]["ec02_priority"] == 100

    # missing / invalid vrrp payloads are rejected per instance.
    # (Empty instances / vrrp=None now DERIVE a default lan instance —
    # see test_v1_ha_payload_derives_default_vrrp_instance.)
    bad_cases = [
        # blank vip
        dict(vrrp={"instances": [{"side": "wan", "vlan": 10, "vip": ""}]}),
        # not an IPv4
        dict(vrrp={"instances": [{"side": "wan", "vlan": 10, "vip": "999.1.1.1"}]}),
        # IPv6 is not accepted either
        dict(vrrp={"instances": [{"side": "wan", "vlan": 10, "vip": "::1"}]}),
        # blank / out-of-range vlan
        dict(vrrp={"instances": [{"side": "lan", "vlan": None, "vip": "10.0.0.1"}]}),
        dict(vrrp={"instances": [{"side": "lan", "vlan": 5000, "vip": "10.0.0.1"}]}),
        # explicit group out of range
        dict(vrrp={"instances": [
            {"side": "lan", "vlan": 80, "vip": "10.0.0.1", "group": 70000}]}),
        # priority out of range inside the vrrp block
        dict(vrrp={"instances": [{"side": "lan", "vlan": 80, "vip": "10.0.0.1"}],
                  "ec01_priority": 300}),
    ]
    for i, bad in enumerate(bad_cases):
        payload = site(
            code=f"BAD{i}", lan_cidr=f"192.168.{180 + i}.0/24", vlan=180 + i,
            **bad,
        )
        validated = client.post("/api/validate", json={"sites": [payload]}).json()
        assert validated["valid"] is False, bad
        fields = set(validated["errors"]["0"])
        assert {"vrrp", "ec01_priority"} & fields, (bad, fields)
        assert save(client, payload).status_code == 400, bad

    # unknown side is rejected by the schema (422)
    wrong_side = site(
        code="SIDE", lan_cidr="192.168.199.0/24", vlan=199,
        vrrp={"instances": [{"side": "dmz", "vlan": 10, "vip": "10.0.0.1"}]},
    )
    assert save(client, wrong_side).status_code == 422

    # a half-filled HA card reports a field error, not a 422
    blank_vlan = site(
        code="BLNK", lan_cidr="192.168.198.0/24", vlan=198,
        vrrp={"instances": [{"side": "lan", "vlan": None, "vip": "10.0.0.1"}]},
    )
    resp = client.post("/api/validate", json={"sites": [blank_vlan]}).json()
    assert resp["valid"] is False
    assert any("VLAN is required" in m for m in resp["errors"]["0"]["vrrp"])


def test_standalone_drops_vrrp_and_ec02(client: TestClient, tmp_path: Path):
    """Standalone never validates or emits vrrp/ec02 — any junk is dropped."""
    resp = save(client, site(
        code="ALN1", deployment_type="standalone",
        lan_cidr="192.168.90.0/24", vlan=90,
        ec02_ip="junk", vrrp_group=99999, ec01_priority=999, ec02_priority=999,
        vrrp={"instances": [{"side": "wan", "vlan": None, "vip": ""}]},
    ))
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/ALN1/manifest").json()
    assert m["deployment_type"] == "standalone"
    assert m["edge_ha"] is False
    assert m["vrrp"] is None
    assert m["lan"]["ec02_ip"] is None
    assert m["lan"]["ec01_ip"] == "192.168.90.1"
    # ids/license warning logic is unchanged for every deployment type
    warned = client.post("/api/validate", json={"sites": [site(
        code="ALN2", deployment_type="standalone",
        lan_cidr="192.168.91.0/24", vlan=91,
        ids_mode="ips_inline", advanced_security_license=False,
    )]}).json()
    assert warned["valid"] is True
    assert "ids_mode" in warned["warnings"]["0"]


@pytest.mark.parametrize("ec01", ["192.168.90.1", "192.168.90.2", None])
def test_standalone_gateway_is_saved_as_ec01(client: TestClient, ec01):
    payload = site(code="ALN1", deployment_type="standalone",
                   lan_cidr="192.168.90.0/24", vlan=90,
                   gateway_ip="192.168.90.1", ec01_ip=ec01)
    assert client.post("/api/validate", json={"sites": [payload]}).json()["valid"]
    response = save(client, payload)
    assert response.status_code == 200, response.text
    lan = client.get("/api/sites/ALN1/manifest").json()["lan"]
    assert (lan["gateway"], lan["ec01_ip"], lan["ec02_ip"]) == (
        "192.168.90.1", "192.168.90.1", None)


def test_standalone_custom_gateway_is_saved_as_ec01(client: TestClient):
    payload = site(code="ALN1", deployment_type="standalone",
                   lan_cidr="192.168.90.0/24", vlan=90,
                   gateway_ip="192.168.90.9", ec01_ip="192.168.90.2")
    response = save(client, payload)
    assert response.status_code == 200, response.text
    lan = client.get("/api/sites/ALN1/manifest").json()["lan"]
    assert lan["gateway"] == lan["ec01_ip"] == "192.168.90.9"


def test_ha_gateway_conflict_still_rejected(client: TestClient):
    payload = site(gateway_ip="192.168.40.1", ec01_ip="192.168.40.1")
    result = client.post("/api/validate", json={"sites": [payload]}).json()
    assert not result["valid"]
    assert "ec01_ip" in result["errors"]["0"]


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


@pytest.mark.parametrize("evidence", [
    "execute", "artifact", "deployed_devices",
    "mac_assignment_complete", "mac_assignment_pending",
])
def test_delete_owned_record_requires_completed_decommission(client, tmp_path, evidence):
    from app import instances

    assert save(client, site()).status_code == 200
    manifest = tmp_path / "sites/RVB1.json"
    instance_path = tmp_path / "sites/.instances/RVB1.json"
    instance = instances.read_instance(tmp_path, "RVB1")
    if evidence in ("execute", "artifact"):
        directory = tmp_path / "builds/RVB1-20261218T000000Z"
        directory.mkdir(parents=True)
        if evidence == "artifact":
            (directory / "mist-site-execute.json").write_text(json.dumps({
                "site": {"site_id": "owned-site"}}))
        (tmp_path / "builds/failed-build.json").write_text(json.dumps({
            "build_id": "failed-build", "code": "RVB1",
            "site_instance_id": instance["instance_id"], "dry_run": False,
            "status": "failed", "out_dir": str(directory),
        }))
    elif evidence == "deployed_devices":
        instances.remember_devices(tmp_path, "RVB1", instance["instance_id"],
                                   [["19.NE", "serial", "Riverbend-EC01"]])
    else:
        instance[evidence] = False
        instance_path.write_text(json.dumps(instance))
    before = manifest.read_bytes(), instance_path.read_bytes()
    response = client.delete("/api/sites/RVB1")
    assert response.status_code == 409, response.text
    assert "decommission" in response.json()["detail"]
    assert (manifest.read_bytes(), instance_path.read_bytes()) == before

    job = tmp_path / "decommissions/RVB1-done/teardown.json"
    job.parent.mkdir(parents=True)
    digest = hashlib.sha256(instance_path.read_bytes()).hexdigest()
    job.write_text(json.dumps({"code": "OTHER", "status": "done",
                               "final_verification": True,
                               "instance_digest": digest}))
    assert client.delete("/api/sites/RVB1").status_code == 409
    job.write_text(json.dumps({"code": "RVB1", "status": "done",
                               "final_verification": True}))
    assert client.delete("/api/sites/RVB1").status_code == 409
    for invalid_digest in (None, "", 123, "outdated-digest"):
        job.write_text(json.dumps({"code": "RVB1", "status": "done",
                                   "final_verification": True,
                                   "instance_digest": invalid_digest}))
        assert client.delete("/api/sites/RVB1").status_code == 409
    assert (manifest.read_bytes(), instance_path.read_bytes()) == before
    for verification in ({}, {"final_verification": False},
                         {"final_verification": "true"}, {"final_verification": 1},
                         {"final_verification": None}):
        job.write_text(json.dumps({"code": "RVB1", "status": "done",
                                   "instance_digest": digest, **verification}))
        assert client.delete("/api/sites/RVB1").status_code == 409
        assert (manifest.read_bytes(), instance_path.read_bytes()) == before
    job.write_text(json.dumps({"code": "RVB1", "status": "done",
                               "final_verification": True,
                               "instance_digest": digest}))
    response = client.delete("/api/sites/RVB1")
    assert response.status_code == 409, response.text
    assert (manifest.read_bytes(), instance_path.read_bytes()) == before


@pytest.mark.parametrize("evidence", [
    "execute", "deployed_devices",
])
def test_delete_owned_recreated_site_requires_current_decommission_digest(
        client, tmp_path, evidence):
    from app import instances

    assert save(client, site()).status_code == 200
    manifest = tmp_path / "sites/RVB1.json"
    instance_path = tmp_path / "sites/.instances/RVB1.json"
    previous_instance = instances.read_instance(tmp_path, "RVB1")
    previous_digest = hashlib.sha256(instance_path.read_bytes()).hexdigest()
    job = tmp_path / "decommissions/RVB1-done/teardown.json"
    job.parent.mkdir(parents=True)
    job.write_text(json.dumps({"code": "RVB1", "status": "done",
                               "final_verification": True,
                               "instance_digest": previous_digest}))
    assert client.delete("/api/sites/RVB1").status_code == 200
    assert save(client, site()).status_code == 200
    instance = instances.read_instance(tmp_path, "RVB1")
    assert instance["instance_id"] != previous_instance["instance_id"]
    if evidence == "execute":
        directory = tmp_path / "builds"
        directory.mkdir(exist_ok=True)
        (directory / "failed-build.json").write_text(json.dumps({
            "build_id": "failed-build", "code": "RVB1",
            "site_instance_id": instance["instance_id"], "dry_run": False,
            "status": "failed",
        }))
    else:
        instances.remember_devices(tmp_path, "RVB1", instance["instance_id"],
                                   [["19.NE", "serial", "Riverbend-EC01"]])
    before = manifest.read_bytes(), instance_path.read_bytes()
    digest = hashlib.sha256(before[1]).hexdigest()
    assert digest != previous_digest
    response = client.delete("/api/sites/RVB1")
    assert response.status_code == 409, response.text
    assert "decommission" in response.json()["detail"]
    assert (manifest.read_bytes(), instance_path.read_bytes()) == before

    job.write_text(json.dumps({"code": "RVB1", "status": "done",
                               "final_verification": True,
                               "instance_digest": digest}))
    response = client.delete("/api/sites/RVB1")
    assert response.status_code == 409, response.text
    assert (manifest.read_bytes(), instance_path.read_bytes()) == before


@pytest.mark.parametrize("record_type", ["dry_run", "previous_instance"])
def test_delete_ignores_builds_without_current_execute_ownership(client, tmp_path, record_type):
    from app import instances

    assert save(client, site()).status_code == 200
    instance = instances.read_instance(tmp_path, "RVB1")
    directory = tmp_path / "builds"
    directory.mkdir(exist_ok=True)
    (directory / "old.json").write_text(json.dumps({
        "build_id": "old", "code": "RVB1",
        "site_instance_id": (instance["instance_id"] if record_type == "dry_run"
                             else "previous-instance"),
        "dry_run": record_type == "dry_run",
    }))
    assert client.delete("/api/sites/RVB1").status_code == 200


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


@pytest.mark.real_geocoder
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


@pytest.mark.real_geocoder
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


# ------------------------------ test-run removal (issue #33 chunk 10)
def test_testrun_endpoints_are_gone(client: TestClient,
                                    tmp_path: Path) -> None:
    """The dispatch-queue flow was removed (consumer check found no reader
    of the queue anywhere — repo, deployed CT host, crontab; see
    docs/build-api.md): every former route is now a plain 404 and no
    job file is ever written."""
    assert save(client, site()).status_code == 200
    assert client.post("/api/sites/RVB1/testrun").status_code == 404
    assert client.get("/api/testruns").status_code == 404
    assert client.get(
        "/api/testruns/0123456789abcdef0123456789abcdef"
    ).status_code == 404
    # nothing was created by the attempts
    assert not (tmp_path / "dispatch").exists()
    assert not (tmp_path / "testruns").exists()


# -------------------------------------------- review-gate regression (2026-12)
def test_geocode_address_over_300_is_422(client: TestClient):
    """Review finding 1: oversized addresses are rejected before any I/O."""
    resp = client.post("/api/geocode", json={"address": "x" * 301})
    assert resp.status_code == 422


@pytest.mark.real_geocoder
def test_geocache_type_corrupt_entry_refetches(client: TestClient, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch):
    """Review finding 2: a type-corrupt cache entry (lat not a number) is
    treated as a miss — the address is re-fetched and the cache repaired."""
    from app import geocode as geocode_module

    address = "42 Canal Rd, Riverbend, OH"
    key = geocode_module.normalize(address)
    cache = tmp_path / "geocache.json"
    cache.write_text(json.dumps({key: {"lat": "not-a-number", "lng": -84.2}}),
                     encoding="utf-8")
    fetched: list[str] = []

    def fake_fetch(addr: str):
        fetched.append(addr)
        return {"lat": 39.5, "lng": -84.2,
                "display_name": "42 Canal Rd, Riverbend, OH",
                "provenance": geocode_module.PROVENANCE}

    monkeypatch.setattr(geocode_module, "_fetch", fake_fetch)
    resp = client.post("/api/geocode", json={"address": address})
    assert resp.status_code == 200, resp.text
    assert resp.json()["lat"] == 39.5
    assert fetched == [address]  # cache miss triggered a real (fake) fetch
    repaired = json.loads(cache.read_text(encoding="utf-8"))
    assert repaired[key]["lat"] == 39.5  # bad entry overwritten


def test_lan_vip_outside_lan_subnet_rejected(client: TestClient):
    """Review finding 3: a lan-side VIP must live inside the LAN subnet."""
    payload = {"sites": [site(lan_cidr="192.168.41.0/24", vlan=41,
                              vrrp={"instances": [
                                  {"side": "lan", "vlan": 41, "vip": "10.9.9.9"}
                              ]})]}
    resp = client.post("/api/sites", json=payload)
    assert resp.status_code == 400
    assert any("inside the LAN subnet" in e for e in resp.json()["errors"]["0"]["vrrp"])


def test_v1_ha_payload_derives_default_vrrp_instance(client: TestClient):
    """Review finding 5: bare v1 HA payloads (no vrrp.instances) keep saving
    with a derived default lan instance (group from legacy vrrp_group)."""
    v1_site = site(code="V1TST", lan_cidr="192.168.42.0/24", vlan=42,
                   vrrp_group=42, vrrp=None)
    resp = client.post("/api/sites", json={"sites": [v1_site]})
    assert resp.status_code == 200, resp.text
    manifest = client.get("/api/sites/V1TST/manifest").json()
    assert manifest["deployment_type"] == "edge_ha"
    assert manifest["vrrp"]["instances"] == [
        {"side": "lan", "vlan": 42, "vip": "192.168.42.1", "group": 42}
    ]
    client.delete("/api/sites/V1TST")


# ----------------------------- appliance tags (chunk-3 app follow-up)
def _keys_with_appliance_tags() -> list:
    """The manifest key contract with ``appliance_tags`` spliced in (it
    sits right after ``wan_labels``, grouped with the appliance keys)."""
    keys = list(MANIFEST_KEYS)
    keys.insert(keys.index("wan_labels") + 1, "appliance_tags")
    return keys


def test_appliance_tags_save_manifest_listing_round_trip(
        client: TestClient, tmp_path: Path):
    """Save a site with tags -> GET manifest, the stored JSON and the
    saved-sites listing row all carry them; a PUT edit round-trips new
    values; a full-replace edit without the key removes the tags."""
    resp = save(client, site(
        appliance_tags={"ec01": "RVB1-EC01", "ec02": "RVB1-EC02"}))
    assert resp.status_code == 200, resp.text

    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["appliance_tags"] == {"ec01": "RVB1-EC01", "ec02": "RVB1-EC02"}
    # key order contract: spliced after wan_labels, nothing else moves
    assert list(m.keys()) == _keys_with_appliance_tags()

    stored = json.loads((tmp_path / "sites" / "RVB1.json").read_text())
    assert stored["appliance_tags"] == {"ec01": "RVB1-EC01", "ec02": "RVB1-EC02"}

    listing = client.get("/api/sites").json()["sites"]
    assert listing[0]["appliance_tags"] == {"ec01": "RVB1-EC01", "ec02": "RVB1-EC02"}

    # PUT edit: change one tag -> both round-trip
    edited = site(appliance_tags={"ec01": "RVB1-EC01", "ec02": "RVB1-EC02-B"})
    put = client.put("/api/sites/RVB1", json={"sites": [edited]})
    assert put.status_code == 200, put.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["appliance_tags"] == {"ec01": "RVB1-EC01", "ec02": "RVB1-EC02-B"}

    # full-replace edit without the key: the tags are gone again
    put = client.put("/api/sites/RVB1", json={"sites": [site()]})
    assert put.status_code == 200, put.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert list(m.keys()) == MANIFEST_KEYS
    assert "appliance_tags" not in m
    assert "appliance_tags" not in client.get("/api/sites").text


def test_appliance_tags_schema_is_tolerant(client: TestClient):
    """Unknown keys, blank values and stray whitespace are normalized;
    non-string values coerce; an all-empty mapping never emits the key."""
    save(client, site(
        appliance_tags={"ec01": "  RVB1-EC01  ", "ec02": "", "junk": "x"}))
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["appliance_tags"] == {"ec01": "RVB1-EC01"}

    # non-string values stringify
    save(client, site(code="TOL1", lan_cidr="192.168.44.0/24", vlan=44,
                      appliance_tags={"ec01": 12345}))
    m = client.get("/api/sites/TOL1/manifest").json()
    assert m["appliance_tags"] == {"ec01": "12345"}

    # all-blank mapping: the key simply never appears
    save(client, site(code="TOL2", lan_cidr="192.168.45.0/24", vlan=45,
                      appliance_tags={"ec01": "   ", "ec02": None}))
    m = client.get("/api/sites/TOL2/manifest").json()
    assert list(m.keys()) == MANIFEST_KEYS
    assert "appliance_tags" not in m


def test_appliance_tags_filtered_by_deployment(client: TestClient):
    """ec02 only ever survives for non-standalone deployments — the same
    appliance set the pipeline's BuildContext approves."""
    save(client, site(deployment_type="standalone",
                      appliance_tags={"ec01": "RVB1-EC01", "ec02": "RVB1-EC02"}))
    m = client.get("/api/sites/RVB1/manifest").json()
    assert m["appliance_tags"] == {"ec01": "RVB1-EC01"}

    # traditional_ha keeps both appliances
    save(client, site(
        code="TRD2", lan_cidr="192.168.46.0/24", vlan=46,
        deployment_type="traditional_ha",
        vrrp={"instances": [{"side": "wan", "vlan": 10, "vip": "10.254.0.1"}]},
        appliance_tags={"ec01": "TRD2-EC01", "ec02": "TRD2-EC02"}))
    m = client.get("/api/sites/TRD2/manifest").json()
    assert m["appliance_tags"] == {"ec01": "TRD2-EC01", "ec02": "TRD2-EC02"}


def test_manifest_without_tags_is_unchanged(client: TestClient):
    """Byte-parity guard: a site saved without tags renders exactly the
    pre-tag key set, key absent (never null), listing row unchanged."""
    resp = save(client, site())
    assert resp.status_code == 200, resp.text
    m = client.get("/api/sites/RVB1/manifest").json()
    assert list(m.keys()) == MANIFEST_KEYS
    assert "appliance_tags" not in m
    assert "appliance_tags" not in client.get("/api/sites").text
