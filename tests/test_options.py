"""Tests for the live option sources (issues #16, #17, #18).

Upstreams are ALWAYS stubbed: ``_no_real_network`` (autouse) fails any DNS
lookup or connection attempt, so a test that accidentally reaches for a real
Orchestrator/Mist/UniFi dies loudly instead of silently hanging CI.

Covered: TTL polling + last-good fallback + per-source status, the occupied
union (reserved + UniFi + saved), save-time rejection through both
``POST /api/validate`` and ``POST /api/sites``, 422 on a malformed cidr, and
the template-groups multi-select round-tripping through the API.
"""
from __future__ import annotations

import json
import shutil
import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]

SOURCES = ("orchestrator", "mist", "unifi")


# --------------------------------------------------------------- fixtures
@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """No network in CI: any socket use during a test fails the test."""

    def _refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError(
            "options test attempted real network I/O — upstreams must be stubbed"
        )

    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket, "getaddrinfo", _refuse)
    monkeypatch.setattr(socket, "gethostbyname", _refuse)


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    # credentials are never assumed present in CI
    for key in ("ORCH_HOST", "ORCH_API_KEY", "MIST_TOKEN", "MIST_ORG_ID",
                "UNIFI_HOST", "UNIFI_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    seed_src = PROJECT_ROOT / "data" / "seed.json"
    if seed_src.is_file():
        shutil.copy(seed_src, tmp_path / "seed.json")
    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


class FakeClock:
    """Deterministic monotonic clock so the TTL can be driven by hand."""

    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def stub_service(monkeypatch: pytest.MonkeyPatch, fetchers=None, ttl: float = 300.0,
                 clock: FakeClock | None = None):
    """Install an OptionsService built from stub fetchers as app.main.OPTIONS."""
    from app import main as main_module
    from app.options import OptionsService

    service = OptionsService(fetchers={**main_module.OPTIONS.fetchers, **(fetchers or {})}, ttl=ttl,
                             clock=clock or FakeClock())
    monkeypatch.setattr(main_module, "OPTIONS", service)
    return service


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
        "wan_labels": {"ec01": ["LOCAL_INET", "LOCAL_INET2"],
                       "ec02": ["LOCAL_INET2", "LOCAL_INET"]},
        "vrrp": {"instances": [
            {"side": "lan", "vlan": 40, "vip": "192.168.40.1"}]},
    }
    base.update(overrides)
    # Keep lan-adjacent fields self-consistent when a test moves the LAN
    # identity, unless the caller overrides them explicitly — otherwise
    # gateway/IPs/vrrp stay pinned to the 192.168.40.x baseline and the
    # app correctly rejects the payload for reasons the test never meant.
    if "lan_cidr" in overrides:
        octet = base["lan_cidr"].split(".")[2]
        for key, host in (("gateway", 1), ("ec01_ip", 2), ("ec02_ip", 3)):
            if key not in overrides:
                base[key] = f"192.168.{octet}.{host}"
        if "vrrp" not in overrides:
            base["vrrp"] = {"instances": [
                {"side": "lan", "vlan": base["vlan"], "vip": base["gateway"]}]}
    elif "vlan" in overrides and "vrrp" not in overrides:
        base["vrrp"] = {"instances": [
            {"side": "lan", "vlan": base["vlan"], "vip": base["gateway"]}]}
    return base


def unifi_fetcher(rows):
    def fetch() -> dict:
        return {"networks": list(rows)}
    return fetch


# ------------------------------------------------------ orch base URL
def test_fetch_orchestrator_full_url_host_never_doubles_scheme(
    monkeypatch: pytest.MonkeyPatch,
):
    """[Live 2026-12-09] ORCH_HOST in the CT .env is a FULL URL
    (https://...) exactly as pipeline.http treats it — the adapter must
    not prepend https:// again ("https://https://..." fails every call
    and the badge sits offline while the pipeline keeps working)."""
    import os

    import app.options as options_mod

    seen: list[str] = []

    class _Shim:
        def __init__(self, dry_run: bool = False) -> None:
            self.dry_run = dry_run

        def request(self, method, url, **kwargs):
            seen.append(url)
            return [{"regionName": "Default"}]

    monkeypatch.setenv("ORCH_HOST", "https://orch.example.com")
    monkeypatch.setenv("ORCH_API_KEY", "test-key")
    monkeypatch.setattr(options_mod, "HttpShim", _Shim)
    out = options_mod.fetch_orchestrator()
    assert seen, "the adapter must call at least one endpoint"
    for url in seen:
        assert url.startswith("https://orch.example.com/gms/rest"), url
        assert "https://https://" not in url, url
    assert out.get("regions") == ["Default"]

    # the bare-host form still gets the https:// prefix as before
    monkeypatch.setenv("ORCH_HOST", "orch.example.com")
    seen.clear()
    options_mod.fetch_orchestrator()
    assert seen[0].startswith("https://orch.example.com/gms/rest"), seen[0]


# ------------------------------------------------- polling / cache / status
def test_options_polling_ttl_cache_and_last_good(monkeypatch: pytest.MonkeyPatch):
    """First call fetches, the TTL window does not, expiry refetches, and a
    failed refetch keeps the last-good payload with status 'cached'."""
    clock = FakeClock()
    calls = {"n": 0}

    def flaky() -> dict:
        calls["n"] += 1
        if calls["n"] > 2:
            raise RuntimeError("orchestrator unreachable")
        return {"regions": ["NorthAmerica", "EMEA"]}

    service = stub_service(monkeypatch, {"orchestrator": flaky}, clock=clock)

    first = service.status("orchestrator")
    assert first["status"] == "live" and calls["n"] == 1
    assert service.options("orchestrator")["regions"] == ["NorthAmerica", "EMEA"]

    # inside the TTL: served from cache, no second upstream call
    clock.advance(60)
    assert service.status("orchestrator")["status"] == "live"
    assert calls["n"] == 1

    # past the TTL: refetch succeeds -> still live, now fetched twice
    clock.advance(300)
    assert service.status("orchestrator")["status"] == "live"
    assert calls["n"] == 2

    # past the TTL again: refetch FAILS -> cached + last-good payload intact
    clock.advance(300)
    cached = service.status("orchestrator")
    assert cached["status"] == "cached"
    assert "unreachable" in (cached["error"] or "")
    assert service.options("orchestrator")["regions"] == ["NorthAmerica", "EMEA"]

    # a later failure must not empty the dropdowns either
    clock.advance(300)
    assert service.status("orchestrator")["status"] == "cached"
    assert service.options("orchestrator")["regions"] == ["NorthAmerica", "EMEA"]


def test_offline_source_serves_static_fallback(monkeypatch: pytest.MonkeyPatch):
    """Never-answering source -> offline + static options, no exception."""

    def dead() -> dict:
        raise RuntimeError("no route to host")

    service = stub_service(monkeypatch, {"mist": dead})
    status = service.status("mist")
    assert status["status"] == "offline"
    assert "no route" in (status["error"] or "")
    # static fallback keeps the form usable instead of free text
    assert service.options("mist") == {"sites": [], "names": [], "codes": []}


def test_unconfigured_source_makes_no_network_call(client: TestClient,
                                                   monkeypatch: pytest.MonkeyPatch):
    """Default service, no env credentials -> every source offline, 200."""
    from app import main
    monkeypatch.setattr(main, "OPTIONS", main.OptionsService())
    resp = client.get("/api/options")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert not body["lan_complete"] and not body["identity_complete"]
    assert body["next_free"] == []
    assert set(body["sources"]) == set(SOURCES)
    for name in SOURCES:
        assert body["sources"][name]["status"] == "offline", name
    # dropdowns are still populated (static fallback), never empty
    assert body["options"]["orchestrator"]["regions"]
    assert body["options"]["orchestrator"]["template_groups"]
    assert body["static"]["countries"]


def test_option_secrets_never_reach_a_response(client: TestClient,
                                               monkeypatch: pytest.MonkeyPatch):
    """A credential that leaks into an upstream error is scrubbed to ***."""
    secret = "super-secret-token-abc123"
    monkeypatch.setenv("ORCH_API_KEY", secret)

    def leaky() -> dict:
        raise RuntimeError(f"401 for token {secret}")

    stub_service(monkeypatch, {"orchestrator": leaky})
    for url in ("/api/options", "/api/options/orchestrator"):
        resp = client.get(url)
        assert resp.status_code == 200, resp.text
        assert secret not in resp.text
        assert "***" in resp.text


def test_single_source_endpoint_and_unknown_source(client: TestClient,
                                                   monkeypatch: pytest.MonkeyPatch):
    stub_service(monkeypatch, {"unifi": unifi_fetcher(
        [{"name": "LAB", "vlan_id": 77, "ip_subnet": "192.168.77.0/24"}])})

    resp = client.get("/api/options/unifi")
    assert resp.status_code == 200
    body = resp.json()
    assert body["source"] == "unifi"
    assert body["status"] == "live"
    assert body["options"]["networks"][0]["ip_subnet"] == "192.168.77.0/24"

    assert client.get("/api/options/nonsense").status_code == 404
    assert client.get("/api/options/orchestrator").status_code == 200


# ------------------------------------------------------- occupied union (#18)
def test_validate_lan_names_the_owning_source(client: TestClient,
                                              monkeypatch: pytest.MonkeyPatch):
    """reserved / unifi / saved are all detected, each named in the reply."""
    stub_service(monkeypatch, {"unifi": unifi_fetcher(
        [{"name": "LAB-VLAN77", "vlan_id": 77, "ip_subnet": "192.168.77.0/24"}])})

    # saved source: persist one site first
    assert client.post("/api/sites", json={"sites": [site()]}).status_code == 200

    cases = {
        "192.168.254.0/24": "reserved",   # LAB-CORE, module constant
        "192.168.77.0/24": "unifi",       # live UniFi network
        "192.168.40.0/24": "saved",       # RVB1 on disk
    }
    for cidr, source in cases.items():
        resp = client.get("/api/validate/lan", params={"cidr": cidr})
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["valid"] is False, cidr
        assert {c["source"] for c in body["conflicts"]} == {source}, body
        assert source.lower() in " ".join(body["messages"]).lower(), body["messages"]
        assert body["conflicts"][0]["cidr"] == cidr

    # a genuinely free /24 comes back valid with no conflicts
    free = client.get("/api/validate/lan", params={"cidr": "192.168.200.0/24"}).json()
    assert free["valid"] is True and free["conflicts"] == []

    # next-free suggestions exclude every occupied range and stay in the
    # supernet (the engine returns first-free /24s, not a specific slot)
    suggestions = free["next_free"]
    assert suggestions, "expected next-free /24 suggestions"
    for taken in cases:
        assert taken not in suggestions
    import ipaddress as _ipa
    supernet = _ipa.IPv4Network("192.168.0.0/16")
    for cidr in suggestions:
        net = _ipa.IPv4Network(cidr)
        assert net.subnet_of(supernet), cidr
        assert not any(net.overlaps(_ipa.IPv4Network(t)) for t in cases), cidr


def test_validate_lan_422_on_malformed_cidr(client: TestClient):
    for bad in ("banana", "10.0.0.0/24", "192.168.50.0/25", "192.168.50.0/33", ""):
        resp = client.get("/api/validate/lan", params={"cidr": bad})
        assert resp.status_code == 422, (bad, resp.text)
        assert "detail" in resp.json()
    # missing parameter entirely is a 422 too
    assert client.get("/api/validate/lan").status_code == 422


def test_save_rejects_lan_overlapping_unifi_network(client: TestClient,
                                                    monkeypatch: pytest.MonkeyPatch):
    """The live union gates BOTH validate and save; nothing is persisted."""
    stub_service(monkeypatch, {"unifi": unifi_fetcher(
        [{"name": "LAB-VLAN77", "vlan_id": 77, "ip_subnet": "192.168.77.0/24"}])})

    payload = {"sites": [site(code="UFO1", lan_cidr="192.168.77.0/24", vlan=77)]}

    validated = client.post("/api/validate", json=payload).json()
    assert validated["valid"] is False
    msgs = validated["errors"]["0"]["lan_cidr"]
    assert any("UniFi network LAB-VLAN77" in m for m in msgs), msgs

    resp = client.post("/api/sites", json=payload)
    assert resp.status_code == 400
    assert any("UniFi network LAB-VLAN77" in m
               for m in resp.json()["errors"]["0"]["lan_cidr"])
    import os
    assert list(Path(os.environ["DATA_DIR"]).joinpath("sites").glob("*.json")) == []


def test_save_rejects_overlap_with_saved_and_reserved(client: TestClient):
    """Pre-existing gates still hold alongside the live union."""
    assert client.post("/api/sites", json={"sites": [site()]}).status_code == 200

    saved = client.post("/api/sites", json={"sites": [
        site(code="OTH1", lan_cidr="192.168.40.0/24", vlan=41)]})
    assert saved.status_code == 400
    assert any("saved site RVB1" in m
               for m in saved.json()["errors"]["0"]["lan_cidr"])

    reserved = client.post("/api/sites", json={"sites": [
        site(code="RSV1", lan_cidr="192.168.93.0/24", vlan=93)]})
    assert reserved.status_code == 400
    assert any("reserved subnet 192.168.93.0/24" in m
               for m in reserved.json()["errors"]["0"]["lan_cidr"])


def test_save_rejects_unifi_teleport_subnet(client: TestClient):
    """Issue #24: 192.168.2.0/24 is consumed by UniFi Teleport (never
    surfaced by the UniFi API) — the save gate must refuse it."""
    resp = client.post("/api/sites", json={"sites": [
        site(code="TLT1", lan_cidr="192.168.2.0/24", vlan=2)]})
    assert resp.status_code == 400
    assert any("UniFi Teleport" in m
               for m in resp.json()["errors"]["0"]["lan_cidr"])


def test_next_free_scans_top_down():
    """Issue #24: suggestions come from the TOP of the supernet so the
    picker reaches the lab's allocation region (248–254), not just the
    low octets."""
    from app.options import free_subnets
    out = free_subnets([
        {"cidr": "192.168.254.0/24", "source": "reserved", "label": "mgmt"},
        {"cidr": "192.168.253.0/24", "source": "reserved", "label": "yoder"},
    ])
    assert out[0] == "192.168.255.0/24"
    assert out[1] == "192.168.252.0/24"
    assert all(c not in out for c in
               ("192.168.254.0/24", "192.168.253.0/24"))


# ------------------------------------------------------ pick-lists (#16/#17)
def test_template_groups_round_trip_as_a_multi_select(client: TestClient,
                                                      monkeypatch: pytest.MonkeyPatch):
    """Array-valued template groups survive schema -> validation -> manifest."""
    stub_service(monkeypatch, {"orchestrator": lambda: {
        "regions": ["NorthAmerica", "EMEA"],
        "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
        "wan_labels": ["LOCAL_INET", "LOCAL_INET2"],
        "ids_modes": ["off", "ids", "ips_lookaside", "ips_inline"],
        "license_tiers": ["Unlimited", "1 Gbps"],
    }})
    groups = ["SEC", "PEER-PRIORITY"]
    resp = client.post("/api/sites", json={"sites": [
        site(template_groups=groups, wan_labels={
            "ec01": ["LOCAL_INET"], "ec02": ["LOCAL_INET2"]})]})
    assert resp.status_code == 200, resp.text

    manifest = client.get("/api/sites/RVB1/manifest").json()
    assert manifest["template_groups"] == groups

    # and the live list is authoritative: an unknown group is refused
    bad = client.post("/api/validate", json={"sites": [
        site(code="BAD1", lan_cidr="192.168.61.0/24", vlan=61,
             template_groups=["ROGUE"])]}).json()
    assert bad["valid"] is False
    assert any("not defined in the Orchestrator" in m
               for m in bad["errors"]["0"]["template_groups"])


def test_live_region_and_tier_lists_replace_the_static_ones(
        client: TestClient, monkeypatch: pytest.MonkeyPatch):
    stub_service(monkeypatch, {"orchestrator": lambda: {
        "regions": ["NorthAmerica"], "license_tiers": ["Unlimited"]}})

    ok = client.post("/api/validate", json={"sites": [
        site(region="NorthAmerica", base_license_tier="Unlimited")]}).json()
    assert ok["valid"] is True, ok

    # a region the live Orchestrator does not know is rejected with the live list
    bad = client.post("/api/validate", json={"sites": [
        site(region="EMEA", code="EUR1", lan_cidr="192.168.62.0/24", vlan=62)]}
    ).json()
    assert bad["valid"] is False
    assert any("region must be one of: NorthAmerica" in m
               for m in bad["errors"]["0"]["region"])


def test_mist_code_collision_is_reported(client: TestClient,
                                         monkeypatch: pytest.MonkeyPatch):
    stub_service(monkeypatch, {"mist": lambda: {
        "sites": [{"name": "Spring-Taylor", "code": "SPR9"}]}})

    resp = client.post("/api/validate", json={"sites": [
        site(code="SPR9", lan_cidr="192.168.63.0/24", vlan=63)]}).json()
    assert resp["valid"] is False
    assert any("already exists in Mist" in m for m in resp["errors"]["0"]["code"])

    # a name collision is feedback, not a blocker
    name_only = client.post("/api/validate", json={"sites": [
        site(name="Spring-Taylor", code="NEW1",
             lan_cidr="192.168.64.0/24", vlan=64)]}).json()
    assert name_only["valid"] is True
    assert any("already exists in Mist" in m
               for m in name_only["warnings"]["0"]["name"])


# ------------------------------------------------------- frontend guards (#16)
def test_frontend_is_dropdown_only_for_sourced_fields():
    """No free-text input is left where an authoritative source exists."""
    src = (PROJECT_ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")

    # every sourced field is a select, not an input/textarea. Card fields
    # are rendered through the sel()/g() JS helpers, so assert on the
    # helper call (post-render it becomes <select data-field=...>);
    # lan_cidr's picker is a literal template; deployment_type is the
    # bar-level #dDeployment select.
    sel_fields = ("region", "ids_mode", "base_license_tier",
                  "country_code", "timezone")
    for field in sel_fields:
        assert f'sel("{field}"' in src, field
    assert 'data-field="lan_cidr"' in src  # LAN picker select (literal)
    assert 'id="dDeployment"' in src and "<option" in src
    for field in (*sel_fields, "lan_cidr", "deployment_type"):
        assert f'<input type="text" data-field="{field}"' not in src, field
        assert f"<textarea data-field=\"{field}\"" not in src, field
    # lan_manual is the ONLY sanctioned free-text box in the LAN picker
    assert 'data-field="lan_manual"' in src

    # template groups + WAN labels are MULTI-selects
    assert '<select multiple data-field="template_groups"' in src
    assert '<select multiple data-field="wan_ec01"' in src
    assert '<select multiple data-field="wan_ec02"' in src
    assert '<textarea data-field="template_groups"' not in src

    # name and code stay free text (genuinely human-entered) ...
    assert '<input type="text" data-field="name"' in src
    assert '<input type="text" data-field="code"' in src
    # ... but with collision feedback wired to the live sources
    assert "checkCollisions" in src and "loadOptions" in src

    # live plumbing: badges, options fetch, real-time LAN validation
    assert 'id="srcBadges"' in src
    assert 'fetch("/api/options")' in src
    assert "/api/validate/lan?cidr=" in src


# --------------------------------------------------- PR #21 review regressions
def test_ids_mode_gated_by_the_live_list(client: TestClient,
                                         monkeypatch: pytest.MonkeyPatch):
    """Review MAJOR: ids_mode must validate against the LIVE list (the
    card dropdown feeds from the same list; static-only gating made the
    field unsavable when the lists diverged)."""
    stub_service(monkeypatch, {"orchestrator": lambda: {
        "ids_modes": ["off", "ips_lookaside"]}})

    ok = client.post("/api/validate", json={"sites": [
        site(ids_mode="ips_lookaside")]}).json()
    assert ok["valid"] is True, ok

    bad = client.post("/api/validate", json={"sites": [
        site(ids_mode="ids")]}).json()
    assert bad["valid"] is False, bad
    assert any("must be one of: off, ips_lookaside" in m
               for m in bad["errors"]["0"]["ids_mode"])


def test_unifi_vlan_collision_rejected(client: TestClient,
                                       monkeypatch: pytest.MonkeyPatch):
    """Review MINOR: UniFi networks own VLAN ids too — a site reusing a
    live UniFi VLAN is rejected naming the network, even with a free
    LAN subnet."""
    stub_service(monkeypatch, {"unifi": lambda: {"networks": [
        {"name": "LAB-VLAN77", "vlan_id": 77,
         "ip_subnet": "192.168.77.0/24"}]}})

    bad = client.post("/api/validate", json={"sites": [
        site(lan_cidr="192.168.79.0/24", vlan=77)]}).json()
    assert bad["valid"] is False, bad
    assert any("already used by UniFi network LAB-VLAN77" in m
               for m in bad["errors"]["0"]["vlan"])

    ok = client.post("/api/validate", json={"sites": [
        site(lan_cidr="192.168.79.0/24", vlan=79)]}).json()
    assert ok["valid"] is True, ok


def test_malformed_fetcher_result_degrades_not_500s(
        client: TestClient, monkeypatch: pytest.MonkeyPatch):
    """Review MINOR: a fetcher returning a non-dict degrades to
    offline/cached — /api/options/{source} never answers 500."""
    stub_service(monkeypatch, {"orchestrator": lambda: ["not", "a", "dict"]})
    resp = client.get("/api/options/orchestrator")
    assert resp.status_code == 200
    assert resp.json()["status"] in ("offline", "cached")


def test_unifi_mapper_real_controller_shape():
    """Live-verified 2026-12-05: rest/networkconf rows use 'vlan' (not
    vlan_id), subnets arrive in gateway form (192.168.254.1/24), and
    vlan-only networks own a VLAN with no subnet."""
    from app.options import _networks

    rows = [
        {"name": "LAB-CORE", "ip_subnet": "192.168.254.1/24",
         "vlan": 254, "purpose": "corporate"},
        {"name": "LAB-YOD1", "ip_subnet": None, "vlan": 253,
         "purpose": "vlan-only"},   # owns a VLAN, no subnet
        {"name": "Xfinity", "ip_subnet": None, "vlan": None,
         "purpose": "wan"},         # owns nothing — dropped
    ]
    with pytest.raises(ValueError):
        _networks(rows + [{"ip_subnet": "fd00::/64", "vlan": 9}])
    out = _networks(rows)
    assert [r["name"] for r in out] == ["LAB-CORE", "LAB-YOD1"]
    assert out[0]["vlan_id"] == 254 and out[0]["ip_subnet"] == "192.168.254.1/24"
    assert out[1]["vlan_id"] == 253 and out[1]["ip_subnet"] is None


def test_regions_payload_normalizes_region_name():
    """Live-verified: GET /gms/rest/regions returns [{regionId, regionName}]."""
    from app.options import _option_values

    payload = [
        {"regionId": 0, "regionName": "Default"},
        {"regionId": 1, "regionName": "NorthAmerica"},
    ]
    assert _option_values(payload) == ["Default", "NorthAmerica"]


NETWORK = {"ip_subnet": "192.168.77.1/24", "vlan": 77}
ADDRESS = {"ip": "192.168.78.1", "mask": 24}
INTERFACE = {"ifName": "lan0", "applianceIPs": [ADDRESS]}
DEPLOYMENT = {"modeIfs": [INTERFACE], "mgmtIfData": {"mgmt0": {"ip": "192.168.79.2", "mask": 24}}}
MIST = {
    "id": "site-spring", "org_id": "org", "name": "Spring",
    "notes": "Site code: SPR1\nLab LAN: 192.168.77.0/24",
    "address": "500 Spring Rd", "country_code": "US", "timezone": "America/Chicago",
    "latlng": {"lat": 38.5, "lng": -97.9},
}


def test_mist_inventory_preserves_recovery_identity_fields():
    from app.inventory import mist_sites

    parsed = mist_sites([MIST])[0]
    assert parsed == {key: value for key, value in MIST.items() if key != "org_id"} | {
        "code": "SPR1"}
    assert mist_sites([{"name": "Minimal", "code": "SPR1", "latlng": {}}]) == [
        {"name": "Minimal", "code": "SPR1", "id": "", "latlng": {}}]
    with pytest.raises(ValueError):
        mist_sites([{**MIST, "latlng": {"lat": 38.5, "lng": -97.9, "code": "OTHER"}}])
    with pytest.raises(ValueError):
        mist_sites([{**MIST, "code": "OTHER"}])


def inventory_service(monkeypatch, **changes):
    responses = {
        "unifi": {"data": [NETWORK], "meta": {"rc": "ok", "count": 1}},
        "mist": {"sites": [MIST], "total": 1},
        "appliance": {"appliances": [{"nePk": "19.NE", "hostName": "edge", "site": "FXTR99"}]},
        "deployment": DEPLOYMENT,
        **changes,
    }

    def read(path):
        if path == "/appliance":
            return responses["appliance"]
        if path == "/deployment?nePk=19.NE":
            return responses["deployment"]
        if responses.get("dropdowns"):
            return [{"name": "Example"}]
        raise RuntimeError("dropdown unavailable")

    from app import options
    monkeypatch.setattr(options, "_orch_reader", lambda: read)
    return stub_service(monkeypatch, {
        "lans": lambda: read, "orchestrator": options.fetch_orchestrator,
        "unifi": lambda: responses["unifi"], "mist": lambda: responses["mist"],
    })


def lan(client, octet):
    return client.get("/api/validate/lan", params={"cidr": f"192.168.{octet}.0/24"}).json()


def test_live_inventory_shapes(client, monkeypatch):
    from app.options import fetch_lans

    networks = [{**NETWORK, "attr_hidden_id": "lan", "dhcpd_enabled": True,
                 "ipv6_interface_type": "none", "wan_dns": []},
                {"name": "Uplink", "purpose": "wan", "wan_type": "dhcp"}]
    networks.extend({"name": f"Bridge-{v}", "purpose": "vlan-only", "vlan": v}
                    for v in (10, 11, 252, 253))
    codes = ["YOD1", "PITT1", "ORL1", "TOW1"]
    sites = [{"name": f"Test {code}", "notes": f"Site code: {code}",
              "created_time": 1, "modified_time": 2, "tzoffset": 0,
              "networktemplate_id": "example", "sitegroup_ids": ["group"], "vars": {}}
             for code in codes]
    tree = [{"nePk": "19.NE", "hostName": "Test-EC01", "site": "YOD1",
             "serial": "TEST001", "softwareVersion": "1.0", "model": "virtual",
             "platform": "example", "state": "up", "id": 19}]
    wan = {"ifName": "wan0", "applianceIPs": [
        {"ip": "", "mask": "", "dhcp": True, "intf_mode": "dhcpv4"}]}
    body = {"modeIfs": [INTERFACE, wan], "mgmtIfData": {
        "mgmt0": {"dhcp": True, "ip": "", "mask": "", "nexthop": ""}}}
    result = fetch_lans({"/appliance": tree, "/deployment?nePk=19.NE": body}.__getitem__)
    assert result == {"complete": True, "identity_complete": True, "codes": [{
        "source": "orchestrator", "label": "Test-EC01", "site_code": "YOD1",
        "registration": ["19.NE", "TEST001", "test-ec01"]}], "claims": [{
        "source": "orchestrator", "label": "Test-EC01", "cidr": "192.168.78.0/24",
        "site_code": "YOD1", "registration": ["19.NE", "TEST001", "test-ec01"]}]}

    inventory_service(monkeypatch, unifi={"data": networks, "meta": {"rc": "ok"}},
                      mist=sites, appliance=tree, deployment=body, dropdowns=True)
    picker = client.get("/api/options").json()
    assert all(source["status"] == "live" for source in picker["sources"].values())
    assert set(picker["options"]["mist"]["codes"]) == set(codes)
    assert picker["identity_complete"] and picker["lan_complete"] and picker["next_free"]
    assert {e["vlan"] for e in picker["occupied"] if e["source"] == "unifi"
            and not e["cidr"]} == {10, 11, 252, 253}
    assert lan(client, 252)["verdict"] == "FREE"
    assert lan(client, 77)["verdict"] == lan(client, 78)["verdict"] == "OCCUPIED"
    payload = {"sites": [site(lan_cidr="192.168.252.0/24", vlan=252)]}
    errors = client.post("/api/validate", json=payload).json()["errors"]["0"]
    assert "Bridge-252" in " ".join(errors["vlan"])


@pytest.mark.parametrize("item", [
    {"dhcp": False, "ip": "", "mask": ""},
    {"dhcp": "true", "ip": "", "mask": ""},
    {"dhcp": True, "ip": "bad", "mask": 24},
    {"dhcp": True, "ip": "", "mask": 33},
    {"dhcp": True, "ip": "", "mask": "", "nexthop": "bad"},
])
def test_invalid_management(item):
    from app.inventory import deployment

    with pytest.raises(ValueError):
        deployment({"modeIfs": [INTERFACE], "mgmtIfData": {"mgmt0": item}}, "test")


def test_supported_inventory_independent_of_dropdowns(client, monkeypatch):
    inventory_service(monkeypatch)
    picker = client.get("/api/options").json()
    assert picker["sources"]["orchestrator"]["status"] == "offline"
    assert picker["options"]["orchestrator"]["regions"]
    assert picker["lan_complete"] and picker["identity_complete"]
    assert picker["next_free"][0] == "192.168.255.0/24"
    assert lan(client, 255)["verdict"] == "FREE"
    for octet in (77, 78, 79):
        verdict = lan(client, octet)
        assert verdict["verdict"] == "OCCUPIED"
        assert verdict["next_free"] == picker["next_free"]
        payload = {"sites": [site(lan_cidr=f"192.168.{octet}.0/24")]}
        assert "lan_cidr" in client.post("/api/validate", json=payload).json()["errors"]["0"]
    assert client.post("/api/sites", json={"sites": [site(code="YOD1")]}).status_code == 400
    assert client.post("/api/sites", json={"sites": [site(lan_cidr="192.168.255.0/24")]}).status_code == 200


@pytest.mark.parametrize("edge,ha", [("ec01", "169.254.1.4/30"), ("ec02", "169.254.1.0/30")])
def test_captured_deployment(edge, ha):
    from app.inventory import deployment

    path = PROJECT_ROOT / "tests" / "fixtures" / "spr1" / f"src-deployment-yoder-{edge}.json"
    payload = json.loads(path.read_text())
    assert [claim["cidr"] for claim in deployment(payload, edge)] == [
        "192.168.253.0/24", ha, "192.168.254.0/24",
    ]
    payload["modeIfs"][0]["applianceIPs"][0]["dhcpd"]["server"]["prefix"] = "192.168.40.0/24"
    with pytest.raises(ValueError):
        deployment(payload, edge)


def test_incomplete_inventory_error_on_visible_interfaces(client, monkeypatch):
    inventory_service(monkeypatch, deployment={})
    payload = {"sites": [site(interfaces=[{"role": "lan", "cidr": "192.168.41.0/24", "vlan": 41}])]}
    errors = client.post("/api/validate", json=payload).json()["errors"]["0"]
    assert "UNKNOWN" in " ".join(errors["interfaces"])
    assert "lan_cidr" not in errors


@pytest.mark.parametrize("source,bad", [
    ("unifi", {"data": [NETWORK], "networks": []}),
    ("unifi", {"data": {"items": [NETWORK]}}),
    ("unifi", {"data": [NETWORK], "meta": {"rc": "ok", "subnet": "192.168.40.1/24"}}),
    ("unifi", {"data": [NETWORK], "meta": {"rc": "error"}}),
    ("unifi", {"data": [NETWORK], "total": 2}),
    ("unifi", {"data": [NETWORK], "meta": {"total": None}}),
    ("unifi", {"total": 1}),
    ("unifi", [NETWORK, None]),
    ("unifi", [NETWORK, {"vlan": 40, "ip_subnet": "bad"}]),
    ("unifi", [{**NETWORK, "subnet": "192.168.40.1/24"}]),
    ("unifi", [{**NETWORK, "extra": {"networks": [NETWORK]}}]),
    ("appliance", {"data": [{"nePk": "19.NE"}], "count": True}),
    ("appliance", [{"nePk": "19.NE"}, {}]),
    ("appliance", [{"nePk": "19.NE", "site": "RVB1", "applianceInfo": {"site": "OTH1"}}]),
    ("deployment", {"data": DEPLOYMENT}),
    ("deployment", {**DEPLOYMENT, "vifs": {"bondedIfs": [INTERFACE]}}),
    ("deployment", {**DEPLOYMENT, "extra": {"modeIfs": [INTERFACE]}}),
    ("deployment", {"modeIfs": [INTERFACE, None]}),
    ("deployment", {"modeIfs": [{**INTERFACE, "other": {"addresses": [ADDRESS]}}]}),
    ("deployment", {"modeIfs": [{**INTERFACE, "applianceIPs": [ADDRESS, {"ip": "192.168.40.1"}]}]}),
    ("deployment", {**DEPLOYMENT, "mgmtIfData": {"mgmt0": {**ADDRESS, "cidr": "192.168.40.0/24"}}}),
    ("mist", {"sites": [MIST], "codes": ["RVB1"]}),
    ("mist", {"data": [MIST], "meta": {"sites": [MIST]}}),
    ("mist", [{**MIST, "code": "RVB1"}]),
    ("mist", [MIST, "RVB1"]),
    ("mist", {"sites": [], "total": 0}),
    ("mist", {"sites": [MIST], "total": "1"}),
])
def test_ambiguous_inventory_blocks_writes(client, monkeypatch, tmp_path, source, bad):
    assert client.post("/api/sites", json={"sites": [site()]}).status_code == 200

    def files():
        return {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}

    before = files()
    inventory_service(monkeypatch, **{source: bad})
    picker = client.get("/api/options").json()
    verdict = lan(client, 41)
    assert lan(client, 78 if source == "unifi" else 77)["verdict"] == "OCCUPIED"
    if source == "mist":
        assert not picker["identity_complete"]
        assert verdict["verdict"] == "FREE" and picker["next_free"]
        field, reason = "code", "Mist"
    else:
        assert not picker["lan_complete"]
        assert verdict["verdict"] == "UNKNOWN" and not verdict["valid"]
        assert verdict["next_free"] == picker["next_free"] == []
        field, reason = "lan_cidr", "UNKNOWN"
    payload = {"sites": [site(code="NEW1", lan_cidr="192.168.41.0/24", vlan=41)]}
    for response in (client.post("/api/validate", json=payload),
                     client.post("/api/sites", json=payload),
                     client.put("/api/sites/RVB1", json={"sites": [site(name="Changed")]})):
        body = response.json()
        assert not body["valid"] and reason in " ".join(body["errors"]["0"][field])
    assert files() == before


def test_cached_networks_cannot_prove_absence(client, monkeypatch):
    clock = FakeClock()
    rows = [NETWORK]
    stub_service(monkeypatch, {"unifi": unifi_fetcher(rows)}, clock=clock)
    assert lan(client, 41)["verdict"] == "FREE"
    rows.append(None)
    clock.advance(301)
    picker = client.get("/api/options").json()
    assert picker["sources"]["unifi"]["status"] == "cached"
    assert picker["next_free"] == []
    assert lan(client, 41)["verdict"] == "UNKNOWN"


def test_separate_clean_deployment_still_proves_conflict(client, monkeypatch):
    def read(path):
        return {
            "/appliance": [{"nePk": "1.NE"}, {"nePk": "2.NE"}],
            "/deployment?nePk=1.NE": {"modeIfs": []},
            "/deployment?nePk=2.NE": DEPLOYMENT,
        }[path]

    stub_service(monkeypatch, {"lans": lambda: read})
    assert lan(client, 78)["verdict"] == "OCCUPIED"
    assert lan(client, 41)["verdict"] == "UNKNOWN"


def appliance_tree():
    # /appliance tree shape from ecv_register_execute.gate_world().
    return [
        {"nePk": f"{19+i}.NE", "hostName": f"Riverbend-EC0{i+1}",
         "ip": f"10.10.10.{11+i}", "portalObjectId": f"portal-{19+i}",
         "groupId": "19.Network", "serial": f"001BBC4633{i:02d}",
         "applianceInfo": {"site": "RVB1"}}
        for i in range(2)
    ]


def test_fetch_lans_registration_tree():
    from app.options import fetch_lans

    responses = {"/appliance": appliance_tree(), "/deployment?nePk=19.NE": DEPLOYMENT,
                 "/deployment?nePk=20.NE": DEPLOYMENT}
    result = fetch_lans(responses.pop)
    assert result["complete"] and not responses
    assert [(c["label"], c["site_code"], c["cidr"]) for c in result["claims"]] == [
        (host, "RVB1", cidr) for host in ("Riverbend-EC01", "Riverbend-EC02")
        for cidr in ("192.168.78.0/24", "192.168.79.0/24")
    ]


@pytest.mark.parametrize("mode_ifs", [
    [],
    [{"ifName": "wan0", "applianceIPs": [
        {"ip": "", "mask": "", "dhcp": True, "intf_mode": "dhcpv4"}]}],
    None,
])
def test_fetch_lans_records_code_without_lan_claim(client, monkeypatch, tmp_path, mode_ifs):
    from app.options import fetch_lans

    responses = {
        "/appliance": [{"nePk": "1.NE", "hostName": "Edge", "serial": "123",
                        "site": "spr1"}],
        "/deployment?nePk=1.NE": {"modeIfs": mode_ifs},
    }
    def read(path):
        if path != "/appliance" and mode_ifs is None:
            raise RuntimeError("deployment unavailable")
        return responses[path]

    result = fetch_lans(read)
    assert result == {
        "claims": [], "complete": False, "identity_complete": True,
        "codes": [{"source": "orchestrator", "site_code": "SPR1", "label": "Edge",
                   "registration": ["1.NE", "123", "edge"]}],
    }
    service = stub_service(monkeypatch, {"lans": lambda: read})
    evidence = service.snapshot(tmp_path, validation=True)
    assert evidence["options"]["mist_codes"] == []
    assert evidence["options"]["orchestrator_codes"] == ["SPR1"]
    assert evidence["code_claims"] == [
        {"source": "orchestrator", "site_code": "SPR1", "label": "Edge",
         "registration": ["1.NE", "123", "edge"]}]
    assert evidence["code_inventory_complete"]
    assert not evidence["lan_complete"]
    assert not any(entry.get("source") == "orchestrator" for entry in evidence["occupied"])
    for code in ("SPR1", "NEW1"):
        payload = {"sites": [site(code=code)]}
        for endpoint in ("/api/validate", "/api/sites"):
            response = client.post(endpoint, json=payload)
            body = response.json()
            assert not body["valid"]
            errors = body["errors"]["0"]
            assert "UNKNOWN" in " ".join(errors["lan_cidr"])
            code_errors = errors.get("code", [])
            assert not any("Orchestrator inventory is incomplete" in message
                           for message in code_errors)
            if code == "SPR1":
                assert any("already exists on an Orchestrator appliance" in message
                           for message in code_errors)
            else:
                assert not code_errors
            if endpoint == "/api/sites":
                assert response.status_code == 400
    assert not list((tmp_path / "sites").glob("*.json"))


@pytest.mark.parametrize("identity", [
    {"site": "bad-code"}, {"site": None}, {"site": 123},
    {"site": "SPR1", "applianceInfo": {"site": "OTH1"}},
    {"site": "", "applianceInfo": {"site": "SPR1"}},
])
def test_unreadable_appliance_identity_makes_code_inventory_incomplete(
        client, monkeypatch, tmp_path, identity):
    def read(path):
        return [{"nePk": "1.NE", **identity}] if path == "/appliance" else DEPLOYMENT

    service = stub_service(monkeypatch, {"lans": lambda: read})
    assert not service.snapshot(tmp_path, validation=True)["code_inventory_complete"]
    payload = {"sites": [site(code="SPR1")]}
    for response in (client.post("/api/validate", json=payload),
                     client.post("/api/sites", json=payload)):
        body = response.json()
        assert not body["valid"]
        assert any("Orchestrator inventory is incomplete" in message
                   for message in body["errors"]["0"]["code"])
        if identity != {"site": "bad-code"}:
            assert set(body["errors"]["0"]) == {"code", "lan_cidr"}
            assert "UNKNOWN" in " ".join(body["errors"]["0"]["lan_cidr"])
        else:
            assert set(body["errors"]["0"]) == {"code"}
    assert response.status_code == 400
    assert not list((tmp_path / "sites").glob("*.json"))


@pytest.mark.parametrize("identity", [
    {}, {"site": ""}, {"site": "  "}, {"applianceInfo": {"site": "  "}},
])
def test_unassigned_appliance_preserves_code_completeness_and_lan_claims(
        client, monkeypatch, tmp_path, identity):
    from app.options import fetch_lans

    def read(path):
        return [{"nePk": "1.NE", **identity}] if path == "/appliance" else DEPLOYMENT

    result = fetch_lans(read)
    assert result["identity_complete"] and result["claims"] and not result["codes"]
    service = stub_service(monkeypatch, {"lans": lambda: read})
    evidence = service.snapshot(tmp_path, validation=True)
    assert evidence["code_inventory_complete"] and evidence["lan_complete"]
    assert evidence["code_claims"] == evidence["options"]["orchestrator_codes"] == []
    assert any(entry["source"] == "orchestrator" for entry in evidence["occupied"])
    payload = {"sites": [site(code="SPR1")]}
    for endpoint in ("/api/validate", "/api/sites"):
        response = client.post(endpoint, json=payload)
        assert response.status_code == 200, response.text
        assert response.json()["valid"]
    assert lan(client, 78)["verdict"] == "OCCUPIED"


def test_code_ownership_requires_matching_pinned_registration(client, monkeypatch, tmp_path):
    from app import instances

    assert client.post("/api/sites", json={"sites": [site()]}).status_code == 200
    instance = instances.read_instance(tmp_path, "RVB1")
    instances.remember_devices(tmp_path, "RVB1", instance["instance_id"],
                               [["19.NE", "123", "old-host"]])
    tree = [
        {"nePk": "19.NE", "hostName": "Renamed", "serial": "123", "site": "RVB1"},
        {"nePk": "20.NE", "hostName": "Foreign", "serial": "456", "site": "RVB1"},
        {"nePk": "21.NE", "hostName": "Unknown", "serial": "000", "site": "RVB1"},
    ]

    def read(path):
        return tree if path == "/appliance" else {"modeIfs": []}

    service = stub_service(monkeypatch, {"lans": lambda: read})
    evidence = service.snapshot(tmp_path, validation=True)
    assert [entry.get("owner_code") for entry in evidence["code_claims"]] == [
        "RVB1", None, None]
    assert not any(e.get("source") == "orchestrator" for e in evidence["occupied"])
    assert not evidence["lan_complete"]


def test_code_inventory_snapshot_requires_live_complete_sources(tmp_path):
    from app.options import OptionsService

    clock = FakeClock()
    tree = [{"nePk": "19.NE", "applianceInfo": {"site": "sun1"}}]
    fail = False

    def mist():
        if fail:
            raise RuntimeError("offline")
        return [{"id": "m1", "name": "Existing", "code": "SPR1"}]

    def read(path):
        return tree if path == "/appliance" else DEPLOYMENT

    service = OptionsService(fetchers={"mist": mist, "lans": lambda: read},
                             ttl=1, clock=clock)
    evidence = service.snapshot(tmp_path, validation=True)
    assert evidence["code_inventory_complete"]
    assert evidence["options"]["mist_codes"] == ["SPR1"]
    assert evidence["options"]["mist_sites"][0]["id"] == "m1"
    assert evidence["options"]["orchestrator_codes"] == ["SUN1"]
    assert evidence["code_claims"] == [{"source": "orchestrator", "label": "19.NE",
                                       "site_code": "SUN1"}]
    assert all("owner_code" not in entry for entry in evidence["occupied"]
               if entry.get("source") == "orchestrator")

    fail = True
    clock.advance(2)
    assert not service.snapshot(tmp_path, validation=True)["code_inventory_complete"]

    def incomplete_read(path):
        return tree if path == "/appliance" else {"modeIfs": []}

    service = OptionsService(fetchers={"mist": lambda: [{"name": "Other"}],
                                     "lans": lambda: incomplete_read})
    evidence = service.snapshot(tmp_path, validation=True)
    assert evidence["code_inventory_complete"]
    assert not evidence["lan_complete"]


@pytest.mark.parametrize("override", [
    {}, {"applianceInfo": {"site": "OTH1"}}, {"hostName": "Other-EC02"},
    {"applianceInfo": {}}, {"serial": "000000000000"},
])
def test_deployed_edit_excludes_only_verified_appliances(client, monkeypatch, override):
    payload = {"sites": [site(lan_cidr="192.168.78.0/24")]}
    assert client.post("/api/sites", json=payload).status_code == 200
    tree = appliance_tree()
    tree[1].update(override)
    responses = {"/appliance": tree, "/deployment?nePk=19.NE": DEPLOYMENT,
                 "/deployment?nePk=20.NE": DEPLOYMENT}
    stub_service(monkeypatch, {"lans": lambda: responses.__getitem__})
    assert lan(client, 78)["verdict"] == "OCCUPIED"
    check = client.get("/api/validate/lan?cidr=192.168.78.0/24&exclude=RVB1").json()
    assert check["verdict"] == ("OCCUPIED" if override else "FREE")
    assert len(check["conflicts"]) == int(bool(override))
    payload["sites"][0]["notes"] = "updated"
    assert client.post("/api/validate?exclude=RVB1", json=payload).json()["valid"] == (not override)
    result = client.put("/api/sites/RVB1", json=payload)
    assert result.status_code == (400 if override else 200), result.text


@pytest.mark.parametrize("changes", [{}, {"lanSide": True}, {"dhcp": False},
                                      {"intf_mode": "static"}, {"mask": 33}])
def test_unassigned_dhcp_wan(client, monkeypatch, changes):
    wan = {"ip": "0.0.0.0", "mask": 24, "dhcp": True, "intf_mode": "dhcpv4", **changes}
    inventory_service(monkeypatch, deployment={"modeIfs": [
        INTERFACE, {"ifName": "wan0", "applianceIPs": [wan]}]})
    assert lan(client, 255)["verdict"] == ("UNKNOWN" if changes else "FREE")
    if not changes:
        assert lan(client, 78)["verdict"] == "OCCUPIED"
        assert client.post("/api/sites", json={"sites": [site()]}).status_code == 200


def test_unresolved_vlan_keeps_known_conflicts(client, monkeypatch):
    inventory_service(monkeypatch, unifi=[NETWORK, {"name": "Mystery", "vlan": 40}])
    picker = client.get("/api/options").json()
    assert not picker["lan_complete"] and not picker["next_free"]
    assert lan(client, 255)["verdict"] == lan(client, 40)["verdict"] == "UNKNOWN"
    for octet in (77, 78):
        assert lan(client, octet)["verdict"] == "OCCUPIED"
    result = client.post("/api/sites", json={"sites": [site()]})
    assert result.status_code == 400
    errors = result.json()["errors"]["0"]
    assert "lan_cidr" in errors and "Mystery" in errors["vlan"][0]


@pytest.mark.parametrize("purpose", [None, "corporate"])
@pytest.mark.parametrize("source", ["unifi", "orchestrator"])
def test_matching_vlan_cannot_resolve_missing_cidr(client, monkeypatch, source, purpose):
    row = {"name": "Mystery", "vlan": "40"}
    if purpose:
        row["purpose"] = purpose
    networks = [row]
    address = dict(ADDRESS)
    if source == "unifi":
        networks.append({**NETWORK, "vlan": 40})
    else:
        address["vlan"] = 40
    inventory_service(monkeypatch, unifi=networks, deployment={"modeIfs": [
        {**INTERFACE, "applianceIPs": [address]}]})
    picker = client.get("/api/options").json()
    assert not picker["lan_complete"] and not picker["next_free"]
    for octet in (40, 255):
        check = lan(client, octet)
        assert check["verdict"] == "UNKNOWN" and not check["next_free"]
    assert lan(client, 78)["verdict"] == "OCCUPIED"
    for endpoint in ("/api/validate", "/api/sites"):
        result = client.post(endpoint, json={"sites": [site()]})
        errors = result.json()["errors"]["0"]
        assert "Mystery" in errors["vlan"][0]
        assert "UNKNOWN" in " ".join(errors["lan_cidr"])
        free_vlan = site(lan_cidr="192.168.255.0/24", vlan=255)
        blocked = client.post(endpoint, json={"sites": [free_vlan]})
        assert "lan_cidr" in blocked.json()["errors"]["0"]
        if endpoint == "/api/sites":
            assert blocked.status_code == 400


@pytest.mark.parametrize("interfaces", [False, True])
def test_orchestrator_vlan_excludes_only_own_deployment(client, monkeypatch, interfaces):
    payload = {"sites": [site()]}
    if interfaces:
        payload["sites"][0]["interfaces"] = [
            {"role": "lan", "cidr": "192.168.40.0/24", "vlan": 40, "vrrp": True},
            {"role": "wan", "cidr": "192.168.92.0/24", "vlan": 92, "label": "LOCAL_INET"}]
    assert client.post("/api/sites", json=payload).status_code == 200
    own, other = appliance_tree()
    other.update(hostName="Other-EC02", applianceInfo={"site": "OTH1"})
    responses = {
        "/appliance": [own],
        "/deployment?nePk=19.NE": {"modeIfs": [{**INTERFACE, "applianceIPs": [
            {"ip": "192.168.40.2", "mask": 24, "vlan": 40}]}]},
        "/deployment?nePk=20.NE": {"modeIfs": [{**INTERFACE, "applianceIPs": [
            {**ADDRESS, "vlan": 40}]}]},
    }
    stub_service(monkeypatch, {"lans": lambda: responses.__getitem__})
    endpoint = "/api/validate?exclude=RVB1"
    assert client.post(endpoint, json=payload).json()["valid"]
    responses["/appliance"].append(other)
    stub_service(monkeypatch, {"lans": lambda: responses.__getitem__})
    errors = client.post(endpoint, json=payload).json()["errors"]["0"]
    messages = errors["interfaces" if interfaces else "vlan"]
    assert any("VLAN 40 already used by Orchestrator appliance Other-EC02" in m for m in messages)
    assert client.put("/api/sites/RVB1", json=payload).status_code == 400


@pytest.mark.parametrize("legacy", [False, True])
def test_renamed_site_retains_only_verified_devices(client, monkeypatch, tmp_path, legacy):
    payload = {"sites": [site(lan_cidr="192.168.78.0/24")]}
    assert client.post("/api/sites", json=payload).status_code == 200
    tree = appliance_tree()
    responses = {"/appliance": tree, "/deployment?nePk=19.NE": DEPLOYMENT,
                 "/deployment?nePk=20.NE": DEPLOYMENT}
    if legacy:
        (tmp_path / "sites" / ".instances" / "RVB1.json").unlink()
    for name in ("Newtown", "Hillcrest"):
        stub_service(monkeypatch, {"lans": lambda: responses.__getitem__})
        payload["sites"][0]["name"] = name
        assert client.post("/api/validate?exclude=RVB1", json=payload).json()["valid"]
        assert client.put("/api/sites/RVB1", json=payload).status_code == 200
    for index, device in enumerate(tree, 1):
        device["hostName"] = f"Hillcrest-EC0{index}"
    stub_service(monkeypatch, {"lans": lambda: responses.__getitem__})
    assert client.post("/api/validate?exclude=RVB1", json=payload).json()["valid"]
    assert client.put("/api/sites/RVB1", json=payload).status_code == 200
    assert tree[1]["serial"] not in client.get("/api/options").text
    assert tree[1]["serial"] not in client.get("/api/validate/lan?cidr=192.168.78.0/24").text
    tree[1]["nePk"] = "21.NE"
    responses["/deployment?nePk=21.NE"] = DEPLOYMENT
    stub_service(monkeypatch, {"lans": lambda: responses.__getitem__})
    assert client.put("/api/sites/RVB1", json=payload).status_code == 400
    tree[1]["nePk"] = "20.NE"
    tree[1]["serial"] = "AABBCCDDEEFF"
    for host in ("Riverbend-EC02", "Hillcrest-EC02"):
        tree[1]["hostName"] = host
        stub_service(monkeypatch, {"lans": lambda: responses.__getitem__})
        assert client.put("/api/sites/RVB1", json=payload).status_code == 400
