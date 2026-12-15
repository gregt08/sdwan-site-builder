"""Offline regression coverage for subnet evidence and the save gate."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

from app import geocode, options
from app.main import app
from test_api import site
from test_options import FakeClock


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    with TestClient(app) as client:
        yield client


def lan(octet, host=0):
    return f"192.168.{octet}.{host}/24"


def payload(octet, code="RVB1", **kwargs):
    return {"sites": [site(code=code, lan_cidr=lan(octet), vlan=octet, **kwargs)]}


def manual(client, cidr, **params):
    return client.get("/api/validate/lan", params={"cidr": cidr, **params}).json()


def tree(root):
    return {p.relative_to(root): p.read_bytes() if p.is_file() else None
            for p in root.rglob("*")}


def assert_rejected(client, tmp_path, octet, message, *, before_request=lambda: None):
    before = tree(tmp_path)
    before_request()
    picker = manual(client, lan(octet, 77))
    assert not picker["valid"]
    assert any(message in m for m in picker["messages"])
    before_request()
    batch = client.post("/api/validate", json=payload(octet)).json()
    assert not batch["valid"]
    assert batch["errors"]["0"]["lan_cidr"] == picker["messages"]
    before_request()
    save = client.post("/api/sites", json=payload(octet))
    assert save.status_code == 400
    assert save.json()["errors"]["0"]["lan_cidr"] == picker["messages"]
    assert tree(tmp_path) == before


@pytest.mark.parametrize("vlan_only", [False, True])
def test_orchestrator_raw_inventory_and_orl1(client, tmp_path, monkeypatch,
                                             live_options, vlan_only):
    def request(self, method, url, **kwargs):
        assert method == "GET"
        path = url.split("/gms/rest", 1)[1]
        if path == "/appliance":
            return {"data": {
                "12.NE": {"hostName": "ORL1-ec02"},
                "13.NE": {"hostName": "ORL1-ec01"},
                "14.NE": {"hostName": "TOW1-ec01"},
            }}
        if path.startswith("/deployment?"):
            addresses = {"12.NE": ("252.3", 24), "13.NE": ("252.2", "255.255.255.0"),
                         "14.NE": ("251.2", "/24")}
            address, mask = addresses[path.split("nePk=", 1)[1]]
            return {"deployment": {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
                {"ip": f"192.168.{address}", "mask": mask, "lanSide": True},
                {"ip": "192.168.255.1", "mask": 24, "lanSide": False},
            ]}]}}
        assert path in options.ORCH_ENDPOINTS.values()
        return [{"name": {"regions": "NorthAmerica",
                          "template_groups": "Default Template Group"}[
                              next(key for key, value in options.ORCH_ENDPOINTS.items()
                                   if value == path)]}]

    monkeypatch.setenv("ORCH_HOST", "orch.invalid")
    monkeypatch.setenv("ORCH_API_KEY", "fixture")
    monkeypatch.setattr(options.HttpShim, "request", request)
    networks = [{"name": "LAB-ORL1", "vlan_id": 252, "ip_subnet": None}] if vlan_only else []
    live_options(fetchers={"orchestrator": options.fetch_orchestrator,
                           "unifi": lambda: {"networks": networks}})
    snapshot = client.get("/api/options").json()
    claims = [row for row in snapshot["occupied"] if row["source"] == "orchestrator"]
    orl = [row for row in claims if row["cidr"] == lan(252)]
    assert len(orl) == 1
    assert {record["nePk"] for record in orl[0]["provenance"]} == {"12.NE", "13.NE"}
    assert snapshot["availability"]["complete"] is not vlan_only
    assert lan(251) not in snapshot["next_free"]
    assert lan(252) not in snapshot["next_free"]
    assert_rejected(client, tmp_path, 251, "Orchestrator")
    assert_rejected(client, tmp_path, 252, "Orchestrator")
    if vlan_only:
        assert snapshot["next_free"] == []
        assert snapshot["availability"]["unresolved"][0]["cidr"] is None
        assert_rejected(client, tmp_path, 255, "UNKNOWN")
        live_options(unifi_networks=networks)
        assert_rejected(client, tmp_path, 252, "UNKNOWN")


def test_secondary_saved_lans_and_edit_exclusion(client, tmp_path, live_options):
    live_options()
    (tmp_path / "sites" / "OWN1.json").write_text(json.dumps({
        "site": {"code": "OWN1"}, "lan": {"cidr": lan(40, 1), "vlan": 40},
        "interfaces": [
            {"name": "lan0", "role": "lan", "cidr": lan(40, 2), "vlan": 40},
            {"name": "lan1", "role": "lan", "cidr": "192.168.41.129/25", "vlan": 41},
        ],
    }))
    (tmp_path / "sites" / "OTH1.json").write_text(json.dumps({
        "site": {"code": "OTH1"}, "lan": {"cidr": lan(48, 1), "vlan": 48},
        "interfaces": [{"name": "lan1", "role": "lan", "cidr": "192.168.42.1/23"}],
    }))
    snapshot = client.get("/api/options").json()
    primary = next(row for row in snapshot["occupied"] if row["cidr"] == lan(40))
    assert {row["field"] for row in primary["provenance"]} == {"lan", "interfaces"}
    for octet, owner in ((40, "OWN1"), (41, "OWN1"), (43, "OTH1"), (48, "OTH1")):
        assert_rejected(client, tmp_path, octet, f"saved site {owner}")
    assert manual(client, lan(41), exclude="OWN1")["valid"]
    assert not manual(client, lan(43), exclude="OWN1")["valid"]
    excluded = client.get("/api/options", params={"exclude": "OWN1"}).json()
    assert {row["label"] for row in excluded["occupied"] if row["source"] == "saved"} == {"OTH1"}
    assert client.post("/api/validate?exclude=OWN1", json=payload(41, "OWN1")).json()["valid"]
    before = tree(tmp_path)
    assert client.put("/api/sites/OWN1", json=payload(43, "OWN1")).status_code == 400
    assert tree(tmp_path) == before
    assert client.put("/api/sites/OWN1", json=payload(41, "OWN1")).status_code == 200


def test_top_down_historical_holds_and_free_save(client, tmp_path, live_options):
    live_options(unifi_networks=[{"name": "overlap", "ip_subnet": "192.168.252.5/23"}])
    free = client.get("/api/options").json()["next_free"]
    assert free[:3] == [lan(255), lan(251), lan(250)]
    for octet in (248, 249, 254):
        assert octet not in [int(cidr.split(".")[2]) for cidr in free]
        assert_rejected(client, tmp_path, octet, "reserved subnet")
    assert manual(client, lan(255, 5))["valid"]
    assert client.post("/api/validate", json=payload(255)).json()["valid"]
    assert client.post("/api/sites", json=payload(255)).status_code == 200


@pytest.mark.parametrize("failure", ["offline", "cached", "malformed", "degraded", "stale"])
def test_incomplete_sources_and_recovery(client, tmp_path, live_options, failure):
    clock = FakeClock()
    healthy = failure == "cached"

    def unifi():
        if healthy:
            return {"networks": []}
        if failure in ("offline", "cached"):
            raise RuntimeError("offline fixture")
        if failure == "malformed":
            return {"networks": [{"name": "bad", "ip_subnet": "garbage"}]}
        if failure == "degraded":
            return {"networks": [], "_degraded": ["partial inventory"]}
        clock.advance(11)
        return {"networks": []}

    live_options(fetchers={"unifi": unifi}, clock=clock, ttl=10)
    if failure == "cached":
        assert manual(client, lan(40))["valid"]
        healthy = False
        clock.advance(10)
    snapshot = client.get("/api/options").json()
    assert snapshot["next_free"] == []
    assert not snapshot["availability"]["complete"]
    if failure == "cached":
        assert snapshot["sources"]["unifi"]["status"] == "cached"
    assert_rejected(client, tmp_path, 40, "UNKNOWN",
                    before_request=lambda: clock.advance(10) if failure == "stale" else None)
    healthy = True
    clock.advance(10)
    assert manual(client, lan(40))["valid"]
    assert client.get("/api/options").json()["next_free"]
    assert client.post("/api/sites", json=payload(40)).status_code == 200


@pytest.mark.parametrize("edit", [False, True])
def test_final_recheck_refreshes_and_rejection_leaves_no_geocache(
    client, tmp_path, monkeypatch, live_options, edit,
):
    degraded = False

    def unifi():
        return {"networks": [], "_degraded": ["partial"] if degraded else []}

    def geocode_fetch(address):
        nonlocal degraded
        degraded = True
        return {"lat": 40, "lng": -75, "precision": "street"}

    live_options(fetchers={"unifi": unifi})
    if edit:
        assert client.post("/api/sites", json=payload(40)).status_code == 200
    before = tree(tmp_path)
    # Exercise the real cache code while keeping the upstream fetch offline.
    monkeypatch.setattr(geocode, "geocode", REAL_GEOCODE)
    monkeypatch.setattr(geocode, "_fetch", geocode_fetch)
    if edit:
        response = client.put("/api/sites/RVB1", json=payload(40, lat=None, lng=None))
    else:
        response = client.post("/api/sites", json=payload(40, lat=None, lng=None))
    assert response.status_code == 400
    assert "UNKNOWN" in response.json()["errors"]["0"]["lan_cidr"][0]
    assert tree(tmp_path) == before


REAL_GEOCODE = geocode.geocode


def test_concurrent_claims_reject_loser(client, tmp_path, live_options):
    live_options()
    start = Barrier(2)

    def submit(code):
        start.wait(timeout=5)
        response = client.post("/api/sites", json=payload(40, code))
        return code, response

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = sorted(pool.map(submit, ("ONE1", "TWO1")), key=lambda item: item[1].status_code)
    (winner, success), (loser, conflict) = results
    assert (success.status_code, conflict.status_code) == (200, 400)
    assert f"saved site {winner}" in conflict.json()["errors"]["0"]["lan_cidr"][0]
    assert not any(loser in path.name or path.suffix == ".tmp" for path in tmp_path.rglob("*"))


def test_submitted_secondary_lan_uses_same_gate(client, tmp_path, live_options):
    from test_interfaces import iface_site

    submission = {"sites": [iface_site().model_dump()]}
    live_options(orchestrator_deployed_lans=[{"cidr": "192.168.41.250/25", "label": "EDGE"}])
    picker = manual(client, lan(41))
    assert not picker["valid"]
    before = tree(tmp_path)
    for endpoint, status in (("/api/validate", 200), ("/api/sites", 400)):
        response = client.post(endpoint, json=submission)
        assert response.status_code == status
        assert any(picker["messages"][0] in error
                   for error in response.json()["errors"]["0"]["interfaces"])
    assert tree(tmp_path) == before
    live_options()
    assert client.post("/api/sites", json=submission).status_code == 200
    assert not manual(client, lan(41))["valid"]


def test_raw_unifi_partial_malformed_inventory(client, tmp_path, monkeypatch, live_options):
    from io import BytesIO

    raw = {"meta": {"rc": "ok"}, "data": [
        {"name": "known", "ip_subnet": lan(61, 1), "vlan": 61},
        {"name": "malformed", "ip_subnet": "invalid", "vlan": 62},
    ]}
    monkeypatch.setenv("UNIFI_HOST", "unifi.invalid")
    monkeypatch.setenv("UNIFI_API_KEY", "fixture")
    monkeypatch.setattr(options.urllib.request, "urlopen",
                        lambda *args, **kwargs: BytesIO(json.dumps(raw).encode()))
    live_options(fetchers={"unifi": options.fetch_unifi})
    assert_rejected(client, tmp_path, 61, "UniFi network known")
    assert_rejected(client, tmp_path, 62, "UNKNOWN")
    assert client.get("/api/options").json()["next_free"] == []


@pytest.mark.parametrize("broken", ["{", "[]", '{"lan":{"cidr":"192.168.61.1/24"}}',
                                    pytest.param("[" * 10000 + "]" * 10000, id="deep-json"),
                                    '{"site":{"code":"BAD1"},"interfaces":[null]}'])
def test_invalid_saved_manifest_blocks_availability(client, tmp_path, live_options, broken):
    live_options()
    sites = tmp_path / "sites"
    (sites / "GOOD1.json").write_text(json.dumps({
        "site": {"code": "GOOD1"}, "lan": {"cidr": lan(60, 1)},
    }))
    damaged = sites / "BAD1.json"
    damaged.write_text(broken)
    snapshot = client.get("/api/options", params={"exclude": "BAD1"}).json()
    assert snapshot["next_free"] == []
    assert any("BAD1.json" in reason for reason in snapshot["availability"]["reasons"])
    assert_rejected(client, tmp_path, 60, "saved site GOOD1")
    assert_rejected(client, tmp_path, 255, "UNKNOWN")
    damaged.unlink()
    assert client.post("/api/sites", json=payload(255)).status_code == 200


@pytest.mark.parametrize("partial", [
    {"modeIfs": [{}]},
    {"modeIfs": [{"applianceIPs": None}]},
    {"mgmtIfData": {"mgmt0": {"ip": "192.168.255.1"}}},
    {"mgmtIfData": {"mgmt0": []}},
    {"mgmtIfData": []},
    {},
])
def test_raw_orchestrator_partial_deployment(
    client, tmp_path, monkeypatch, live_options, partial,
):
    body = {"modeIfs": [{"applianceIPs": []}], **partial}
    body["modeIfs"].append({"applianceIPs": [
        {"ip": "192.168.60.1", "mask": 24, "lanSide": True},
    ]})
    calls = stub_orchestrator(monkeypatch, {"1.NE": {}}, {"1.NE": body})
    live_options(fetchers={"orchestrator": options.fetch_orchestrator})
    snapshot = client.get("/api/options").json()
    assert calls == ["1.NE"]
    assert snapshot["availability"]["complete"] == (not partial)
    assert_rejected(client, tmp_path, 60, "Orchestrator")
    if partial:
        assert snapshot["next_free"] == []
        assert_rejected(client, tmp_path, 255, "UNKNOWN")


def stub_orchestrator(monkeypatch, inventory, deployments):
    calls = []

    def request(self, method, url, **kwargs):
        assert method == "GET"
        path = url.split("/gms/rest", 1)[1]
        if path == "/appliance":
            return inventory
        if path.startswith("/deployment?nePk="):
            ne_pk = path.split("=", 1)[1]
            calls.append(ne_pk)
            return deployments[ne_pk]
        assert path in options.ORCH_ENDPOINTS.values()
        names = [site()["region"]] if path == "/regions" else site()["template_groups"]
        return [{"name": name} for name in names]

    monkeypatch.setenv("ORCH_HOST", "orch.invalid")
    monkeypatch.setenv("ORCH_API_KEY", "fixture")
    monkeypatch.setattr(options.HttpShim, "request", request)
    return calls


@pytest.mark.parametrize("wrapped", [False, True])
def test_conflicting_appliance_ids_are_each_queried_once(
    client, tmp_path, monkeypatch, live_options, wrapped,
):
    inventory = {"1.NE": {"nePk": "2.NE"}, "2.NE": {}, "3.NE": {"nePk": "4.NE"}}
    deployments = {
        f"{number}.NE": {"modeIfs": [{"applianceIPs": [
            {"ip": f"192.168.{59 + number}.1", "mask": 24, "lanSide": True},
        ]}]}
        for number in range(1, 5)
    }
    calls = stub_orchestrator(monkeypatch, {"data": inventory} if wrapped else inventory,
                             deployments)
    live_options(fetchers={"orchestrator": options.fetch_orchestrator})
    snapshot = client.get("/api/options").json()
    assert sorted(calls) == sorted(deployments)
    assert snapshot["next_free"] == []
    assert any("conflicting nePk" in reason for reason in snapshot["availability"]["reasons"])
    for octet in range(60, 64):
        assert_rejected(client, tmp_path, octet, "Orchestrator")
    assert_rejected(client, tmp_path, 255, "UNKNOWN")


@pytest.mark.parametrize("source", ["saved", "unifi"])
def test_prefixless_claim_is_unresolved_but_explicit_host_route_is_valid(
    client, tmp_path, live_options, source,
):
    def install(cidr):
        if source == "saved":
            (tmp_path / "sites" / "OWN1.json").write_text(json.dumps({
                "site": {"code": "OWN1"}, "lan": {"cidr": cidr},
            }))
            live_options()
        else:
            live_options(unifi_networks=[{"name": "host", "ip_subnet": cidr}])

    install("192.168.60.1")
    snapshot = client.get("/api/options").json()
    assert snapshot["next_free"] == []
    assert snapshot["availability"]["unresolved"][0]["cidr"] == "192.168.60.1"
    assert_rejected(client, tmp_path, 255, "UNKNOWN")
    install("192.168.60.1/32")
    snapshot = client.get("/api/options").json()
    assert snapshot["availability"]["complete"]
    assert any(row["cidr"] == "192.168.60.1/32" for row in snapshot["occupied"])
    assert not manual(client, lan(60))["valid"]


def test_delete_waits_for_put_and_removes_original_instance(
    client, tmp_path, monkeypatch, live_options,
):
    from threading import Event

    from app import instances, main

    live_options()
    assert client.post("/api/sites", json=payload(40)).status_code == 200
    manifest = tmp_path / "sites" / "RVB1.json"
    original_instance = instances.read_instance(tmp_path, "RVB1")
    assert original_instance is not None

    refreshing, resume, delete_waiting = Event(), Event(), Event()
    availability = main._availability
    remove_instance = instances.remove_instance
    lock = main._SAVE_LOCK
    removed = []

    class ObservedLock:
        def __enter__(self):
            if lock.locked():
                delete_waiting.set()
            return lock.__enter__()

        def __exit__(self, *exc):
            return lock.__exit__(*exc)

    def pause_refresh(*args, **kwargs):
        if kwargs.get("refresh"):
            refreshing.set()
            assert resume.wait(timeout=5)
        return availability(*args, **kwargs)

    def record_removal(root, code):
        removed.append(instances.read_instance(root, code))
        remove_instance(root, code)

    monkeypatch.setattr(main, "_SAVE_LOCK", ObservedLock())
    monkeypatch.setattr(main, "_availability", pause_refresh)
    monkeypatch.setattr(instances, "remove_instance", record_removal)
    with ThreadPoolExecutor(max_workers=2) as pool:
        put = pool.submit(client.put, "/api/sites/RVB1", json=payload(41))
        try:
            assert refreshing.wait(timeout=5)
            delete = pool.submit(client.delete, "/api/sites/RVB1")
            assert delete_waiting.wait(timeout=5)
            assert json.loads(manifest.read_text())["lan"]["cidr"] == lan(40)
            assert instances.read_instance(tmp_path, "RVB1") == original_instance
        finally:
            resume.set()
        assert put.result(timeout=5).status_code == 200
        assert delete.result(timeout=5).status_code == 200

    assert removed == [original_instance]
    assert not manifest.exists()
    assert instances.read_instance(tmp_path, "RVB1") is None


@pytest.mark.parametrize("inventory, identifiers", [
    ({"1.NE": {}, "broken": {"nePk": "2.NE"}}, {"1.NE", "2.NE"}),
    ({"data": {}, "1.NE": {}}, {"1.NE"}),
    ({"data": {"1.NE": {}, "broken": None}, "rows": [{"id": "1.NE"}, None]},
     {"1.NE"}),
    ({"data": [{"nePk": "1.NE", "id": "2.NE"}, {}]}, {"1.NE", "2.NE"}),
    ({"1.NE": {}, "data": {"nePk": "2.NE"}}, {"1.NE", "2.NE"}),
])
def test_raw_orchestrator_mixed_inventory(
    client, tmp_path, monkeypatch, live_options, inventory, identifiers,
):
    deployments = {
        ne_pk: {"modeIfs": [{"applianceIPs": [
            {"ip": f"192.168.{59 + int(ne_pk.split('.')[0])}.1", "mask": 24,
             "lanSide": True},
        ]}]}
        for ne_pk in identifiers
    }
    calls = stub_orchestrator(monkeypatch, inventory, deployments)
    live_options(fetchers={"orchestrator": options.fetch_orchestrator})
    snapshot = client.get("/api/options").json()
    assert sorted(calls) == sorted(identifiers)
    assert snapshot["next_free"] == []
    assert snapshot["availability"]["reasons"]
    assert_rejected(client, tmp_path, 60, "Orchestrator")
    if "2.NE" in identifiers:
        assert_rejected(client, tmp_path, 61, "Orchestrator")
    assert_rejected(client, tmp_path, 255, "UNKNOWN")


@pytest.mark.parametrize("filename, embedded", [("BAD1", "OWN1"), ("bad1", "bad1")])
def test_unverified_manifest_identity_cannot_exclude_claims(
    client, tmp_path, live_options, filename, embedded,
):
    live_options()
    sites = tmp_path / "sites"
    sites.mkdir(exist_ok=True)
    (sites / "OWN1.json").write_text(json.dumps({
        "site": {"code": "OWN1"}, "lan": {"cidr": lan(60, 1)},
    }))
    (sites / f"{filename}.json").write_text(json.dumps({
        "site": {"code": embedded}, "lan": {"cidr": lan(61, 1)},
    }))
    snapshot = client.get("/api/options", params={"exclude": "OWN1"}).json()
    assert snapshot["next_free"] == []
    assert any(f"{filename}.json" in reason for reason in snapshot["availability"]["reasons"])
    assert {row["cidr"] for row in snapshot["occupied"] if row["source"] == "saved"} == {lan(61)}
    assert manual(client, lan(61), exclude="OWN1")["conflicts"]
    assert_rejected(client, tmp_path, 255, "UNKNOWN")


@pytest.mark.parametrize("role", ["LAN", "lna", "", None])
def test_unknown_saved_roles_retain_subnet_claims(client, tmp_path, live_options, role):
    live_options()
    sites = tmp_path / "sites"
    sites.mkdir(exist_ok=True)
    (sites / "OWN1.json").write_text(json.dumps({
        "site": {"code": "OWN1"}, "lan": {"cidr": lan(60, 1)},
        "interfaces": [
            {"name": "lan1", "role": role, "cidr": lan(61, 1)},
            {"name": "wan0", "role": "wan", "cidr": lan(62, 1)},
        ],
    }))
    snapshot = client.get("/api/options").json()
    assert any("unknown interface role" in reason for reason in snapshot["availability"]["reasons"])
    assert {row["cidr"] for row in snapshot["occupied"] if row["source"] == "saved"} == {
        lan(60), lan(61),
    }
    assert_rejected(client, tmp_path, 61, "saved site OWN1")
    assert_rejected(client, tmp_path, 62, "UNKNOWN")


@pytest.mark.parametrize("bad_seed", ["{", {"cidr": "192.168.255.1/bad"}, None])
def test_damaged_seed_fails_closed_and_recovers(client, tmp_path, live_options, bad_seed):
    live_options()
    seed_path = tmp_path / "seed.json"
    reservation = {"cidr": lan(60, 1), "label": "test hold"}
    seed_path.write_text(bad_seed if isinstance(bad_seed, str) else json.dumps({
        "subnets": [bad_seed, reservation],
    }))
    snapshot = client.get("/api/options").json()
    assert snapshot["next_free"] == []
    assert any("seed.json" in reason for reason in snapshot["availability"]["reasons"])
    assert_rejected(client, tmp_path, 255, "UNKNOWN")
    if not isinstance(bad_seed, str):
        assert_rejected(client, tmp_path, 60, "test hold")
    seed_path.write_text(json.dumps({"subnets": [reservation]}))
    snapshot = client.get("/api/options").json()
    assert snapshot["availability"]["complete"]
    assert snapshot["next_free"][0] == lan(255)
    assert_rejected(client, tmp_path, 60, "test hold")
    assert client.post("/api/sites", json=payload(255)).status_code == 200


def test_availability_exception_fallback_preserves_builtin_holds(
    client, monkeypatch, live_options,
):
    from app import validate

    live_options()

    def fail_seed(*args, **kwargs):
        raise OSError("fixture seed loader failure")

    monkeypatch.setattr(validate, "load_seed", fail_seed)
    assert manual(client, lan(255))["unknown"]
    assert manual(client, lan(248))["conflicts"]


@pytest.mark.parametrize("inventory, deployment", [
    ({}, None),
    ({"data": {}}, None),
    ([], None),
    ({"data": {"rows": []}}, None),
    ({"rows": {"data": {"items": {}}}}, None),
    ({"1.NE": {}}, {"modeIfs": [], "deployment": {"modeIfs": [
        {"applianceIPs": [{"ip": "192.168.40.1", "mask": 24, "lanSide": True}]},
    ]}}),
    ({"1.NE": {}}, {"data": {"modeIfs": []}, "result": {"modeIfs": []}}),
    ({"1.NE": {}}, {"modeIfs": None, "deployment": {"modeIfs": []}}),
    ({"1.NE": {}}, {"body": {"modeIfs": [], "config": {"modeIfs": []}}}),
    ({"1.NE": {}}, {"modeIfs": [], "deployment": {}}),
])
def test_ambiguous_inventory_blocks_free_until_recovery(
    client, tmp_path, monkeypatch, live_options, inventory, deployment,
):
    live_options()
    assert client.post("/api/sites", json=payload(41, "EDIT1")).status_code == 200
    clock = FakeClock()
    stub_orchestrator(monkeypatch, inventory, {"1.NE": deployment})
    live_options(fetchers={"orchestrator": options.fetch_orchestrator}, clock=clock, ttl=10)
    snapshot = client.get("/api/options").json()
    assert snapshot["sources"]["orchestrator"]["detail"]
    assert not snapshot["availability"]["complete"]
    assert snapshot["next_free"] == []
    assert_rejected(client, tmp_path, 40, "UNKNOWN")
    before = tree(tmp_path)
    edit = client.put("/api/sites/EDIT1", json=payload(40, "EDIT1"))
    assert edit.status_code == 400
    assert "UNKNOWN" in edit.json()["errors"]["0"]["lan_cidr"][0]
    assert tree(tmp_path) == before

    stub_orchestrator(monkeypatch, {"data": {"rows": [{"nePk": "1.NE"}]}},
                      {"1.NE": {"deployment": {"modeIfs": []}}})
    clock.advance(10)
    snapshot = client.get("/api/options").json()
    assert snapshot["availability"]["complete"]
    assert snapshot["next_free"]
    assert manual(client, lan(40))["valid"]
    assert client.post("/api/validate", json=payload(40)).json()["valid"]
    assert client.post("/api/sites", json=payload(40)).status_code == 200


@pytest.mark.parametrize("edit", [False, True])
@pytest.mark.parametrize("reservation", ["subnet", "code", "both"])
def test_final_refresh_precedes_single_seed_read(
    client, tmp_path, monkeypatch, live_options, edit, reservation,
):
    from app import validate

    seed = {}
    if reservation != "code":
        seed["subnets"] = [{"cidr": lan(40, 1), "label": "late hold"}]
    if reservation != "subnet":
        seed["taken_codes"] = ["RVB1"]
    seed_path = tmp_path / "seed.json"
    events = []
    load_seed = validate.load_seed

    def read_seed(*args, **kwargs):
        events.append("read")
        return load_seed(*args, **kwargs)

    def unifi():
        if armed:
            events.append("refresh")
            seed_path.write_text(json.dumps(seed))
        return {"networks": []}

    armed = False
    live_options(fetchers={"unifi": unifi})
    if edit:
        assert client.post("/api/sites", json=payload(41)).status_code == 200
    # Prime the cache so only the forced refresh changes the operator's seed.
    assert manual(client, lan(40))["valid"]
    before = tree(tmp_path)
    monkeypatch.setattr(validate, "load_seed", read_seed)
    armed = True
    if edit:
        response = client.put("/api/sites/RVB1", json=payload(40))
    else:
        response = client.post("/api/sites", json=payload(40))
    assert events == ["read", "refresh", "read"]
    assert response.status_code == 400
    errors = response.json()["errors"]["0"]
    if "subnets" in seed:
        assert "late hold" in errors["lan_cidr"][0]
    if "taken_codes" in seed:
        assert "already taken" in errors["code"][0]
    before[seed_path.relative_to(tmp_path)] = json.dumps(seed).encode()
    assert tree(tmp_path) == before
