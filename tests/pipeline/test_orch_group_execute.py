"""Issue #33 chunk 3 — orch_group execute: path/body corrections +
readback gates.  Mocked transport only: the autouse socket fence stays
untouched — every HTTP attempt is faked at the pipeline.http transport
seam, so no test constructs a real socket.

Covers the chunk-3 acceptance criteria:

1. happy path — exact call sequence (group-tree gate -> create ->
   discovered -> approve per appliance -> discovered re-read gate ->
   region array -> region readback), response ids captured;
2. idempotent re-run — group exists + appliances already approved ->
   zero POSTs issued;
3. failure at call N — stage ``ok: False``, calls 1..N-1 landed in
   ``report["landed_calls"]``, mapped error text in the summary;
4. dry-run parity — the four artifacts and the summary are byte-for-byte
   the historical dry-run output (corrections live only in execute).

No env VALUE is ever printed; fake tokens are obvious placeholders.
"""
from __future__ import annotations

import email.message
import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from pipeline import build_site
from pipeline import http as http_module
from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO
from pipeline.stages import orch_group

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk3",
    "MIST_TOKEN": "fake-mist-token-chunk3",
    "MIST_ORG_ID": "org-uuid-chunk3",
}

ORCH_BASE = "https://orch.example/gms/rest"

#: wizard lane default after orch_group (stages_skipped assertions).
STAGES_AFTER_ORCH_GROUP = [
    "orch_deploy", "orch_extras", "mist_site", "console_plan", "verify",
]


@pytest.fixture(autouse=True)
def _short_retry_budgets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(orch_group, "APPROVE_RETRY_BUDGET_S", 0.01)
    monkeypatch.setattr(orch_group, "APPROVE_RETRY_INTERVAL_S", 0.0)


# ------------------------------------------------------------- fixtures
def spring_manifest(*, with_tags: bool = True,
                    with_coords: bool = True,
                    lane: str = "wizard") -> dict[str, Any]:
    """Spring-Taylor shaped manifest (same as the chunk-2 spec) plus the
    execute-only ``appliance_tags`` mapping this stage consumes.

    ``lane`` defaults to ``wizard`` HERE: this suite covers the approve /
    site-code / region beats, which since the preconfig-only lane (Greg
    2026-12-11) run ONLY in the wizard lane.  The group-create-only
    behaviour of the default (preconfig_ztp) lane is covered by the
    explicit ``lane="preconfig_ztp"`` tests at the bottom of this file.
    """
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "generated_utc": "2026-12-05T20:00:00Z",
        "site": {
            "name": "Spring-Taylor",
            "code": "SPR1",
            "address": "1701 E Mossy Oaks Rd, Spring, TX 77389",
            "country_code": "US",
            "timezone": "America/Chicago",
            "lat": 30.0927438 if with_coords else None,
            "lng": -95.4546079 if with_coords else None,
            "geocode_needed": not with_coords,
            "notes": "",
        },
        "lan": {
            "cidr": "192.168.248.0/24",
            "vlan": 248,
            "gateway": "192.168.248.1",
            "ec01_ip": "192.168.248.2",
            "ec02_ip": "192.168.248.3",
        },
        "edge_ha": True,
        "deployment_type": "edge_ha",
        "vrrp": {
            "instances": [
                {"side": "lan", "vlan": 248, "vip": "192.168.248.1",
                 "group": 248},
            ],
            "ec01_priority": 200,
            "ec02_priority": 128,
        },
        "wan_labels": {
            "ec01": ["LOCAL_INET", "LOCAL_INET2"],
            "ec02": ["LOCAL_INET2", "LOCAL_INET"],
        },
        "region": "NorthAmerica",
        "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
        "base_license_tier": {"display": "Unlimited",
                              "bandwidth": 1000000000},
        "advanced_security_license": True,
        "ids_mode": "ips_lookaside",
        "hpe_sse": True,
        "mist_onboarding": True,
        "deployment_lane": lane,
    }
    if with_tags:
        manifest["appliance_tags"] = {"ec01": "SPR1-EC01",
                                      "ec02": "SPR1-EC02"}
    return manifest


def write_manifest(tmp_path: Path, **kwargs: Any) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(spring_manifest(**kwargs)), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays scripted
    outcomes — the same seam the chunk-1/2 suites fake."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self.outcomes: list[Any] = []

    def add(self, *outcomes: Any) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    def __call__(self, request: Any, timeout: float) -> Any:
        headers = {key.lower(): value for key, value in request.header_items()}
        self.seen.append({
            "method": request.get_method(),
            "url": request.full_url,
            "headers": headers,
            "body": request.data,
            "timeout": timeout,
        })
        if not self.outcomes:
            return 200, b"{}"
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        _tag, status, body = outcome
        return status, body


def http_error(code: int, body: bytes = b"") -> urllib.error.HTTPError:
    """A REAL HTTPError (fp-backed) — the type ExecuteHttp must map."""
    return urllib.error.HTTPError(
        "https://orch.example/gms/rest/x", code, f"HTTP {code}",
        email.message.Message(), io.BytesIO(body),
    )


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def make_io(tmp_path: Path, fake: FakeTransport) -> StageIO:
    """Direct StageIO seam: injected ExecuteHttp + fake transport."""
    ledger = CallLedger()
    provider = Provider(name="orch", base=ORCH_BASE,
                        headers={"X-Auth-Token": "fake-orch-key-chunk3"})
    return StageIO(dry_run=False, out_dir=tmp_path / "out",
                   http=ExecuteHttp({"orch": provider}, ledger,
                                    transport=fake))


def make_ctx(**kwargs: Any) -> BuildContext:
    return BuildContext.from_manifest(spring_manifest(**kwargs))


# ------------------------------------------------------- scripted worlds
GROUP_TREE: list[dict[str, Any]] = [
    {"id": "0.Network", "name": "Root", "parentId": ""},
    {"id": "6.Network", "name": "Network", "parentId": "0.Network"},
    {"id": "13.Network", "name": "Orlando", "parentId": "6.Network"},
]

#: Discovered rows carry TAGS, not serials — a fresh EC-V has no serial
#: until the Cloud Portal assigns one at registration.
DISCOVERED_ROWS: list[dict[str, Any]] = [
    {"id": 91, "tag": "SPR1-EC01", "model": "ECV"},
    {"id": 92, "tag": "SPR1-EC02", "model": "ECV"},
]

REGION_MAP: dict[str, Any] = {
    "19.NE": {"regionId": 1, "regionName": "NorthAmerica"},
    "20.NE": {"regionId": 1, "regionName": "NorthAmerica"},
}


def happy_outcomes() -> tuple[Any, ...]:
    """Group absent, both appliances discovered: the full 8-call run."""
    return (
        ok(GROUP_TREE),                       # 1 GET /gms/group
        ok({"id": "16.Network"}),             # 2 POST /gms/group/new
        ok(DISCOVERED_ROWS),                  # 3 GET /appliance/discovered
        ok("19.NE"),                          # 4 POST approve?id=91
        ok("20.NE"),                          # 5 POST approve?id=92
        ok([]),                               # 6 GET discovered (re-read)
        ok({"result": True}),                 # 7 POST /regions/appliances
        ok(REGION_MAP),                       # 8 GET /regions/appliances
    )


# ------------------------------------------------------------ happy path
def test_execute_happy_path_call_sequence(tmp_path: Path) -> None:
    """AC1: exact call sequence, corrected paths/bodies, ids captured."""
    fake = FakeTransport().add(*happy_outcomes())
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    seen = fake.seen
    assert [call["method"] for call in seen] == [
        "GET", "POST", "GET", "POST", "POST", "GET", "POST", "GET",
    ]
    assert seen[0]["url"] == ORCH_BASE + "/gms/group"
    # corrected route: /gms/group/new (never the dry-run /group/new)
    assert seen[1]["url"] == ORCH_BASE + "/gms/group/new"
    assert json.loads(seen[1]["body"]) == {"name": "Spring", "parentId": "6.Network"}
    assert seen[2]["url"] == ORCH_BASE + "/appliance/discovered"
    # corrected approve: ?id=<discoveryId>, one appliance at a time
    assert (seen[3]["url"]
            == ORCH_BASE + "/appliance/discovered/approve?id=91")
    assert json.loads(seen[3]["body"]) == {
        "id": "16.Network", "latitude": 30.0927438,
        "longitude": -95.4546079, "networkRole": 0,
    }
    assert (seen[4]["url"]
            == ORCH_BASE + "/appliance/discovered/approve?id=92")
    # region: corrected ARRAY body carrying the approve-returned nePks
    assert seen[6]["url"] == ORCH_BASE + "/regions/appliances"
    assert json.loads(seen[6]["body"]) == [
        {"nePk": "19.NE", "regionId": 1},
        {"nePk": "20.NE", "regionId": 1},
    ]
    assert seen[7]["url"] == ORCH_BASE + "/regions/appliances"

    # response ids captured in the ledger: groupId + discoveryId -> nePk
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 9))
    assert calls[1]["response_id"] == "16.Network"
    assert calls[3]["response_id"] == "19.NE"
    assert calls[3]["params"] == {"id": "91"}
    assert calls[4]["response_id"] == "20.NE"
    assert calls[4]["params"] == {"id": "92"}
    assert all(call["ok"] for call in calls)

    # execute-only artifact records the nePk provenance
    detail = json.loads((tmp_path / "out" / "group-execute.json")
                        .read_text(encoding="utf-8"))
    assert detail["group"] == {"name": "Spring", "parentId": "6.Network",
                               "id": "16.Network", "existing": False}
    assert detail["approvals"] == [
        {"appliance": "ec01", "tag": "SPR1-EC01", "discovery_id": 91,
         "nePk": "19.NE", "nePk_source": "approve-response"},
        {"appliance": "ec02", "tag": "SPR1-EC02", "discovery_id": 92,
         "nePk": "20.NE", "nePk_source": "approve-response"},
    ]
    assert detail["not_discovered"] == []
    assert detail["region"]["skipped"] is False
    assert detail["region"]["readback"] == REGION_MAP
    assert "group 'Spring' created (16.Network)" in result.summary
    assert "readback verified" in result.summary
    assert result.artifacts[-1] == "group-execute.json"
    assert result.artifacts[:4] == [
        "group-create.json", "appliance-approve.json",
        "site-code.json", "region-assign.json",
    ]


# --------------------------------------------------------- idempotency
def test_execute_re_run_zero_posts(tmp_path: Path) -> None:
    """AC2: group exists + appliances already approved -> zero POSTs."""
    fake = FakeTransport().add(
        ok(GROUP_TREE + [{"id": "17.Network", "name": "Spring",
                          "parentId": "6.Network"}]),
        ok([]),  # discovered: both appliances already approved
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok, result.summary
    assert len(fake.seen) == 2
    assert all(call["method"] == "GET" for call in fake.seen)
    assert io.calls and all(call["ok"] for call in io.calls)
    detail = json.loads((tmp_path / "out" / "group-execute.json")
                        .read_text(encoding="utf-8"))
    assert detail["group"] == {"name": "Spring", "parentId": "6.Network",
                               "id": "17.Network", "existing": True}
    assert detail["approvals"] == []
    assert detail["not_discovered"] == ["ec01", "ec02"]
    assert detail["region"]["skipped"] is True
    assert "existing" in result.summary
    assert "idempotent re-run" in result.summary


def test_execute_group_create_when_absent_but_appliances_approved(
        tmp_path: Path) -> None:
    """Group missing (create still needed), appliances already approved:
    exactly one POST — the group create; no approve/region writes."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok({"id": "16.Network"}),
        ok([]),
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok, result.summary
    posts = [call for call in fake.seen if call["method"] == "POST"]
    assert len(posts) == 1
    assert posts[0]["url"] == ORCH_BASE + "/gms/group/new"
    assert len(io.calls) == 3


# ------------------------------------------------------------ failure
def test_execute_failure_mid_approve_via_run_build(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC3: failure at call 4 (first approve) -> stage ok False, calls
    1..3 landed, mapped error in the summary, later stages skipped, and
    the region POST never dispatched."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    fake = FakeTransport().add(
        ok(GROUP_TREE),                       # 1 landed
        ok({"id": "16.Network"}),             # 2 landed
        ok(DISCOVERED_ROWS),                  # 3 landed
        http_error(500, b"orch exploded"),    # 4 fails
        ok([]),                               # never reached
        ok({"result": True}),                 # region POST — never reached
        ok(REGION_MAP),                       # region readback — never
    )
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path), tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        # chunk 9: eve_lab execute now needs EVE_* env (unset in this
        # HTTP-only world) — pin the lane minus eve_lab; it made zero
        # HTTP calls before, so every count below is unchanged.
        stages="orch_group,orch_deploy,orch_extras,mist_site,"
               "console_plan,verify",
    )

    assert exit_code == 1 and report["ok"] is False
    by_name = {stage["name"]: stage for stage in report["stages"]}
    orch = by_name["orch_group"]
    assert orch["ok"] is False
    assert orch["summary"].startswith("ServerError:")
    assert "HTTP 500" in orch["summary"]
    # the in-stage catch keeps the artifact list in the failing result
    assert "group-create.json" in orch["artifacts"]
    # calls 1..3 landed; call 4 failed with the mapped status
    assert report["landed_calls"] == 3
    assert report["failed_calls"] == 1
    calls = report["calls"]
    assert [call["seq"] for call in calls] == [1, 2, 3, 4]
    assert [call["ok"] for call in calls] == [True, True, True, False]
    assert calls[3]["status"] == "500"
    assert "orch exploded" in str(calls[3]["error"])
    # execute implies stop-on-failure: the rest of the lane is skipped
    assert report["stages_skipped"] == STAGES_AFTER_ORCH_GROUP
    # the region POST + readback were never dispatched
    assert len(fake.outcomes) == 3
    # no secret VALUE ever reaches the report
    text = json.dumps(report)
    assert ENV["ORCH_API_KEY"] not in text


def test_execute_derived_default_tags_when_manifest_omits_them(
        tmp_path: Path) -> None:
    """[Amended 2026-12-07 per Greg: no manual tag entry] a manifest
    WITHOUT appliance_tags derives the site-code convention CODE-ECn,
    and the approve flow matches the discovery rows on those derived
    tags (explicit manifest values still override)."""
    fake = FakeTransport().add(*happy_outcomes())
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(with_tags=False), io)

    assert result.ok, result.summary
    assert fake.outcomes == []      # the full scripted approve run consumed
    detail = json.loads((tmp_path / "out" / "group-execute.json")
                        .read_text(encoding="utf-8"))
    assert detail["approvals"] == [
        {"appliance": "ec01", "tag": "SPR1-EC01", "discovery_id": 91,
         "nePk": "19.NE", "nePk_source": "approve-response"},
        {"appliance": "ec02", "tag": "SPR1-EC02", "discovery_id": 92,
         "nePk": "20.NE", "nePk_source": "approve-response"},
    ]
    assert detail["not_discovered"] == []


def test_execute_missing_coords_fails_before_any_call(
        tmp_path: Path) -> None:
    """geocode_needed unresolved -> failure before any live call."""
    fake = FakeTransport()
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(with_coords=False), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "site.lat/site.lng" in result.summary
    assert fake.seen == []
    assert io.calls == []


def test_execute_approve_without_ne_pk_stops_before_region(
        tmp_path: Path) -> None:
    """Approve returned no nePk -> refuse to region-assign a guessed nePk;
    the region POST is never dispatched."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok({"id": "16.Network"}),
        ok(DISCOVERED_ROWS),
        ok({"result": True}),   # approve reply without a nePk
        ok({"result": True}),   # region POST — must never be reached
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok is False
    assert "returned no nePk" in result.summary
    assert [call["method"] for call in fake.seen] == [
        "GET", "POST", "GET", "POST",
    ]
    assert len(fake.outcomes) == 1  # the region POST never dispatched


def test_execute_approve_readback_gate(tmp_path: Path) -> None:
    """An appliance still in discovered after approve -> gate failure
    before the region write."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok({"id": "16.Network"}),
        ok(DISCOVERED_ROWS),
        ok({"nePk": "19.NE"}),
        ok({"nePk": "20.NE"}),
        ok(DISCOVERED_ROWS),   # re-read: ec01 never left the list
        ok({"result": True}),  # region POST — never reached
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok is False
    assert "approve readback gate" in result.summary
    assert "SPR1-EC01" in result.summary
    assert len(fake.outcomes) == 1


def test_execute_region_readback_mismatch(tmp_path: Path) -> None:
    """Readback shows the wrong region -> stage fails with the observed
    state, never silently ok."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok({"id": "16.Network"}),
        ok(DISCOVERED_ROWS),
        ok({"nePk": "19.NE"}),
        ok({"nePk": "20.NE"}),
        ok([]),
        ok({"result": True}),
        ok({"19.NE": {"regionId": 0, "regionName": "Default"},
            "20.NE": {"regionId": 1, "regionName": "NorthAmerica"}}),
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok is False
    assert "region readback gate" in result.summary
    assert "19.NE" in result.summary


# -------------------------------------------------------- dry-run parity
def test_dry_run_output_unchanged(tmp_path: Path) -> None:
    """AC4: dry-run keeps the exact historical artifacts and summary —
    no calls, no group-execute.json, corrections invisible."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = orch_group.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == [
        "group-create.json", "appliance-approve.json",
        "site-code.json", "region-assign.json",
    ]
    # the exact pre-execute summary string
    assert result.summary == (
        "group 'Spring' (parent 6) + 2 appliance(s) -> region NorthAmerica"
    )
    assert io.calls == []
    assert not (tmp_path / "out" / "group-execute.json").exists()
    # dry-run artifact bytes unchanged: the [X]-wrong paths are still
    # recorded as-is (corrections live only in the execute block)
    create = json.loads((tmp_path / "out" / "group-create.json")
                        .read_text(encoding="utf-8"))
    assert create["path"] == "/group/new"
    region = json.loads((tmp_path / "out" / "region-assign.json")
                        .read_text(encoding="utf-8"))
    assert region["body"] == {"regionId": 1, "regionName": "NorthAmerica",
                              "nePks": ["19.NE", "20.NE"]}


def test_dry_run_stage_makes_no_call_attempts(tmp_path: Path) -> None:
    """The dry-run stage never reaches io.call (which would raise
    NetworkDisabled) — execute wiring is invisible on this path."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    orch_group.run(make_ctx(), io)
    assert io.calls == []
    assert not (tmp_path / "out" / "group-execute.json").exists()


# ------------------------------------------------------------ helpers
def test_ne_pk_extraction_shapes() -> None:
    """The approve reply shape is [U] — extraction is defensive but only
    accepts real ``<n>.NE`` values."""
    assert orch_group._ne_pk_from_response({"nePk": "19.NE"}) == "19.NE"
    assert (orch_group._ne_pk_from_response(
        {"data": {"appliances": [{"nePk": "20.NE"}]}}) == "20.NE")
    assert orch_group._ne_pk_from_response(["x", {"nePk": "7.NE"}]) == "7.NE"
    assert orch_group._ne_pk_from_response({"nePk": "garbage"}) is None
    assert orch_group._ne_pk_from_response({"result": True}) is None
    assert orch_group._ne_pk_from_response(None) is None


def test_group_id_from_create_shapes() -> None:
    assert (orch_group._group_id_from_create({"id": "16.Network"})
            == "16.Network")
    assert orch_group._group_id_from_create({"groupId": 16}) == "16.Network"
    assert orch_group._group_id_from_create({}) is None
    assert orch_group._group_id_from_create("ok") is None


def test_find_group_walks_nested_tree() -> None:
    """The live tree shape is only half-verified — the walker tolerates
    nested ``children`` as well as a flat list."""
    nested = {"id": "0.Network", "name": "Root", "children": [
        {"id": "6.Network", "name": "Network", "parentId": "0.Network",
         "children": [
             {"id": "13.Network", "name": "Orlando", "parentId": "6.Network"},
             {"id": "17.Network", "name": "Spring", "parentId": "6.Network"},
         ]},
    ]}
    node = orch_group._find_group(nested, "Spring", 6)
    assert node is not None and node["id"] == "17.Network"
    # a same-name node under a DIFFERENT parent must not match
    assert orch_group._find_group(
        [{"id": "99.Network", "name": "Spring", "parentId": "9.Network"}],
        "Spring", 6) is None


def test_create_without_id_resolves_via_tree_readback(
        tmp_path: Path) -> None:
    """Create reply carries no id -> resolve from a second tree read;
    never guess the group id."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),                       # no Spring yet
        ok({"status": "ok"}),                 # create: no id in reply
        ok(GROUP_TREE + [{"id": "18.Network", "name": "Spring",
                          "parentId": "6.Network"}]),  # fallback readback
        ok([]),                               # discovered: empty
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok, result.summary
    detail = json.loads((tmp_path / "out" / "group-execute.json")
                        .read_text(encoding="utf-8"))
    assert detail["group"]["id"] == "18.Network"
    assert detail["group"]["existing"] is False
    assert [call["url"].rsplit("/", 1)[-1] for call in fake.seen] == [
        "group", "new", "group", "discovered",
    ]


# ------------------------------------- [ALP1 2026-12-09] portal-relay fix
#: The exact live failure body from run dca56625 (HTTP 400 at the first
#: approve of a JUST-registered box): the orch reaches a fresh appliance
#: through the cloud-relay portal websocket, whose DH handshake is still
#: negotiating seconds after registration.
DH_BODY = (b"Unable to Connect to the appliance null: null: null "
           b"Rest request was interrupted by PortalWebSocketException: "
           b"[GET] /systemInfo?_=25326780 messageID: a9b15aa5 "
           b"exception: PortalWS: DH key exchange is not completed")


def test_approve_portal_relay_handshake_settles_and_succeeds(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The ALP1 world: the first approve 400s on the relay handshake,
    the settle retry lands the nePk, and the run continues — the failed
    attempt stays in the ledger as evidence."""
    monkeypatch.setattr(orch_group, "APPROVE_RETRY_INTERVAL_S", 0.0)
    fake = FakeTransport().add(
        ok(GROUP_TREE),                      # 1 group tree
        ok({"id": "16.Network"}),           # 2 group create
        ok(DISCOVERED_ROWS),                 # 3 discovered read
        http_error(400, DH_BODY),            # 4 approve ec01: DH not ready
            ok(DISCOVERED_ROWS),                 # 5 re-resolve
            ok("19.NE"),                        # 6 settle retry: approved
            ok("20.NE"),                        # 7 approve ec02
            ok([]),                              # 8 discovered re-read
            ok({"result": True}),                # 9 region POST
            ok(REGION_MAP),                      # 10 region readback
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok, result.summary
    assert "readback verified" in result.summary
    # TWO approve POSTs for ec01 (the settle attempt + the success)
    approve_urls = [call["url"] for call in fake.seen if "approve?" in call["url"]]
    assert approve_urls == [
        ORCH_BASE + "/appliance/discovered/approve?id=91",
        ORCH_BASE + "/appliance/discovered/approve?id=91",
        ORCH_BASE + "/appliance/discovered/approve?id=92",
    ]
    # the ledger records the failed settle attempt, then the success
    failed = [call for call in io.calls if not call["ok"]]
    assert len(failed) == 1
    assert "DH key exchange" in failed[0]["error"]
    assert [call["seq"] for call in io.calls] == list(range(1, 11))


def test_approve_relay_never_settles_fails_legibly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A relay handshake that never completes inside the budget is a
    loud, NAMED failure — never a silent spin and never mislabeled."""
    monkeypatch.setattr(orch_group, "APPROVE_RETRY_BUDGET_S", 0.0)
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok({"id": "16.Network"}),
        ok(DISCOVERED_ROWS),
        http_error(400, DH_BODY),            # never settles
        ok(DISCOVERED_ROWS),                 # required re-resolution
        ok("19.NE"),                         # never reached
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok is False
    assert "portal-relay" in result.summary
    assert "cloud-relay handshake" in result.summary
    assert "Check portal connectivity" in result.summary
    # the ec02 approve and the region POST never dispatched
    assert fake.outcomes != []


def test_approve_non_relay_error_fails_at_once(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A 400 that is NOT the relay handshake (e.g. 'discovery id not
    found') fails immediately — a genuine approval error must never
    burn the settle budget."""
    sleeps: list[float] = []
    monkeypatch.setattr(orch_group.time, "sleep",
                        lambda seconds: sleeps.append(seconds))
    monkeypatch.setattr(orch_group, "APPROVE_RETRY_BUDGET_S", 300.0)
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok({"id": "16.Network"}),
        ok(DISCOVERED_ROWS),
        http_error(400, b"discovery id 91 not found"),
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(), io)

    assert result.ok is False
    assert sleeps == []                      # no settle retry at all
    assert len(fake.seen) == 4               # exactly one approve POST


# ------------------------------------- preconfig-only lane: group create
# [Greg 2026-12-11] the DEFAULT lane runs this stage as group create
# only: approval rides the preconfig autoApply, site-code/region ride
# the preconfig YAML + the ecv_register convergence gate.  These tests
# pin that reduction AND the wizard lane's byte-identical behaviour
# (covered by every test above).
ZTP_GROUP_TREE: list[dict[str, Any]] = GROUP_TREE + [
    {"id": "16.Network", "name": "Spring", "parentId": "6.Network"},
]


def test_ztp_lane_group_exists_fast_path_one_call(tmp_path: Path) -> None:
    """Idempotent fast path: the group is already in the tree -> exactly
    ONE ``GET /gms/group``, zero POSTs, no discovered/approve/region call
    at all."""
    fake = FakeTransport().add(ok(ZTP_GROUP_TREE))
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(lane="preconfig_ztp"), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert len(fake.seen) == 1
    assert fake.seen[0]["method"] == "GET"
    assert fake.seen[0]["url"] == ORCH_BASE + "/gms/group"
    assert "group 'Spring' existing" in result.summary
    assert "group create only (preconfig-only lane" in result.summary
    # execute artifacts: group-create + group-execute, nothing else
    assert result.artifacts == ["group-create.json", "group-execute.json"]
    detail = json.loads((tmp_path / "out" / "group-execute.json")
                        .read_text(encoding="utf-8"))
    assert detail["lane"] == "preconfig_ztp"
    assert detail["beats"] == ["group-create"]
    assert detail["group"]["existing"] is True
    assert detail["approvals"] == []
    assert detail["region"]["skipped"] is True


def test_ztp_lane_group_create_when_absent(tmp_path: Path) -> None:
    """Group absent -> ``GET /gms/group`` -> ``POST /gms/group/new`` ->
    tree readback for the id (3 calls), then STOP: the discovered read,
    the approve POSTs and the region pair never dispatch."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),                     # 1 GET /gms/group
        ok({}),                             # 2 POST /gms/group/new (no id)
        ok(ZTP_GROUP_TREE),                 # 3 GET /gms/group readback
    )
    io = make_io(tmp_path, fake)
    result = orch_group.run(make_ctx(lane="preconfig_ztp"), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert [call["method"] for call in fake.seen] == ["GET", "POST", "GET"]
    assert "group 'Spring' created" in result.summary
    assert "group create only (preconfig-only lane" in result.summary
    detail = json.loads((tmp_path / "out" / "group-execute.json")
                        .read_text(encoding="utf-8"))
    assert detail["group"] == {"name": "Spring", "parentId": "6.Network",
                               "id": "16.Network", "existing": False}
    assert detail["not_discovered"] == []


def test_ztp_lane_dry_run_writes_group_create_only(tmp_path: Path) -> None:
    """Dry-run in the default lane: ``group-create.json`` ALONE — the
    approve / site-code / region-assign payloads are wizard-lane
    artifacts and never appear, and the summary is lane-aware."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = orch_group.run(make_ctx(lane="preconfig_ztp"), io)

    assert result.ok, result.summary
    assert result.artifacts == ["group-create.json"]
    assert result.summary == "group 'Spring' (parent 6)"
    assert io.calls == []
    out = tmp_path / "out"
    for gone in ("appliance-approve.json", "site-code.json",
                 "region-assign.json", "group-execute.json"):
        assert not (out / gone).exists()
    create = json.loads((out / "group-create.json").read_text(encoding="utf-8"))
    assert create["path"] == "/group/new"


def test_ztp_lane_skips_tag_and_coord_gates(tmp_path: Path) -> None:
    """No appliance_tags and no coordinates are FINE in the default lane
    (nothing here approves), while the wizard lane still refuses before
    any call — the two behaviours are lane-driven, not duplicated."""
    fake = FakeTransport().add(ok(ZTP_GROUP_TREE))
    io = make_io(tmp_path, fake)
    result = orch_group.run(
        make_ctx(with_tags=False, with_coords=False, lane="preconfig_ztp"),
        io,
    )
    assert result.ok, result.summary
    assert len(fake.seen) == 1

    wizard_io = make_io(tmp_path, FakeTransport())
    wizard = orch_group.run(
        make_ctx(with_tags=False, with_coords=False, lane="wizard"),
        wizard_io,
    )
    assert wizard.ok is False
    # tags are DERIVED (<CODE>-EC0n) when the manifest omits them, so the
    # wizard lane's first refusal here is the coordinates gate
    assert "site.lat/site.lng" in wizard.summary
    assert wizard_io.calls == []            # refused before any call


def test_approve_sends_numeric_coordinates_when_the_site_has_none(
        tmp_path: Path) -> None:
    """TST1 2026-12-13: null lat/lng -> orch 400 on the first cold approve.

    A site saved without geocoding must still approve: the body carries
    numeric 0.0, never JSON null (pyedgeconnect's own recipe default).
    """
    fake = FakeTransport().add(ok({"nePk": "41.NE"}))
    io = make_io(tmp_path, fake)
    orch_group._approve_with_settle(
        io, "ec01", "TST1-EC01", 74, "32.Network", None, None)

    approve = [c for c in fake.seen
               if "discovered/approve" in str(c.get("url"))][-1]
    body = json.loads(approve["body"])          # the fake records raw bytes
    assert body["id"] == "32.Network"
    assert body["latitude"] == 0.0 and body["longitude"] == 0.0
    assert body["networkRole"] == 0


def test_select_row_prefers_live_identity_and_serial_match() -> None:
    stale = {"id": 120, "applianceInfo": {"site": "ACC1-EC02",
             "hostName": "silverpeak-a1acd3", "serial": "STALE"},
             "reachabilityStatus": "unreachable", "discoveredTime": "1"}
    live = {"id": 122, "applianceInfo": {"site": "ACC1-EC02",
            "hostName": "ACC1-EC02", "serial": "LIVE"},
            "reachabilityStatus": "reachable", "discoveredTime": "2"}
    assert orch_group.select_row(
        [stale, live], "ACC1-EC02", planned_hostname="ACC1-EC02") is live
    assert orch_group.select_row(
        [stale, live], "ACC1-EC02", planned_hostname="ACC1-EC02",
        serial="STALE") is stale


def test_approve_reresolves_from_stale_to_live_row(tmp_path: Path) -> None:
    rows = [
        {"id": 120, "applianceInfo": {"site": "ACC1-EC02",
         "hostName": "silverpeak-a1acd3"}, "reachable": False},
        {"id": 122, "applianceInfo": {"site": "ACC1-EC02",
         "hostName": "ACC1-EC02"}, "reachable": True},
    ]
    fake = FakeTransport().add(http_error(400, DH_BODY), ok(rows), ok("42.NE"))
    io = make_io(tmp_path, fake)
    result = orch_group._approve_with_settle(
        io, "ec02", "ACC1-EC02", 120, "32.Network", 0, 0,
        planned_hostname="ACC1-EC02",
        resolve=lambda: orch_group._discovered_rows(io.call(
            orch_group.STAGE, "orch", "GET", "/appliance/discovered")))
    assert result == "42.NE"
    assert [int(c["url"].split("id=")[1]) for c in fake.seen
            if "discovered/approve" in c["url"]] == [120, 122]
    assert ["approve" if "approve" in c["url"] else "get"
            for c in fake.seen] == ["approve", "get", "approve"]


def test_approve_switches_away_from_a_named_row_that_never_handshakes(
        tmp_path: Path) -> None:
    """[live ACC1 shape, card t_1647b43d] The STALE row carries the planned
    hostname and reads reachable; the live box registered with its factory
    hostname.  Ranking alone prefers the dead row forever, so a row that
    already failed the handshake must be deprecated and the next candidate
    approved."""
    rows = [
        {"id": 120, "applianceInfo": {"site": "ACC1-EC02",
         "hostName": "ACC1-EC02", "softwareVersion": "9.7.2.1"},
         "reachabilityStatus": "reachable"},
        {"id": 122, "applianceInfo": {"site": "ACC1-EC02",
         "hostName": "silverpeak-a1acd3", "softwareVersion": "9.6.4.1"},
         "reachabilityStatus": "reachable"},
    ]
    preferred = orch_group.select_row(
        rows, "ACC1-EC02", planned_hostname="ACC1-EC02")
    assert preferred is not None and preferred["id"] == 120
    deprecated = orch_group.select_row(
        rows, "ACC1-EC02", planned_hostname="ACC1-EC02", exclude_ids={120})
    assert deprecated is not None and deprecated["id"] == 122
    fake = FakeTransport().add(http_error(400, DH_BODY), ok(rows), ok("42.NE"))
    io = make_io(tmp_path, fake)
    result = orch_group._approve_with_settle(
        io, "ec02", "ACC1-EC02", 120, "32.Network", 0, 0,
        planned_hostname="ACC1-EC02",
        resolve=lambda: orch_group._discovered_rows(io.call(
            orch_group.STAGE, "orch", "GET", "/appliance/discovered")))
    assert result == "42.NE"
    assert [int(c["url"].split("id=")[1]) for c in fake.seen
            if "discovered/approve" in c["url"]] == [120, 122]


def test_approve_expiry_lists_every_candidate(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(orch_group, "APPROVE_RETRY_BUDGET_S", 0.0)
    rows = [
        {"id": 120, "hostname": "silverpeak-a1acd3", "softwareVersion": "9.7.2.1",
         "serial": "SER120", "applianceInfo": {"site": "ACC1-EC02"}, "reachable": False},
        {"id": 121, "hostname": "silverpeak-b2bc34", "softwareVersion": "9.6.4.1",
         "serial": "SER121", "applianceInfo": {"site": "ACC1-EC02"}, "reachability": "down"},
    ]
    fake = FakeTransport().add(http_error(400, DH_BODY), ok(rows))
    io = make_io(tmp_path, fake)
    with pytest.raises(ValueError) as caught:
        orch_group._approve_with_settle(
            io, "ec02", "ACC1-EC02", 120, "32.Network", 0, 0,
            resolve=lambda: orch_group._discovered_rows(io.call(
                orch_group.STAGE, "orch", "GET", "/appliance/discovered")))
    message = str(caught.value)
    for value in ("120", "121", "silverpeak-a1acd3", "silverpeak-b2bc34",
                  "9.7.2.1", "9.6.4.1", "SER120", "SER121", "DH key exchange"):
        assert value in message
