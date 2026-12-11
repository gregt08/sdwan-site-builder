"""mac_assign execute — the ECOS interface-MAC beat extracted from
orch_deploy (ZTP lane redesign, Greg 2026-12-11).

Mocked transport only: the autouse socket fence stays untouched — every
HTTP attempt is faked at the ``pipeline.http`` transport seam.

Covered here:

1. dry-run parity — ``mac-assign.json`` plan, ZERO calls;
2. idempotent fast path — every target already carries an ECOS MAC ->
   zero writes (the 2026-12-08 live shape: assigned interfaces, empty pool);
3. the write path — Unassigned targets + a pool -> ONE
   ``POST /appliance/rest?url=networkInterfaces`` then the readback assert;
4. loud refusals — an empty pool never guesses a MAC; a reconcile miss
   refuses BEFORE any write;
5. non-edge_ha — orch_deploy's original gate: zero calls, recorded skip.

The MAC-derivation logic itself is byte-identical to orch_deploy's (it IS
orch_deploy's — one implementation, two callers).
"""
from __future__ import annotations

import email.message
import io as _io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO, mac_assign

ORCH_BASE = "https://orch.example/gms/rest"

#: Obviously-fake credentials — never real values, never printed.
FAKE_KEY = "fake-orch-key-macassign"

#: The approval wait consults a REAL 15 s poll interval — captured at
#: import so a test can still assert the production value below.
PRODUCTION_APPROVAL_INTERVAL_S = mac_assign.APPROVAL_POLL_INTERVAL_S


@pytest.fixture(autouse=True)
def _zero_approval_poll_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sleep-safety: pin the approval-wait poll interval to 0 in EVERY
    test of this file, so a scripted world that never converges fails on
    the budget instead of hanging the suite."""
    monkeypatch.setattr(mac_assign, "APPROVAL_POLL_INTERVAL_S", 0.0)


# ------------------------------------------------------------- fixtures
def spring_manifest(*, with_tags: bool = True) -> dict[str, Any]:
    """Spring-Taylor shaped edge_ha manifest (the proven SPR1 spec)."""
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "generated_utc": "2026-12-05T20:00:00Z",
        "site": {
            "name": "Spring-Taylor",
            "code": "SPR1",
            "address": "1701 E Mossy Oaks Rd, Spring, TX 77389",
            "country_code": "US",
            "timezone": "America/Chicago",
            "lat": 30.0927438,
            "lng": -95.4546079,
            "geocode_needed": False,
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
        "deployment_lane": "preconfig_ztp",
    }
    if with_tags:
        manifest["appliance_tags"] = {"ec01": "SPR1-EC01",
                                      "ec02": "SPR1-EC02"}
    return manifest


def standalone_manifest() -> dict[str, Any]:
    """Standalone shape: ec01 only, NOT edge_ha (the beat's original gate)."""
    manifest = spring_manifest(with_tags=False)
    manifest["deployment_type"] = "standalone"
    manifest["edge_ha"] = False
    manifest.pop("vrrp")
    manifest["lan"].pop("ec02_ip")
    return manifest


def make_ctx(**kwargs: Any) -> BuildContext:
    return BuildContext.from_manifest(spring_manifest(**kwargs))


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays scripted
    outcomes — the same seam every execute suite fakes."""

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
        email.message.Message(), _io.BytesIO(body),
    )


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def make_io(tmp_path: Path, fake: FakeTransport) -> StageIO:
    """Direct StageIO seam: injected ExecuteHttp + fake transport."""
    ledger = CallLedger()
    provider = Provider(name="orch", base=ORCH_BASE,
                        headers={"X-Auth-Token": FAKE_KEY})
    return StageIO(dry_run=False, out_dir=tmp_path / "out",
                   http=ExecuteHttp({"orch": provider}, ledger,
                                    transport=fake))


def approved_rows(ec01_pk: str = "19.NE",
                  ec02_pk: str = "20.NE") -> list[dict[str, Any]]:
    """Verified shape: rows nest applianceInfo with the hostname, plus
    the row nePk."""
    return [
        {"nePk": ec01_pk, "uuid": "uuid-ec01", "publicIp": "203.0.113.10",
         "applianceInfo": {"hostname": "Spring-Taylor-EC01"}},
        {"nePk": ec02_pk, "uuid": "uuid-ec02", "publicIp": "203.0.113.11",
         "applianceInfo": {"hostname": "Spring-Taylor-EC02"}},
    ]


def staged_rows(ec01_nepk: str = "19.NE",
                ec02_nepk: str = "20.NE") -> list[dict[str, Any]]:
    """The staged preconfig rows for BOTH appliances — the shape
    ``GET /gms/appliance/preconfiguration`` answers (name/tag keyed, the
    ``nepk`` filled only once autoApply lands the row)."""
    return [
        {"id": 30, "name": "Spring-Taylor-EC01", "tag": "SPR1-EC01",
         "taskstatus": 2, "completionstatus": True, "nepk": ec01_nepk},
        {"id": 31, "name": "Spring-Taylor-EC02", "tag": "SPR1-EC02",
         "taskstatus": 2, "completionstatus": True, "nepk": ec02_nepk},
    ]


#: Phase-9.1 fast path: every active interface already carries an ECOS
#: MAC and the pool is empty -> zero writes (the working-site shape).
ASSIGNED_IFSTATE: dict[str, Any] = {
    "ifInfo": [
        {"ifname": "mgmt0", "mac": "02:00:00:00:00:01", "admin": True,
         "mtu": 1500, "comboPortConfig": 0},
        {"ifname": "lan0", "mac": "02:00:00:00:00:02", "admin": True,
         "mtu": 1500, "comboPortConfig": 0},
        {"ifname": "wan0", "mac": "02:00:00:00:00:03", "admin": True,
         "mtu": 1500, "comboPortConfig": 0},
        {"ifname": "wan1", "mac": "02:00:00:00:00:04", "admin": True,
         "mtu": 1500, "comboPortConfig": 0},
    ],
    "availMACs": [],
}

#: The 2026-12-08 live shape: every target Unassigned, pool untouched.
UNASSIGNED_IFSTATE: dict[str, Any] = {
    "ifInfo": [
        {"ifname": name, "mac": "Unassigned", "admin": True,
         "mtu": 1500, "comboPortConfig": 0}
        for name in ("mgmt0", "lan0", "wan0", "wan1")
    ],
    "availMACs": ["02:00:00:00:01:01", "02:00:00:00:01:02",
                  "02:00:00:00:01:03", "02:00:00:00:01:04"],
}

#: The settle readback AFTER the write: the pool MACs now sit on the
#: targets (positional order mgmt0/lan0/wan0/wan1).
POOL_ASSIGNED_IFSTATE: dict[str, Any] = {
    "ifInfo": [
        {"ifname": name, "mac": mac, "admin": True,
         "mtu": 1500, "comboPortConfig": 0}
        for name, mac in zip(
            ("mgmt0", "lan0", "wan0", "wan1"),
            ("02:00:00:00:01:01", "02:00:00:00:01:02",
             "02:00:00:00:01:03", "02:00:00:00:01:04"))
    ],
    "availMACs": [],
}


def mac_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "out" / "mac-assign.json")
                      .read_text(encoding="utf-8"))


# ------------------------------------------------------------- dry-run
def test_dry_run_writes_plan_and_never_calls(tmp_path: Path) -> None:
    """Dry-run: the plan artifact, ZERO HTTP calls (StageIO's dry-run
    shim would raise if anything tried)."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == ["mac-assign.json"]
    assert result.calls == []
    plan = io.read_json("mac-assign.json")
    assert plan["stage"] == "mac_assign"
    assert plan["edge_ha"] is True
    assert plan["build_time_nePks"] == {"ec01": "19.NE", "ec02": "20.NE"}
    assert "GET /interfaceState" in plan["mode"]
    assert "never guesses a MAC" in plan["never"]


# ------------------------------------------------------- idempotent path
def test_execute_all_assigned_is_zero_writes(tmp_path: Path) -> None:
    """Reconcile (2 reads) + one interfaceState read per appliance; every
    target already carries a MAC -> NO networkInterfaces POST."""
    fake = FakeTransport().add(
        ok(approved_rows()),            # 1 approval wait: approved list
        ok(staged_rows()),              # 2 approval wait: staged rows
        ok(approved_rows()),            # 3 reconcile: GET /appliance/approved
        ok([]),                         # 4 reconcile: GET /appliance
        ok(ASSIGNED_IFSTATE),           # 5 interfaceState ec01
        ok(ASSIGNED_IFSTATE),           # 6 interfaceState ec02
    )
    io = make_io(tmp_path, fake)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    assert [call["method"] for call in fake.seen] == [
        "GET", "GET", "GET", "GET", "GET", "GET",
    ]
    assert fake.seen[4]["url"] == \
        ORCH_BASE + "/interfaceState?nePk=19.NE&cached=false"
    assert fake.seen[5]["url"] == \
        ORCH_BASE + "/interfaceState?nePk=20.NE&cached=false"
    assert "already assigned (zero writes)" in result.summary
    # the approval wait passed on its FIRST iteration (re-run doctrine)
    assert "first-iteration pass" in result.summary

    detail = mac_detail(tmp_path)
    assert detail["approval_wait"]["fast_path"] is True
    assert detail["approval_wait"]["iterations"] == 1
    assert [entry["nePk"] for entry in detail["ne_pk"]["appliances"]] == \
        ["19.NE", "20.NE"]
    for entry in detail["interface_macs"]:
        assert entry["assigned"] is True
        assert "skip_reason" in entry
    # the two reconcile reads carry no source stamp (orch_deploy's
    # chunk-4 pattern); every per-appliance record does
    stamped = [call for call in io.calls
               if call.get("nePk_source") is not None]
    assert [call["method"] for call in stamped] == ["GET", "GET"]
    assert all(call["stage"] == "mac_assign" for call in stamped)
    assert all(call["nePk_source"] == "allocated" for call in stamped)


# ----------------------------------------------------------- write path
def test_execute_unassigned_targets_post_then_readback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unassigned targets + a pool -> ONE networkInterfaces POST per
    appliance, then the settle readback assert."""
    sleeps: list[float] = []
    monkeypatch.setattr(mac_assign.time, "sleep",
                        lambda s: sleeps.append(s))
    fake = FakeTransport().add(
        ok(approved_rows()),            # 1 approval wait: approved list
        ok(staged_rows()),              # 2 approval wait: staged rows
        ok(approved_rows()),            # 3 reconcile: GET /appliance/approved
        ok([]),                         # 4 reconcile: GET /appliance
        ok(UNASSIGNED_IFSTATE),         # 5 read ec01 -> Unassigned
        ok({"result": True}),           # 6 POST networkInterfaces ec01
        ok(POOL_ASSIGNED_IFSTATE),      # 7 readback ec01 (landed)
        ok(UNASSIGNED_IFSTATE),         # 8 read ec02 -> Unassigned
        ok({"result": True}),           # 9 POST networkInterfaces ec02
        ok(POOL_ASSIGNED_IFSTATE),      # 10 readback ec02 (landed)
    )
    io = make_io(tmp_path, fake)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert [call["method"] for call in fake.seen] == [
        "GET", "GET", "GET", "GET",
        "GET", "POST", "GET",
        "GET", "POST", "GET",
    ]
    post = fake.seen[5]
    assert post["url"] == ORCH_BASE + "/appliance/rest?nePk=19.NE&url=networkInterfaces"
    body = json.loads(post["body"])
    assert body["respAfterSet"] is True
    # pool consumed positionally: mgmt0, lan0, wan0, wan1
    assert [entry["ifname"] for entry in body["ifInfo"]] == \
        ["mgmt0", "lan0", "wan0", "wan1"]
    assert [entry["mac"] for entry in body["ifInfo"]] == [
        "02:00:00:00:01:01", "02:00:00:00:01:02",
        "02:00:00:00:01:03", "02:00:00:00:01:04",
    ]
    assert sleeps == []  # the readback landed on the first try
    assert "assigned:" in result.summary
    detail = mac_detail(tmp_path)
    assert all(entry["assigned"] for entry in detail["interface_macs"])
    assert detail["interface_macs"][0]["macs"]["mgmt0"] == \
        "02:00:00:00:01:01"


# ----------------------------------------------------------- refusals
def test_empty_pool_refuses_before_the_write(tmp_path: Path) -> None:
    """Unassigned targets but an empty pool -> loud refusal naming the
    box, the missing targets and the pool size; NO POST dispatched."""
    fake = FakeTransport().add(
        ok(approved_rows()),            # 1 approval wait: approved list
        ok(staged_rows()),              # 2 approval wait: staged rows
        ok(approved_rows()),            # 3 reconcile: GET /appliance/approved
        ok([]),                         # 4 reconcile: GET /appliance
        ok({"ifInfo": UNASSIGNED_IFSTATE["ifInfo"],
            "availMACs": []}),          # 5 read ec01 -> Unassigned, no pool
    )
    io = make_io(tmp_path, fake)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok is False
    assert "cannot assign ECOS interface MACs for ec01" in result.summary
    assert "availMACs pool" in result.summary
    assert len(fake.seen) == 5  # never reached the POST


def test_reconcile_miss_refuses_before_any_write(tmp_path: Path) -> None:
    """A hostname/tag miss in GET /appliance/approved refuses BEFORE the
    interfaceState read — the beat never writes onto a guessed nePk.

    The approval wait passes first (the staged row's nePk IS in the
    approved list) — it only ever gates on nePk EXISTENCE, so the
    identity miss below still reaches the reconcile's own refusal."""
    fake = FakeTransport().add(
        ok([{"nePk": "7.NE",
             "applianceInfo": {"hostname": "Someone-Else-EC01"}}]),
        ok(staged_rows("7.NE", "7.NE")),  # approval wait: staged rows
        ok([{"nePk": "7.NE",
             "applianceInfo": {"hostname": "Someone-Else-EC01"}}]),
        ok([]),                         # GET /appliance join list
    )
    io = make_io(tmp_path, fake)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok is False
    assert "not found in GET /appliance/approved" in result.summary
    assert len(fake.seen) == 4  # no interfaceState, no POST


def test_not_edge_ha_skips_with_zero_calls(tmp_path: Path) -> None:
    """orch_deploy's original gate preserved: the beat only ever ran for
    the HA pair — a standalone manifest records the skip, zero calls."""
    fake = FakeTransport()
    io = make_io(tmp_path, fake)
    ctx = BuildContext.from_manifest(standalone_manifest())
    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert fake.seen == []
    assert "not edge_ha" in result.summary
    detail = mac_detail(tmp_path)
    assert detail["interface_macs"] == []
    assert "skipped" in detail


# ------------------------------------------------------- approval wait
def test_approval_wait_converges_after_n_polls(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The lane moved mac_assign BEFORE ecv_register, so the staged rows
    may not be auto-applied yet: the stage polls until BOTH tag-matched
    rows carry a nePk that appears in the approved list, nudging
    ``/appliance/discovered`` once per waiting iteration and recording
    the one sleep it took."""
    sleeps: list[float] = []
    monkeypatch.setattr(mac_assign.time, "sleep",
                        lambda s: sleeps.append(s))
    fake = FakeTransport().add(
        ok(approved_rows()),            # 1 wait iter1: approved list
        ok(staged_rows("", "")),        # 2 wait iter1: nepk still empty
        ok({}),                         # 3 nudge GET /appliance/discovered
        ok(approved_rows()),            # 4 wait iter2: approved list
        ok(staged_rows()),              # 5 wait iter2: both converged
        ok(approved_rows()),            # 6 reconcile: GET /appliance/approved
        ok([]),                         # 7 reconcile: GET /appliance
        ok(ASSIGNED_IFSTATE),           # 8 interfaceState ec01
        ok(ASSIGNED_IFSTATE),           # 9 interfaceState ec02
    )
    io = make_io(tmp_path, fake)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    urls = [call["url"] for call in fake.seen]
    # the nudge fires ONLY while lagging — exactly once, before the sleep
    assert urls[2] == ORCH_BASE + "/appliance/discovered"
    assert urls.count(ORCH_BASE + "/appliance/discovered") == 1
    assert len(sleeps) == 1
    assert PRODUCTION_APPROVAL_INTERVAL_S == 15.0  # production cadence
    assert "approval wait converged after 2 poll(s)" in result.summary
    detail = mac_detail(tmp_path)
    wait = detail["approval_wait"]
    assert wait["iterations"] == 2
    assert wait["fast_path"] is False
    assert wait["interval_s"] == 0.0  # autouse fixture neutralized it
    assert [entry["nePk"] for entry in wait["appliances"]] == \
        ["19.NE", "20.NE"]


def test_approval_wait_expiry_names_the_box(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Budget expiry fails LOUDLY with the lagging box, its staged row
    and the missing field named — and stops before any reconcile read or
    write."""
    monkeypatch.setattr(mac_assign, "APPROVAL_POLL_BUDGET_S", 0.0)
    sleeps: list[float] = []
    monkeypatch.setattr(mac_assign.time, "sleep",
                        lambda s: sleeps.append(s))
    fake = FakeTransport().add(
        ok(approved_rows()),               # approved list
        ok(staged_rows("19.NE", "")),      # ec02's row never applied
    )
    io = make_io(tmp_path, fake)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok is False
    assert "mac_assign approval wait expired" in result.summary
    assert "ec02" in result.summary
    assert "Spring-Taylor-EC02" in result.summary
    assert "nepk is still empty" in result.summary
    assert len(fake.seen) == 2  # no nudge, no reconcile, no write
    assert sleeps == []


def test_approval_wait_already_approved_is_zero_sleep(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-run doctrine: both rows already approved -> first-iteration
    pass = ZERO sleeps, ZERO writes, and no discovered-nudge read."""
    sleeps: list[float] = []
    monkeypatch.setattr(mac_assign.time, "sleep",
                        lambda s: sleeps.append(s))
    fake = FakeTransport().add(
        ok(approved_rows()),            # 1 wait: approved list
        ok(staged_rows()),              # 2 wait: staged rows
        ok(approved_rows()),            # 3 reconcile: approved
        ok([]),                         # 4 reconcile: tree
        ok(ASSIGNED_IFSTATE),           # 5 interfaceState ec01
        ok(ASSIGNED_IFSTATE),           # 6 interfaceState ec02
    )
    io = make_io(tmp_path, fake)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert sleeps == []
    assert len(fake.seen) == 6
    assert all(call["method"] == "GET" for call in fake.seen)
    assert not any(call["url"].endswith("/appliance/discovered")
                   for call in fake.seen)
    assert "first-iteration pass" in result.summary
    detail = mac_detail(tmp_path)
    assert detail["approval_wait"]["fast_path"] is True
    assert detail["approval_wait"]["iterations"] == 1
    assert detail["approval_wait"]["appliances"]
