"""Issue #33 real-world follow-up — ecv_register execute: scripted EC-V
console registration + discovery poll (spec ``ecv-activation-spec.md``
§1.2 calls R1-R10; test plan §7.3 items 3-4).

Mocked seams ONLY: the module-level ``ssh_exec`` (ps port discovery) and
``open_console`` (telnet session) are monkeypatched, and the orch HTTP
calls ride the shared ``pipeline.http.urllib_transport`` seam through a
real :class:`ExecuteHttp` — so NO test ever opens a socket and the
autouse conftest fence stays untouched and untripped.

Covers the stage acceptance criteria:

1. happy path — portal config fetch (in-process only) -> discovery
   pre-check -> ONE ps port read -> per-appliance console login ->
   pre-check show -> configure terminal -> `system registration <KEY>
   "<Account>" <group> <TAG>` -> write memory -> verify show ->
   discovery poll returning the tags on poll 3; EXACT console line
   sequence and ledger sequence asserted;
2. SECRET-ECHO GUARD — the fake console echoes the sent registration
   line (worst case: whitespace-mangled) and the verify show prints
   the account key: neither the key nor the account name ever reaches
   an artifact, summary, ledger record, or report;
3. idempotency — discovery already carries the tag -> ZERO console
   writes; the console pre-check already shows the tag -> the
   registration line is never sent (``already_registered``);
4. zero-serial — a discovered row with serial ``000000000000`` NEVER
   satisfies the poll, and budget expiry fails LOUDLY with the
   observed non-secret fields;
5. calibration stop — a hostname-matched row whose
   ``applianceInfo.site`` differs from the derived tag is reported as
   a CALIBRATION STOP, never matched as success;
6. wrong console tag — the documented clear path
   (``no system registration``) then re-set; empty trailing tokens are
   omitted, never sent as ``""``;
7. missing env — legible ConfigMissingError naming the vars BEFORE
   any transport call;
8. shared tag helper — ``BuildContext.expected_tags`` is the ONE
   derivation (orch_group / preconfig_ztp wrappers agree), and
   orch_group's row matcher reads the live-verified
   ``applianceInfo.site`` carrier.
"""
from __future__ import annotations

import io as io_module
import json
import os
import urllib.error
from email import message as email_message
from pathlib import Path
from typing import Any

import pytest

from pipeline import build_site
from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import (
    DECLARATIVE_STAGES,
    LANE_ZTP_ONLY_STAGES,
    OPT_IN_STAGES,
    STAGE_ORDER,
    StageIO,
    WIZARD_LANE_STAGES,
    ZTP_LANE_STAGES,
    stages_for_lane,
)
from pipeline.stages import ecv_register, mac_assign, orch_group, preconfig_ztp
from pipeline.telnet_console import TelnetConsole

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_LAB = REPO_ROOT / "tests" / "fixtures" / "spr1" / "Yoder-Taylor.unl"
ORCH_BASE = "https://orch.example/gms/rest"

#: Obviously-fake Cloud Portal credentials — never real values, never
#: printed by a passing test (the guard tests prove they never reach a
#: record).  The KEY is 32-ch alnum-shaped like the live one (probe 2).
PORTAL_KEY = "FAKEPORTALKEY0123456789ABCDE1"
PORTAL_ACCOUNT = "Fake Portal Account chunk12"
PORTAL_GROUP = "fakegroup1"

#: EVE ssh transport env — the stage's env gate (E1 style) needs these
#: BEFORE any connection; values ride the ps/telnet ledger paths
#: scrubbed.
EVE_ENV: dict[str, str] = {
    "EVE_HOST": "eve-host-fake-ecvreg",
    "EVE_SSH_USER": "root",
    "EVE_SSH_KEY": "/keys/fake-ed25519-ecvreg",  # a PATH, never a value
}

#: Execute-mode provider env for the build-level test (run_build builds
#: the registry from env before any stage runs).
PROVIDER_ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-ecvreg",
    "MIST_TOKEN": "fake-mist-token-ecvreg",
    "MIST_ORG_ID": "org-uuid-ecvreg",
}

NODE_PORTS: dict[str, int] = {
    "Spring-Taylor-ecv01": 51701,
    "Spring-Taylor-ecv02": 51702,
}

DISCOVERED_ROWS: list[dict[str, Any]] = [
    {"id": 91, "applianceInfo": {"site": "SPR1-EC01",
                                  "serial": "1111222233334444",
                                  "hostname": "Spring-Taylor-EC01"}},
    {"id": 92, "applianceInfo": {"site": "SPR1-EC02",
                                  "serial": "5555666677778888",
                                  "hostname": "Spring-Taylor-EC02"}},
]


def _readable(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _readable(SOURCE_LAB), reason="source lab fixture missing",
)


@pytest.fixture(autouse=True)
def _gate_budget_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """The convergence gate must never SPIN a fake world.

    Budget 0 means an unconverged world fails on iteration 1 in
    milliseconds with a legible "still lagging: ..." message instead of
    polling for the real 1800 s; the happy paths script converged reads
    (``gate_outcomes()``) so they pass on the first iteration, and the
    starvation / expiry tests re-patch the budget explicitly.
    """
    monkeypatch.setattr(ecv_register, "PRECONFIG_GATE_BUDGET_S", 0.0)
    monkeypatch.setattr(ecv_register, "PRECONFIG_GATE_INTERVAL_S", 0.0)
    monkeypatch.setattr(ecv_register, "APPROVE_NUDGE_BUDGET_S", 0.0)
    monkeypatch.setattr(orch_group, "APPROVE_RETRY_BUDGET_S", 0.01)
    monkeypatch.setattr(orch_group, "APPROVE_RETRY_INTERVAL_S", 0.0)
    monkeypatch.setattr(mac_assign, "BOOT_WAIT_BUDGET_S", 0.01)
    monkeypatch.setattr(mac_assign, "BOOT_POLL_READ_TIMEOUT_S", 0.01)
    monkeypatch.setattr(mac_assign, "CONSOLE_PACE_S", 0.0)


@pytest.fixture(autouse=True)
def _restore_portal_key_env():
    """The stage sets os.environ['CLOUD_PORTAL_ACCOUNT_KEY'] in-process
    (spec R1); restore the variable so no test leaks it to its peers."""
    saved = os.environ.get("CLOUD_PORTAL_ACCOUNT_KEY")
    yield
    if saved is None:
        os.environ.pop("CLOUD_PORTAL_ACCOUNT_KEY", None)
    else:
        os.environ["CLOUD_PORTAL_ACCOUNT_KEY"] = saved


# ------------------------------------------------------------- fixtures
def spring_manifest(**overrides: Any) -> dict[str, Any]:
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
    }
    manifest.update(overrides)
    return manifest


def make_ctx(**manifest_overrides: Any) -> BuildContext:
    return BuildContext.from_manifest(
        spring_manifest(**manifest_overrides), source_lab=SOURCE_LAB)


def set_eve_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in EVE_ENV.items():
        monkeypatch.setenv(name, value)


def clear_eve_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in EVE_ENV:
        monkeypatch.delenv(name, raising=False)


def patch_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Neutralize every pace/poll sleep and record its duration."""
    sleeps: list[float] = []
    monkeypatch.setattr(ecv_register.time, "sleep",
                        lambda seconds: sleeps.append(seconds))
    return sleeps


def portal_config() -> dict[str, Any]:
    return {"registration": {"key": PORTAL_KEY, "account": PORTAL_ACCOUNT,
                             "group": PORTAL_GROUP}}


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def http_error(code: int, body: bytes = b"") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        ORCH_BASE + "/x", code, f"HTTP {code}",
        email_message.Message(), io_module.BytesIO(body),
    )


# ---------------------------------------------------------------- fakes
class FakeTransport:
    """The urllib_transport seam fake: records calls, replays outcomes
    in order (the same pattern as the other orch-stage suites)."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self.outcomes: list[Any] = []

    def add(self, *outcomes: Any) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    def __call__(self, request: Any, timeout: float) -> Any:
        headers = {key.lower(): value for key, value
                   in request.header_items()}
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
        if status >= 400:
            # Mirror the REAL urllib transport: a 4xx/5xx answer is
            # DELIVERED as an HTTPError (urlopen raises it), never as a
            # returned (status, body) tuple — handing a 500 back as a
            # return value would read as success to ExecuteHttp.
            # HTTPError's fp needs BYTES: a dict outcome body is
            # encoded first (a raw dict would raise TypeError inside
            # BytesIO and escape the mapped handler, leaving the ledger
            # row 'in-flight').
            if isinstance(body, dict):
                body = json.dumps(body).encode("utf-8")
            raise http_error(status, body)
        return status, body


class FakeSsh:
    """The ssh seam fake: one full qemu_wrapper ps answer."""

    def __init__(self, *, ports: dict[str, int] | None = None,
                 empty: bool = False) -> None:
        self.ports = ports if ports is not None else dict(NODE_PORTS)
        self.empty = empty
        self.calls: list[str] = []

    def __call__(self, command: str, *,
                 timeout: float = 90.0) -> tuple[int, str, str]:
        self.calls.append(command)
        if self.empty:
            return 0, "", ""
        lines = "".join(
            f"/opt/unetlab/wrappers/qemu_wrapper -d -s 250 -t {name} "
            f"-F /opt/unetlab/qemu/silveredge.qcow2 -C {port}\n"
            for name, port in self.ports.items())
        return 0, lines, ""


class FakeSession:
    """One scripted console session: reads pop a fixed script, sends are
    recorded.  Reads assert the landmark so a wrong sequence fails
    loudly."""

    def __init__(self, script: list[str]) -> None:
        self.script = list(script)
        self.sent: list[str] = []
        self.closed = False

    def read_until(self, pattern: str, timeout: float) -> str:
        return self._pop([pattern])

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        return self._pop(patterns)

    def _pop(self, patterns: list[str]) -> str:
        assert self.script, "unexpected extra console read"
        text = self.script.pop(0)
        assert any(p in text for p in patterns), \
            f"no console landmark {patterns!r} scripted in {text!r}"
        return text

    def send_line(self, text: str) -> None:
        self.sent.append(text)

    def close(self) -> None:
        self.closed = True


class RejectingSession:
    """A console that never presents the password prompt (login loops
    back) — the factory login-rejection world."""

    def __init__(self) -> None:
        self.sent: list[str] = []
        self.closed = False

    def read_until(self, pattern: str, timeout: float) -> str:
        return self.read_until_any([pattern], timeout)

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        # the login alternation includes 'login:'; the operator prompt
        # is NOT part of a rejecting console's world
        if "login:" in patterns:
            return "Spring-Taylor-ec01 login:"
        raise TimeoutError(
            f"console never showed {patterns!r} (Login incorrect, fake)")

    def send_line(self, text: str) -> None:
        self.sent.append(text)

    def close(self) -> None:
        self.closed = True


def show_block(site: str, *, prompt: str = "Spring-Taylor-ec01 # ") -> str:
    """A (worst-case) `show system registration` reply: echoes the
    command, prints the account key verbatim, names the site."""
    return ("show system registration\n"
            "  Account Key   :  " + PORTAL_KEY + "\n"
            "  Account Name  : " + PORTAL_ACCOUNT + "\n"
            "  Group         : " + PORTAL_GROUP + "\n"
            "  Site          : " + site + "\n"
            + prompt)


#: The registration ECHO, whitespace-mangled on purpose (pitfalls #18):
#: exact-match redaction must NOT be what saves the secret.
def registration_echo(appliance: str, tag: str) -> str:
    return ("  system   registration   " + PORTAL_KEY + '  "'
            + PORTAL_ACCOUNT + '"  ' + PORTAL_GROUP + "  " + tag + "\n"
            "Registration accepted\n"
            f"Spring-Taylor-{appliance}(config)#")


def fresh_console_script(appliance: str, tag: str) -> list[str]:
    """The happy-path console script: fresh box (no registration), full
    registration write, verify show carrying the tag."""
    node = f"Spring-Taylor-{appliance}"
    return [
        f"{node} login:",
        "Password:",
        f"{node} > ",            # factory admin/admin -> operator
        f"{node} # ",            # enable -> privileged (no password)
        # pre-check show at privileged: nothing registered yet
        "show system registration\n"
        "No registration configured\n"
        f"{node} # ",
        "(config)#",
        registration_echo(appliance, tag),
        f"{node} # ",            # exit configure mode
        "Configuration saved\n" + f"{node} # ",   # write memory
        show_block(tag, prompt=f"{node} # "),
    ]


def already_tagged_script(appliance: str, tag: str) -> list[str]:
    """The idempotency-flavor-2 console script: the pre-check show
    already carries the expected tag."""
    node = f"Spring-Taylor-{appliance}"
    return [
        f"{node} login:",
        "Password:",
        f"{node} > ",
        f"{node} # ",            # enable -> privileged
        show_block(tag, prompt=f"{node} # "),
    ]


def stale_tag_script(appliance: str, tag: str) -> list[str]:
    """[ALP1 fc9e9697, 2026-12-10] The STALE-registration script: the
    pre-check show carries the EXPECTED tag, but no Orchestrator row
    holds it (the row was deleted underneath) — the clear path runs
    (`no system registration`) and the same tag is re-set."""
    node = f"Spring-Taylor-{appliance}"
    return [
        f"{node} login:",
        "Password:",
        f"{node} > ",
        f"{node} # ",            # enable -> privileged
        show_block(tag, prompt=f"{node} # "),   # stale: tag, no row
        "(config)#",
        "no system registration\n(config)#",
        registration_echo(appliance, tag),
        f"{node} # ",            # exit configure mode
        "Configuration saved\n" + f"{node} # ",   # write memory
        show_block(tag, prompt=f"{node} # "),
    ]


def wrong_tag_script(appliance: str, old_tag: str, tag: str) -> list[str]:
    """The clear-path console script: a DIFFERENT tag is set (with a
    live registration), so `no system registration` precedes the
    re-set."""
    node = f"Spring-Taylor-{appliance}"
    return [
        f"{node} login:",
        "Password:",
        f"{node} > ",
        f"{node} # ",            # enable -> privileged
        show_block(old_tag, prompt=f"{node} # "),
        "(config)#",
        "no system registration\n(config)#",
        registration_echo(appliance, tag),
        f"{node} # ",            # exit configure mode
        "Configuration saved\n" + f"{node} # ",   # write memory
        show_block(tag, prompt=f"{node} # "),
    ]


class FakeConsole:
    """The open_console seam fake: scripted sessions per port."""

    def __init__(self, scripts: dict[int, list[str]] | None = None,
                 reject: bool = False) -> None:
        self.scripts = dict(scripts or {})
        self.reject = reject
        self.opens: list[tuple[str, int]] = []
        self.sessions: list[FakeSession | RejectingSession] = []

    def __call__(self, host: str, port: int, *,
                 connect_timeout: float = 10.0) -> FakeSession:
        self.opens.append((host, port))
        if self.reject:
            session: Any = RejectingSession()
        else:
            session = FakeSession(self.scripts[int(port)])
        self.sessions.append(session)
        return session


def install_seams(monkeypatch: pytest.MonkeyPatch, *,
                  ssh: FakeSsh | None = None,
                  console: FakeConsole | None = None,
                  ) -> tuple[FakeSsh, FakeConsole]:
    ssh = ssh or FakeSsh()
    console = console or FakeConsole()
    monkeypatch.setattr(ecv_register, "ssh_exec", ssh)
    monkeypatch.setattr(ecv_register, "open_console", console)
    return ssh, console


def make_io(tmp_path: Path, fake: FakeTransport, *,
            out_dir: Path | None = None) -> StageIO:
    """Direct StageIO seam: injected ExecuteHttp + fake transport."""
    ledger = CallLedger()
    provider = Provider(name="orch", base=ORCH_BASE,
                        headers={"X-Auth-Token": "fake-orch-key-ecvreg"})
    return StageIO(dry_run=False, out_dir=out_dir or tmp_path / "out",
                   http=ExecuteHttp({"orch": provider}, ledger,
                                    transport=fake))


def execute_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads(
        (tmp_path / "out" / "ecv-register-execute.json").read_text(
            encoding="utf-8"))


def cleanup_build(ctx: BuildContext, tmp_path: Path, *,
                  instance_id: str = "site-instance",
                  identities: list[dict[str, Any]] | None = None,
                  include_record: bool = True) -> None:
    sites = tmp_path / "sites"
    sites.mkdir(exist_ok=True)
    manifest_path = sites / "SPR1.json"
    manifest_path.write_text(json.dumps(spring_manifest()), encoding="utf-8")
    ctx.manifest_path = manifest_path
    ctx.site_instance_id = "site-instance"
    ctx.api_build_id = "active"
    builds = tmp_path / "builds"
    builds.mkdir(exist_ok=True)
    out_dir = builds / "SPR1-20260101T000000Z-build-1"
    out_dir.mkdir(exist_ok=True)
    artifact_path = out_dir / "ecv-register-execute.json"
    if identities is None:
        identities = [
            {"appliance": "ec01", "serial": "1111222233334444",
             "portalObjectId": "portal-ec01"},
            {"appliance": "ec02", "serial": "5555666677778888",
             "portalObjectId": "portal-ec02"},
        ]
    artifact_path.write_text(json.dumps({"code": ctx.code, "appliances": identities}),
                             encoding="utf-8")
    (out_dir / "report.json").write_text(json.dumps({
        "site": ctx.code, "dry_run": False, "calls": []}), encoding="utf-8")
    if include_record:
        record = {
            "build_id": "build-1",
            "code": ctx.code,
            "site_instance_id": instance_id,
            "status": "ok",
            "dry_run": False,
            "started_utc": "2026-01-01T00:00:00+00:00",
            "out_dir": str(out_dir),
            "artifacts": ["ecv-register-execute.json"],
        }
        (builds / "build-1.json").write_text(json.dumps(record),
                                             encoding="utf-8")


def active_cleanup_record(tmp_path: Path, build_id: str = "active") -> tuple[Path, Path]:
    builds = tmp_path / "builds"
    out = builds / f"SPR1-{build_id}"
    path = builds / f"{build_id}.json"
    path.write_text(json.dumps({
        "build_id": build_id, "code": "SPR1", "site_instance_id": "site-instance",
        "dry_run": False, "out_dir": str(out), "status": "running",
        "unrelated": {"preserve": [1, 2]},
    }), encoding="utf-8")
    return path, out


def scoped_cleanup_record(tmp_path: Path, build_id: str = "active") -> Path:
    from app import cleanup_store
    return cleanup_store.record_path(tmp_path, "SPR1", "site-instance", build_id)


def complete_cleanup_readback(ctx: BuildContext, io: StageIO) -> None:
    pending = ecv_register._pending_cleanup_records(ctx)
    rows = (ecv_register._cleanup_read_rows(io, "/appliance/discovered")
            + ecv_register._cleanup_read_rows(io, "/appliance/approved"))
    ecv_register._resolve_pending_cleanup(ctx, pending, rows)


def cleanup_row(tag: str, *, serial: str | None = None,
                portal_id: str | None = None, row_id: Any = "old-ec01",
                discovered_time: Any = 999.0) -> dict[str, Any]:
    appliance = tag.rsplit("-", 1)[-1].lower()
    row: dict[str, Any] = {
        "discoveredTime": discovered_time,
        "applianceInfo": {
            "site": tag,
            "serial": serial or (
                "1111222233334444" if appliance == "ec01"
                else "5555666677778888"),
        },
    }
    if row_id is not None:
        row["id"] = row_id
    if portal_id is not None:
        row["portalObjectId"] = portal_id
    else:
        row["portalObjectId"] = f"portal-{appliance}"
    return row


def cleanup_success_outcomes(candidate_rows: list[dict[str, Any]], *,
                             include_deny: bool) -> tuple[Any, ...]:
    outcomes: list[Any] = [ok(portal_config()), ok(candidate_rows)]
    if include_deny:
        outcomes.extend(ok(None) for _ in candidate_rows)
    outcomes.extend((
        ok([]),               # discovery pre-check
        ok([]),               # approved pre-check
        ok([]),               # appliance tree: cold
        ok([]),               # denied pre-check
        ok([dict(row, discoveredTime=10**15) for row in DISCOVERED_ROWS]),
        ok([]),               # approved poll
        *gate_outcomes(),
    ))
    return tuple(outcomes)


def no_secrets_anywhere(*texts: str) -> None:
    """The SECRET-ECHO GUARD: neither the fixture account key nor the
    account name (both echoed by the fake console, worst case) ever
    reaches a record, summary, or artifact."""
    for text in texts:
        assert PORTAL_KEY not in text
        assert PORTAL_ACCOUNT not in text


def test_traditional_profile_mapping_already_present_is_read_only(
        tmp_path: Path) -> None:
    profile_id = "traditional-profile-id"
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA",
             "isEdgeHaProfile": False}]),
        ok({profile_id: ["SPR1"]}),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)
    detail = ecv_register._ensure_traditional_ha_cluster_profile(
        ctx, make_io(tmp_path, fake))

    assert detail == {"name": "Traditional-HA", "profile_id": profile_id,
                      "mapped": False, "site": "SPR1"}
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", ORCH_BASE + "/cluster/profiles"),
        ("GET", ORCH_BASE + "/cluster/profileMapping"),
    ]


def test_traditional_profile_mapping_puts_and_confirms_readback(
        tmp_path: Path) -> None:
    profile_id = "traditional-profile-id"
    latest = {
        profile_id: ["SITE-A"],
        "other-profile-id": ["SITE-B"],
        "concurrent-profile-id": ["SITE-C"],
    }
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA"}]),
        ok({profile_id: ["SITE-A"], "other-profile-id": ["SITE-B"]}),
        ok(latest),
        ok({}),
        ok({profile_id: ["SITE-A", "SPR1"],
            "other-profile-id": ["SITE-B"],
            "concurrent-profile-id": ["SITE-C"]}),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)
    detail = ecv_register._ensure_traditional_ha_cluster_profile(
        ctx, make_io(tmp_path, fake))

    assert detail == {"name": "Traditional-HA", "profile_id": profile_id,
                      "mapped": True, "site": "SPR1"}
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", ORCH_BASE + "/cluster/profiles"),
        ("GET", ORCH_BASE + "/cluster/profileMapping"),
        ("GET", ORCH_BASE + "/cluster/profileMapping"),
        ("PUT", ORCH_BASE + "/cluster/profileMapping"),
        ("GET", ORCH_BASE + "/cluster/profileMapping"),
    ]
    assert json.loads(fake.seen[3]["body"]) == {profile_id: ["SPR1"]}


@pytest.mark.parametrize(
    ("unreadable", "observed_type", "error"),
    [(None, "NoneType", "unreadable GET"),
     ([], "list", "unreadable GET"),
     ("not-a-mapping", "str", "unreadable GET"),
     ({"bad-profile": None}, "NoneType", "unreadable site list.*bad-profile")],
)
def test_traditional_profile_mapping_unreadable_initial_read_fails_closed(
        tmp_path: Path, unreadable: Any, observed_type: str,
        error: str) -> None:
    profile_id = "traditional-profile-id"
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA"}]),
        ok(unreadable),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)

    with pytest.raises(ValueError, match=error) as exc:
        ecv_register._ensure_traditional_ha_cluster_profile(
            ctx, make_io(tmp_path, fake))

    assert observed_type in str(exc.value)
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", ORCH_BASE + "/cluster/profiles"),
        ("GET", ORCH_BASE + "/cluster/profileMapping"),
    ]


@pytest.mark.parametrize(
    ("readback", "dropped_entry"),
    [
        ({"traditional-profile-id": ["SPR1"],
          "other-profile-id": ["SITE-B"]}, "SITE-A"),
        ({"traditional-profile-id": ["SITE-A", "SPR1"]},
         "other-profile-id"),
    ],
)
def test_traditional_profile_mapping_readback_rejects_dropped_entries(
        tmp_path: Path, readback: dict[str, list[str]],
        dropped_entry: str) -> None:
    profile_id = "traditional-profile-id"
    initial = {profile_id: ["SITE-A"], "other-profile-id": ["SITE-B"]}
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA"}]),
        ok(initial),
        ok(initial),
        ok({}),
        ok(readback),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)

    with pytest.raises(ValueError, match=dropped_entry):
        ecv_register._ensure_traditional_ha_cluster_profile(
            ctx, make_io(tmp_path, fake))


def test_traditional_profile_mapping_merges_concurrent_update(
        tmp_path: Path) -> None:
    profile_id = "profile-a"
    latest = {"profile-a": ["SITE-A"], "profile-b": ["SITE-B"]}
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA"}]),
        ok({"profile-a": ["SITE-A"]}),
        ok(latest),
        ok({}),
        ok({"profile-a": ["SITE-A", "SPR1"], "profile-b": ["SITE-B"]}),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)

    detail = ecv_register._ensure_traditional_ha_cluster_profile(
        ctx, make_io(tmp_path, fake))

    assert detail == {"name": "Traditional-HA", "profile_id": profile_id,
                      "mapped": True, "site": "SPR1"}
    assert json.loads(fake.seen[3]["body"]) == {profile_id: ["SPR1"]}


def test_traditional_profile_mapping_readback_rejects_dropped_initial_entry(
        tmp_path: Path) -> None:
    profile_id = "profile-a"
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA"}]),
        ok({"profile-a": ["SITE-A"], "profile-b": ["SITE-B"]}),
        ok({"profile-a": ["SITE-A"]}),
        ok({}),
        ok({"profile-a": ["SITE-A", "SPR1"]}),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)

    with pytest.raises(ValueError, match="profile-b"):
        ecv_register._ensure_traditional_ha_cluster_profile(
            ctx, make_io(tmp_path, fake))


def test_traditional_profile_mapping_rejects_unreadable_extra_readback(
        tmp_path: Path) -> None:
    profile_id = "profile-a"
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA"}]),
        ok({"profile-a": ["SITE-A"]}),
        ok({"profile-a": ["SITE-A"]}),
        ok({}),
        ok({"profile-a": ["SITE-A", "SPR1"], "profile-b": None}),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)

    with pytest.raises(ValueError, match="profile-b"):
        ecv_register._ensure_traditional_ha_cluster_profile(
            ctx, make_io(tmp_path, fake))


def test_traditional_profile_mapping_readback_rejects_dropped_concurrent_entry(
        tmp_path: Path) -> None:
    profile_id = "profile-a"
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA"}]),
        ok({"profile-a": ["SITE-A"]}),
        ok({"profile-a": ["SITE-A"], "profile-b": ["SITE-B"]}),
        ok({}),
        ok({"profile-a": ["SITE-A", "SPR1"], "profile-b": []}),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)

    with pytest.raises(ValueError, match="SITE-B"):
        ecv_register._ensure_traditional_ha_cluster_profile(
            ctx, make_io(tmp_path, fake))


def test_traditional_profile_mapping_conflict_refuses_move(
        tmp_path: Path) -> None:
    profile_id = "traditional-profile-id"
    fake = FakeTransport().add(
        ok([{"id": profile_id, "name": "Traditional-HA"}]),
        ok({profile_id: ["SITE-A"], "other-profile-id": ["SPR1"]}),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)

    with pytest.raises(ValueError, match="other-profile-id"):
        ecv_register._ensure_traditional_ha_cluster_profile(
            ctx, make_io(tmp_path, fake))

    assert len(fake.seen) == 2
    assert all(call["method"] == "GET" for call in fake.seen)


def test_traditional_profile_missing_fails_with_observed_names(
        tmp_path: Path) -> None:
    fake = FakeTransport().add(ok([{"id": "edge-id", "name": "EdgeHA"}]))
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)
    with pytest.raises(ValueError, match="Traditional-HA") as exc:
        ecv_register._ensure_traditional_ha_cluster_profile(
            ctx, make_io(tmp_path, fake))
    assert "EdgeHA" in str(exc.value)
    assert len(fake.seen) == 1


def happy_outcomes() -> tuple[Any, ...]:
    """Portal config + empty pre-check + polls 1-2 empty + poll 3 rows,
    then the preconfig convergence gate's first-iteration fast path.

    [2026-12-11, both-lists poll] EVERY poll iteration reads
    ``/appliance/discovered`` AND ``/appliance/approved`` (2 reads per
    iteration), so each scripted poll outcome is followed by its
    approved-list outcome."""
    return (
        ok(portal_config()),   # 1 GET /spPortal/config
        ok([]),               # 2 discovery pre-check
        ok([]),               # 3 approved pre-check (2026-12-08)
        ok([]),               # 4 appliance tree: both boxes cold
        ok([]),               # 5 denied pre-check (2026-12-10, R9b)
        ok([]),               # 5 poll 1 — discovered
        ok([]),               # 5 poll 1 — approved (both-lists poll)
        ok([]),               # 6 poll 2 — discovered
        ok([]),               # 6 poll 2 — approved
        ok(DISCOVERED_ROWS),  # 7 poll 3 — discovered -> both tags
        ok([]),               # 7 poll 3 — approved
        *gate_outcomes(),     # convergence gate (fast path)
    )


# ------------------------------------------- preconfig convergence gate
# [Greg 2026-12-11] the default lane's last EC-V responsibility: wait for
# autoApply to land the staged row, then prove hostname / site / IP /
# region.  These fixtures build the CONVERGED world the happy paths
# script so the gate passes on iteration 1 (zero sleeps, zero writes).
HOSTNAMES: tuple[str, ...] = ("Spring-Taylor-EC01", "Spring-Taylor-EC02")
TAGS: tuple[str, ...] = ("SPR1-EC01", "SPR1-EC02")


def gate_world(ne_pks: tuple[str, ...] = ("19.NE", "20.NE"), *,
               site: str = "SPR1",
               ip_prefix: str = "10.10.10",
               region: str = "NorthAmerica") -> dict[str, Any]:
    """A converged world keyed by the given nePks (some tests reconcile
    different nePks than the build-time guesses)."""
    staged = [
        {"id": 30 + i, "name": hostname, "tag": tag, "taskstatus": 2,
         "completionstatus": True, "nepk": ne_pk}
        for i, (hostname, tag, ne_pk) in enumerate(
            zip(HOSTNAMES, TAGS, ne_pks))
    ]
    approved = [
        {"id": 71 + i, "approved": True,
         "applianceInfo": {"site": tag, "hostname": hostname}}
        for i, (hostname, tag) in enumerate(zip(HOSTNAMES, TAGS))
    ]
    tree = [
        {"nePk": ne_pk, "hostName": hostname,
         "ip": f"{ip_prefix}.{11 + i}",
         # [Card t_61afb1c0] a live tree row carries the portal object id
         # the decommission ownership gate matches on; the register
         # artifact must record it per appliance.
         "portalObjectId": f"portal-{ne_pk.split('.')[0]}",
         "groupId": "19.Network",
         # the real serial the tree carries even when the portal's
         # discovery/approved ROW for the same box reports zeros
         "serial": f"001BBC4633{i:02d}",
         "applianceInfo": {"site": site}}
        for i, (hostname, ne_pk) in enumerate(zip(HOSTNAMES, ne_pks))
    ]
    regions = {ne_pk: {"regionId": 1, "regionName": region}
               for ne_pk in ne_pks}
    return {"staged": staged, "approved": approved, "tree": tree,
            "regions": regions}


def gate_outcomes(*, staged: Any = None, tree: Any = None,
                  regions: Any = None,
                  **world_overrides: Any) -> tuple[Any, ...]:
    """The gate's five reads for ONE iteration, in dispatch order.

    ``staged`` / ``tree`` / ``regions`` replace the payload outright (a
    starving row, a bad readback value); the remaining kwargs are
    :func:`gate_world` options (``ne_pks``, ``site``, ``ip_prefix``,
    ``region``).
    """
    world = gate_world(**world_overrides)
    if staged is not None:
        world["staged"] = staged
    if tree is not None:
        world["tree"] = tree
    if regions is not None:
        world["regions"] = regions
    return (
        ok([]),               # GET /appliance/discovered — the nudge
        ok(world["staged"]),  # GET /gms/appliance/preconfiguration
        ok(world["approved"]),  # GET /appliance/approved
        ok(world["tree"]),    # GET /appliance
        ok(world["regions"]),  # GET /regions/appliances
    )


def test_traditional_profile_is_ensured_after_preconfig_gate(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    install_seams(monkeypatch)
    profile_id = "traditional-profile-id"
    fake = FakeTransport().add(
        ok(portal_config()),
        ok(DISCOVERED_ROWS),
        ok([]),
        *gate_outcomes(),
        ok([{"id": profile_id, "name": "Traditional-HA",
             "isEdgeHaProfile": False}]),
        ok({profile_id: ["SPR1"]}),
    )
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False)
    ctx.manifest["deployment_lane"] = "preconfig_ztp"
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    assert detail["cluster_profile"] == {
        "name": "Traditional-HA", "profile_id": profile_id,
        "mapped": False, "site": "SPR1",
    }
    assert [call["url"].rsplit("/gms/rest", 1)[-1] for call in fake.seen[-2:]] == [
        "/cluster/profiles", "/cluster/profileMapping",
    ]


def happy_console_scripts() -> dict[int, list[str]]:
    return {
        NODE_PORTS["Spring-Taylor-ecv01"]:
            fresh_console_script("ec01", "SPR1-EC01"),
        NODE_PORTS["Spring-Taylor-ecv02"]:
            fresh_console_script("ec02", "SPR1-EC02"),
    }


# ---------------------------------------------------------- happy path
def test_execute_happy_path_console_sequence_and_poll3(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC1: R1 portal config -> R9 pre-check -> ONE ps read -> console
    login + registration per appliance (EXACT line sequence) -> verify
    show -> poll-3 discovery match; artifact booleans; no secrets."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    fake = FakeTransport().add(*happy_outcomes())
    console = FakeConsole(happy_console_scripts())
    ssh, console = install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == ["ecv-register-plan.json",
                                "ecv-register-execute.json"]
    assert fake.outcomes == []  # every scripted call consumed, in order

    # ---- exact orch call sequence -------------------------------
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", ORCH_BASE + "/spPortal/config"),
        ("GET", ORCH_BASE + "/appliance/discovered"),
        ("GET", ORCH_BASE + "/appliance/approved"),   # 2026-12-08
        ("GET", ORCH_BASE + "/appliance"),            # cold/enrolled gate
        ("GET", ORCH_BASE + "/appliance/denied"),     # 2026-12-10, R9b
        # [2026-12-11 both-lists poll] every iteration reads BOTH lists
        ("GET", ORCH_BASE + "/appliance/discovered"),
        ("GET", ORCH_BASE + "/appliance/approved"),
        ("GET", ORCH_BASE + "/appliance/discovered"),
        ("GET", ORCH_BASE + "/appliance/approved"),
        ("GET", ORCH_BASE + "/appliance/discovered"),
        ("GET", ORCH_BASE + "/appliance/approved"),
        # ---- preconfig convergence gate (first-iteration fast path)
        ("GET", ORCH_BASE + "/appliance/discovered"),        # the nudge
        ("GET", ORCH_BASE + "/gms/appliance/preconfiguration"),
        ("GET", ORCH_BASE + "/appliance/approved"),
        ("GET", ORCH_BASE + "/appliance"),
        ("GET", ORCH_BASE + "/regions/appliances"),
    ]

    # ---- ONE ps read for both appliances, re-read shape ------------
    assert ssh.calls == ["ps -eo args | grep qemu_wrapper | grep -v grep"]

    # ---- EXACT console line sequence per appliance ------------------
    ec01, ec02 = console.sessions
    assert ec01.sent == [
        "",              # the connect nudge (idle getty reprints)
        "admin", "admin",
        "enable",
        "show system registration",
        "configure terminal",
        f'system registration {PORTAL_KEY} "{PORTAL_ACCOUNT}" '
        f"{PORTAL_GROUP} SPR1-EC01",
        "exit",
        "write memory",
        "show system registration",
    ]
    assert ec02.sent == [
        "",              # the connect nudge
        "admin", "admin",
        "enable",
        "show system registration",
        "configure terminal",
        f'system registration {PORTAL_KEY} "{PORTAL_ACCOUNT}" '
        f"{PORTAL_GROUP} SPR1-EC02",
        "exit",
        "write memory",
        "show system registration",
    ]
    assert all(session.closed for session in console.sessions)

    # ---- ledger: shared record shape, every call ok -------------------
    calls = io.calls
    assert [call["method"] for call in calls] == [
        "GET", "GET", "GET", "GET", "GET", "SSH-EXEC", "TELNET", "TELNET",
        # the both-lists poll: discovered + approved per iteration x3
        "GET", "GET", "GET", "GET", "GET", "GET",
        # the convergence gate's five reads (no writes, no sleeps)
        "GET", "GET", "GET", "GET", "GET",
    ]
    assert all(call["ok"] is True for call in calls)
    assert all(call["stage"] == "ecv_register" for call in calls)
    # the R1 record carries the PATH only — the body never lands
    assert calls[0]["path"] == "/spPortal/config"
    # ssh/telnet records: local ledger (seq restarts), scrubbed host
    assert calls[5]["status"] == "exit 0"
    assert calls[6]["path"] == "<EVE_HOST>:51701"
    assert calls[6]["status"] == "registered"
    assert calls[7]["path"] == "<EVE_HOST>:51702"
    # polls: the shared ExecuteHttp ledger continues 6..11 — the five
    # gate reads follow (12..16) with NO further sleep
    assert [call["seq"] for call in calls[8:14]] == [6, 7, 8, 9, 10, 11]
    assert [call["seq"] for call in calls[14:]] == [12, 13, 14, 15, 16]

    # ---- artifact booleans (R10) ---------------------------------------
    detail = execute_detail(tmp_path)
    assert detail["code"] == "SPR1"
    assert detail["account_config"]["ok"] is True
    assert detail["discovery"]["polls"] == 3
    entry01, entry02 = detail["appliances"]
    assert entry01["appliance"] == "ec01"
    assert entry01["tag"] == "SPR1-EC01"
    assert entry01["already_registered"] is False
    assert entry01["console_port"] == 51701
    assert entry01["registered"] is True
    assert entry01["tag_matches"] is True
    assert entry01["cleared_previous_tag"] is None
    assert entry01["discovery_id"] == 91
    assert entry01["serial"] == "1111222233334444"
    assert entry01["poll_attempts"] == 3
    assert entry02["discovery_id"] == 92
    assert entry02["poll_attempts"] == 3

    # ---- summary ---------------------------------------------------------
    assert result.summary.startswith("EC-V registration plan for SPR1")
    assert "registered on console: ec01=SPR1-EC01, ec02=SPR1-EC02" \
        in result.summary
    assert "every tag discovered on poll 3/3" in result.summary

    # ---- AC2: SECRET-ECHO GUARD — echoed key/name reach nothing --------
    no_secrets_anywhere(result.summary, json.dumps(calls),
                        json.dumps(detail))
    for artifact in (tmp_path / "out").glob("*.json"):
        no_secrets_anywhere(artifact.read_text(encoding="utf-8"))
    # the key IS in the environment (scrub-covered), never in a record
    assert os.environ.get("CLOUD_PORTAL_ACCOUNT_KEY") == PORTAL_KEY
    assert "<CLOUD_PORTAL_ACCOUNT_KEY>" not in json.dumps(detail)

    # paced writes: one pace before every console line after login
    # (pre-check show, configure, registration, exit, write memory,
    # verify show — 6 per appliance), then the two 15 s poll waits
    assert sleeps == [1.0] * 12 + [15.0, 15.0]


@pytest.mark.parametrize("stale_tag", ["SPR1-EC01", "sPr1-eC01"])
def test_preassignment_cleanup_requires_recorded_identity_and_denies_once(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stale_tag: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    record_path, out = active_cleanup_record(tmp_path)
    stale = cleanup_row(stale_tag, row_id=701)
    fake = FakeTransport().add(
        *cleanup_success_outcomes([stale], include_deny=True))
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    deny_calls = [
        (index, call) for index, call in enumerate(io.calls)
        if call["method"] == "POST"
        and call["path"] == "/appliance/discovered/deny"
    ]
    assert len(deny_calls) == 1
    deny_index, deny = deny_calls[0]
    assert deny["params"] == {"id": "701"}
    assert io.calls[deny_index + 1]["path"] == "/appliance/discovered"
    assert json.loads((out / "ecv-register-execute.json").read_text())["stale_rows_retired"] == {
        "SPR1-EC01": {"id": 701, "serial": "1111222233334444"},
    }
    record = json.loads(record_path.read_text())
    assert "pending_cleanup" not in record and "verified_cleanup" not in record
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["verified_cleanup"]["rows"] == [{
        "appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
        "serial": "1111222233334444", "portalObjectId": "portal-ec01",
    }]
    assert record["unrelated"] == {"preserve": [1, 2]}


def test_cleanup_then_console_registration_preserves_portal_key(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    _, out = active_cleanup_record(tmp_path)
    fake = FakeTransport().add(*cleanup_success_outcomes(
        [cleanup_row("SPR1-EC01", row_id=701)], include_deny=True))
    _, console = install_seams(
        monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)
    captured = capsys.readouterr()
    key_not_exposed = all(
        PORTAL_KEY not in text
        for text in (result.summary, json.dumps(io.calls), caplog.text,
                     captured.out, captured.err))
    caplog.clear()
    key_not_in_files = all(
        PORTAL_KEY.encode() not in path.read_bytes()
        for path in tmp_path.rglob("*") if path.is_file())

    succeeded = result.ok
    assert succeeded, "registration execution failed"
    deny_index = next(i for i, call in enumerate(io.calls)
                      if call["path"] == "/appliance/discovered/deny")
    assert io.calls[deny_index]["ok"] is True
    console_calls = [(i, call) for i, call in enumerate(io.calls)
                     if call["method"] == "TELNET"]
    assert len(console_calls) == 2
    assert all(i > deny_index and call["status"] == "registered"
               for i, call in console_calls)
    registration_count = sum(
        line.startswith("system registration ")
        for session in console.sessions for line in session.sent)
    assert registration_count == 2
    keys_match = all(
        line.split(maxsplit=3)[2] == PORTAL_KEY
        for session in console.sessions for line in session.sent
        if line.startswith("system registration "))
    assert keys_match, "console registration did not receive the portal key"
    assert not fake.outcomes
    assert key_not_exposed, "portal key appeared in output or artifacts"
    assert key_not_in_files, "portal key appeared in output or artifacts"


@pytest.mark.parametrize("ambiguous", [False, True])
def test_mixed_case_preassignment_refusal_persists_canonical_tag(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ambiguous: bool) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    record_path, out = active_cleanup_record(tmp_path)
    rows = [cleanup_row("sPr1-eC01", row_id=701,
                        serial=None if ambiguous else "wrong-serial")]
    if ambiguous:
        rows.append(cleanup_row("SPR1-EC01", row_id=702))
    fake = FakeTransport().add(ok(portal_config()), ok(rows))
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert not result.ok
    assert "ec01 (tag SPR1-EC01)" in result.summary
    assert ("multiple candidate rows" if ambiguous else "identity does not match") \
        in result.summary
    assert len(io.calls) == 2 and all(call["method"] == "GET" for call in io.calls)
    assert not ssh.calls and not console.opens
    marker = json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]
    assert marker["kind"] == "refusal"
    assert marker["rows"] == [
        {"appliance": "ec01", "tag": "SPR1-EC01", "id": str(row["id"])}
        for row in rows
    ]
    assert ecv_register._pending_cleanup_records(ctx)[0][1] == marker

    fresh = make_ctx()
    fresh.manifest_path = ctx.manifest_path
    fresh.site_instance_id = ctx.site_instance_id
    retry_io = make_io(tmp_path, FakeTransport().add(ok([rows[0]]), ok([])))
    retry = ecv_register.run(fresh, retry_io)
    assert not retry.ok and "manual reconciliation" in retry.summary
    assert all(call["method"] == "GET" for call in retry_io.calls)
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"] == marker


def test_case_variant_configured_tags_are_ambiguous_for_cleanup(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx(appliance_tags={"ec01": "SPR1-EC01", "ec02": "spr1-ec01"})
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    path, out = active_cleanup_record(tmp_path)
    fake = FakeTransport().add(ok(portal_config()),
                               ok([cleanup_row("sPr1-eC01", row_id=701)]))
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert not result.ok and "multiple candidate rows" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)
    assert not ssh.calls and not console.opens
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]["rows"][0]["tag"] == "SPR1-EC01"


def _write_successful_preview_cleanup_record(tmp_path: Path) -> None:
    builds = tmp_path / "builds"
    out = builds / "SPR1-preview"
    out.mkdir()
    (out / "ecv-register-plan.json").write_text("{}", encoding="utf-8")
    (builds / "preview.json").write_text(json.dumps({
        "build_id": "preview", "code": "SPR1",
        "site_instance_id": "site-instance", "dry_run": True,
        "status": "ok", "out_dir": str(out),
        "artifacts": ["ecv-register-plan.json"],
    }), encoding="utf-8")


def test_preview_history_does_not_hide_successful_execute_cleanup_identity(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    _write_successful_preview_cleanup_record(tmp_path)
    _, active_out = active_cleanup_record(tmp_path)
    stale = cleanup_row("SPR1-EC01", row_id=701)
    fake = FakeTransport().add(
        *cleanup_success_outcomes([stale], include_deny=True))
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=active_out)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    denies = [call for call in io.calls
              if call["method"] == "POST"
              and call["path"] == "/appliance/discovered/deny"]
    assert [call["params"] for call in denies] == [{"id": "701"}]


def test_preview_only_history_fails_closed_without_deny(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path, include_record=False)
    _write_successful_preview_cleanup_record(tmp_path)
    stale = cleanup_row("SPR1-EC01", row_id=701)
    fake = FakeTransport().add(ok(portal_config()), ok([stale]))
    install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert not result.ok
    assert "no successful build record exists" in result.summary
    assert "left untouched" in result.summary
    assert not [
        call for call in io.calls
        if call["method"] == "POST"
        and call["path"] == "/appliance/discovered/deny"
    ]


@pytest.mark.parametrize("case", [
    "no-build-record",
    "different-instance",
    "missing-context",
    "different-serial",
    "zero-serial",
    "missing-serial",
    "conflicting-identities",
    "missing-id",
    "duplicate-tag",
])
def test_unproven_preassignment_rows_are_left_untouched(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    row = cleanup_row("SPR1-EC01")
    rows = [row]

    if case == "no-build-record":
        cleanup_build(ctx, tmp_path, include_record=False)
        row["discoveredTime"] = "unparseable"
    elif case == "different-instance":
        cleanup_build(ctx, tmp_path, instance_id="other-instance")
    elif case == "missing-context":
        ctx.site_instance_id = None
        ctx.manifest_path = None
    elif case == "different-serial":
        row["applianceInfo"]["serial"] = "9999888877776666"
    elif case == "zero-serial":
        row["applianceInfo"]["serial"] = "000000000000"
    elif case == "missing-serial":
        row["applianceInfo"].pop("serial")
    elif case == "conflicting-identities":
        cleanup_build(ctx, tmp_path, identities=[
            {"appliance": "ec01", "serial": "1111222233334444",
             "portalObjectId": "portal-ec01"},
            {"appliance": "ec01", "serial": "9999888877776666",
             "portalObjectId": "portal-ec01"},
        ])
    elif case == "missing-id":
        row.pop("id")
        cleanup_build(ctx, tmp_path)
    elif case == "duplicate-tag":
        cleanup_build(ctx, tmp_path)
        duplicate = cleanup_row("SPR1-EC01", row_id="second-row")
        rows.append(duplicate)

    fake = FakeTransport().add(ok(portal_config()), ok(rows))
    install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert result.ok is False
    assert "ownership" in result.summary.lower()
    assert "left untouched" in result.summary
    assert "Orchestrator UI" in result.summary
    assert not [
        call for call in io.calls
        if call["method"] == "POST"
        and call["path"] == "/appliance/discovered/deny"
    ]
    assert not any(call["method"] == "POST" for call in io.calls)


def test_preassignment_cleanup_validates_all_candidates_before_denies(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.update({"SPR1-EC01", "SPR1-EC02"})
    cleanup_build(ctx, tmp_path)
    rows = [
        cleanup_row("SPR1-EC01", row_id=701),
        cleanup_row("SPR1-EC02", row_id=702,
                    serial="wrong-serial"),
    ]
    fake = FakeTransport().add(ok(portal_config()), ok(rows))
    install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert result.ok is False
    assert "ec02 (tag SPR1-EC02)" in result.summary
    assert "left untouched" in result.summary
    assert not [
        call for call in io.calls
        if call["method"] == "POST"
        and call["path"] == "/appliance/discovered/deny"
    ]


@pytest.mark.parametrize("missing_id", [False, True])
def test_ownership_refusal_blocks_fresh_registration_retry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing_id: bool) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    ctx.mac_assigned_tags.add("SPR1-EC01")
    record_path, out = active_cleanup_record(tmp_path)
    row = cleanup_row("SPR1-EC01", row_id=None if missing_id else 701)
    io = make_io(tmp_path, FakeTransport().add(ok(portal_config()), ok([row])),
                 out_dir=out)

    result = ecv_register.run(ctx, io)

    assert not result.ok and "ownership" in result.summary
    marker = json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]
    assert marker["kind"] == "refusal"
    assert not any(call["method"] == "POST" for call in io.calls)
    assert ecv_register._cleanup_build_identity(ctx, "site-instance", "ec01")[0] is None

    fresh = make_ctx()
    fresh.manifest_path = ctx.manifest_path
    fresh.site_instance_id = ctx.site_instance_id
    retry_row = cleanup_row("SPR1-EC01", row_id=701)
    retry_io = make_io(tmp_path, FakeTransport().add(ok([retry_row]), ok([])))
    result = ecv_register.run(fresh, retry_io)
    assert not result.ok and "manual reconciliation" in result.summary
    assert all(call["method"] == "GET" for call in retry_io.calls)
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"] == marker


@pytest.mark.parametrize("phase", ["second-read", "poll", "gate"])
def test_late_stale_discovery_persists_refusal_before_row_use(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path, include_record=False)
    _, out = active_cleanup_record(tmp_path)
    stale = cleanup_row("SPR1-EC01", row_id=701)
    fresh = [dict(row, discoveredTime=1000.0) for row in DISCOVERED_ROWS]
    responses = {
        "second-read": [ok([]), ok([stale])],
        "poll": [ok([]), ok([]), ok([]), ok([]), ok([]), ok([stale])],
        "gate": [ok([]), ok(fresh), ok([]), ok([stale])],
    }
    fake = FakeTransport().add(ok(portal_config()), *responses[phase])
    ssh, console = install_seams(
        monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert not result.ok and "ownership" in result.summary
    marker = json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]
    assert marker["kind"] == "refusal"
    assert marker["rows"] == [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"}]
    assert all(call["method"] != "POST" for call in io.calls)
    if phase == "second-read":
        assert not ssh.calls and not console.opens
    fresh_ctx = make_ctx()
    fresh_ctx.manifest_path = ctx.manifest_path
    fresh_ctx.site_instance_id = ctx.site_instance_id
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(fresh_ctx, None)


def test_proven_stale_row_on_second_read_is_retired_and_verified(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    _, out = active_cleanup_record(tmp_path)
    fresh = [dict(row, discoveredTime=1000.0) for row in DISCOVERED_ROWS]
    fake = FakeTransport().add(
        ok(portal_config()), ok([]), ok([cleanup_row("SPR1-EC01", row_id=701)]),
        ok(None), ok([]), ok([]), ok([]), ok([]), ok([]),
        ok(fresh), ok([]), *gate_outcomes())
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    assert [call["params"]["id"] for call in io.calls
            if call["path"] == "/appliance/discovered/deny"] == ["701"]
    record = json.loads(scoped_cleanup_record(tmp_path).read_text())
    assert record["verified_cleanup"]["rows"][0]["id"] == "701"
    assert not fake.outcomes


def test_approval_retry_refuses_new_unproven_stale_row(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path, include_record=False)
    _, out = active_cleanup_record(tmp_path)
    fresh = [dict(row, discoveredTime=1000.0) for row in DISCOVERED_ROWS]
    world = gate_world()
    starving = [dict(world["staged"][0], taskstatus=0, completionstatus=False,
                     nepk=""), world["staged"][1]]
    fake = FakeTransport().add(
        ok(portal_config()), ok([]), ok(fresh), ok([]),
        ok([fresh[0]]), ok(starving), ok([world["approved"][1]]),
        ok(world["tree"]), ok([{"id": "28.Network", "name": "Spring",
                                "parentId": "6.Network"}]),
        http_error(500, b"unable to connect to the appliance"),
        ok([cleanup_row("SPR1-EC01", row_id=701)]))
    install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert not result.ok and "ownership" in result.summary
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]["rows"][0]["id"] == "701"
    approvals = [call for call in io.calls
                 if call["path"] == "/appliance/discovered/approve"]
    assert len(approvals) == 1 and approvals[0]["params"]["id"] == "91"
    assert not any(call["path"] == "/appliance/discovered/deny"
                   or call["path"] == "/gms/appliance/preconfiguration/apply"
                   for call in io.calls)
    assert not fake.outcomes


@pytest.mark.parametrize("second_proven", [False, True])
def test_post_deny_readback_validates_new_candidate_and_retains_evidence(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, second_proven: bool) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.update({"SPR1-EC01", "SPR1-EC02"})
    cleanup_build(ctx, tmp_path)
    _, out = active_cleanup_record(tmp_path)
    first = cleanup_row("SPR1-EC01", row_id=701)
    second = cleanup_row("SPR1-EC02", row_id=702,
                         serial=None if second_proven else "wrong")
    responses = [ok(portal_config()), ok([first]), ok(None), ok([second]), ok([])]
    if second_proven:
        fresh = [dict(row, discoveredTime=1000.0) for row in DISCOVERED_ROWS]
        responses += [ok(None), ok([]), ok([]), ok([]), ok([]), ok([]),
                      ok(fresh), ok([]), *gate_outcomes()]
    fake = FakeTransport().add(*responses)
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    record = json.loads(scoped_cleanup_record(tmp_path).read_text())
    denies = [call["params"]["id"] for call in io.calls
              if call["path"] == "/appliance/discovered/deny"]
    assert result.ok == second_proven, result.summary
    assert denies == (["701", "702"] if second_proven else ["701"])
    if second_proven:
        assert [row["id"] for row in record["verified_cleanup"]["rows"]] == ["701", "702"]
    else:
        assert record["verified_cleanup"]["rows"][0]["id"] == "701"
        assert record["pending_cleanup"]["kind"] == "refusal"
        assert record["pending_cleanup"]["rows"][0]["id"] == "702"
    assert not fake.outcomes


def test_tag_only_refusal_recovers_after_complete_readback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    from pipeline import http as http_module
    from pipeline.stages import StageResult

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in {**PROVIDER_ENV, **EVE_ENV}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ssh, console = install_seams(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({"instance_id": "site-instance"}))
    record_path, out = active_cleanup_record(tmp_path)
    original_load = build_site.load_stage

    def load_with_assignment(name: str) -> Any:
        if name == "mac_assign":
            def assign(context: BuildContext, _io: StageIO) -> StageResult:
                context.mac_assigned_tags.add("SPR1-EC01")
                return StageResult(name, True, [], "assigned")
            return SimpleNamespace(run=assign)
        return original_load(name)

    monkeypatch.setattr(build_site, "load_stage", load_with_assignment)
    fake = FakeTransport().add(
        ok(portal_config()), ok([cleanup_row("SPR1-EC01", row_id=None)]))
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    exit_code, report = build_site.run_build(
        ctx.manifest_path, out, dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB, stages="mac_assign,ecv_register", api_build_id="active")
    assert exit_code == 1 and "ownership" in report["stages"][-1]["summary"]
    marker = json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]
    assert marker["kind"] == "refusal" and marker["rows"][0]["id"] is None
    assert all(call["path"] != "/appliance/discovered/deny" for call in report["calls"])

    retry_fake = FakeTransport().add(
        ok([]), ok([cleanup_row("spr1-ec01", row_id=701)]))
    monkeypatch.setattr(http_module, "urllib_transport", retry_fake)
    _, retry_out = active_cleanup_record(tmp_path, "retry-tag-only")
    exit_code, retry_report = build_site.run_build(
        ctx.manifest_path, retry_out, dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB, stages="ecv_register")
    assert exit_code == 1
    assert "manual reconciliation" in retry_report["stages"][0]["summary"]
    assert not retry_report["calls"] and not retry_fake.seen
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"] == marker

    incomplete_io = make_io(tmp_path, FakeTransport().add(ok([]), ok({"rows": None})))
    with pytest.raises(ValueError, match="manual reconciliation"):
        complete_cleanup_readback(ctx, incomplete_io)
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"] == marker

    clear_io = make_io(tmp_path, FakeTransport().add(ok([]), ok([])))
    complete_cleanup_readback(ctx, clear_io)
    record = json.loads(scoped_cleanup_record(tmp_path).read_text())
    assert "pending_cleanup" not in record and record["verified_cleanup"] == marker
    assert all(call["method"] == "GET" for call in incomplete_io.calls + clear_io.calls)

    monkeypatch.setattr(build_site, "load_stage", original_load)
    record = json.loads(record_path.read_text())
    record["status"] = "failed"
    record_path.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(ctx, "active", ids=[], tags=["SPR1-EC01"],
                                   operator="test")
    fake = FakeTransport().add(
        ok(portal_config()), ok(DISCOVERED_ROWS), ok([]), *gate_outcomes())
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    _, next_out = active_cleanup_record(tmp_path, "next-tag-only")
    exit_code, next_report = build_site.run_build(
        ctx.manifest_path, next_out, dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB, stages="ecv_register")
    assert exit_code == 0, next_report
    detail = json.loads((next_out / "ecv-register-execute.json").read_text())
    assert detail["appliances"][0]["discovery_id"] == 91
    assert detail["appliances"][0]["tag"] == "SPR1-EC01"
    assert not fake.outcomes
    assert all(call["path"] != "/appliance/discovered/deny"
               for call in next_report["calls"])
    assert not ssh.calls and not console.opens


@pytest.mark.parametrize("kind", ["pending_cleanup", "verified_cleanup"])
@pytest.mark.parametrize("location", ["discovered", "approved"])
def test_refusal_with_id_blocks_exact_row_even_with_different_tag(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        kind: str, location: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    record_path, _ = active_cleanup_record(tmp_path)
    record = json.loads(record_path.read_text())
    record[kind] = {
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"}],
    }
    record_path.write_text(json.dumps(record))
    row = cleanup_row("OTHER-EC01", row_id=701)
    fake = FakeTransport().add(ok([row] if location == "discovered" else []),
                               ok([row] if location == "approved" else []))
    io = make_io(tmp_path, fake)
    with pytest.raises(ValueError, match="701.*manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert not io.calls
    with pytest.raises(ValueError, match="701.*manual reconciliation"):
        complete_cleanup_readback(ctx, io)
    assert all(call["method"] == "GET" for call in io.calls)
    assert json.loads(record_path.read_text())[kind] == record[kind]


def test_relative_data_dir_writer_history_and_failed_deny(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    from app import builds, storage

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATA_DIR", "data")
    set_eve_env(monkeypatch)
    data = Path("data")
    data.mkdir()
    ctx = make_ctx()
    cleanup_build(ctx, data, include_record=False)
    instance_dir = data / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({"instance_id": "site-instance"}))
    monkeypatch.setattr(builds, "_BUILDS", {})
    monkeypatch.setattr(builds.threading, "Thread",
                        lambda **kwargs: SimpleNamespace(start=lambda: None))
    snapshot = storage.Snapshot.read(ctx.manifest_path, "SPR1")
    registered = builds._register("SPR1", "preconfig_ztp", True, snapshot)
    record_path = data / "builds" / f"{registered['build_id']}.json"
    record = json.loads(record_path.read_text())
    out = Path(record["out_dir"])
    assert not out.is_absolute() and out.parts[:2] == ("data", "builds")
    out.mkdir()
    (out / "ecv-register-execute.json").write_text(json.dumps({
        "code": "SPR1",
        "appliances": [{"appliance": "ec01", "serial": "1111222233334444"}],
    }))
    record.update(status="ok", artifacts=["ecv-register-execute.json"])
    record_path.write_text(json.dumps(record))
    identity, error = ecv_register._cleanup_build_identity(ctx, "site-instance", "ec01")
    assert not error and identity["serial"] == "1111222233334444"
    ctx.api_build_id = registered["build_id"]
    assert ecv_register._current_cleanup_record(ctx, out) == record_path.resolve()

    record["status"] = "running"
    record_path.write_text(json.dumps(record))
    marker = {"schema_version": 1, "site_instance_id": "site-instance",
              "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                        "serial": "1111222233334444"}]}
    builds.update_cleanup_marker(record_path.resolve(), build_id=ctx.api_build_id, code="SPR1",
                                 instance_id="site-instance", out_dir=out,
                                 expected=None, marker=marker)
    io = make_io(data, FakeTransport().add(ok([cleanup_row("SPR1-EC01", row_id=701)]),
                                           ok([])))
    with pytest.raises(ValueError, match="701.*manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)

    record = json.loads(record_path.read_text())
    record.pop("pending_cleanup")
    record_path.write_text(json.dumps(record))
    (out / "report.json").write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "701"},
            "ok": False}]}))
    io = make_io(data, FakeTransport().add(ok([]),
                                           ok([cleanup_row("SPR1-EC01", row_id=701)])))
    with pytest.raises(ValueError, match="failed_ids.*701.*manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)


@pytest.mark.parametrize("edit", ["removed", "tag"])
@pytest.mark.parametrize("kind", ["pending_cleanup", "verified_cleanup"])
def test_cleanup_marker_after_manifest_edit(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, edit: str, kind: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    ctx = (make_ctx(deployment_type="standalone") if edit == "removed"
           else make_ctx(appliance_tags={"ec02": "NEW-TAG"}))
    cleanup_build(ctx, tmp_path)
    record_path, _ = active_cleanup_record(tmp_path)
    record = json.loads(record_path.read_text())
    record[kind] = {"schema_version": 1, "site_instance_id": "site-instance",
                    "rows": [{"appliance": "ec02", "tag": "SPR1-EC02",
                              "id": "702", "serial": "5555666677778888"}]}
    record_path.write_text(json.dumps(record))
    io = make_io(tmp_path, FakeTransport().add(ok([]), ok([])))
    with pytest.raises(ValueError, match="702.*manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert not io.calls
    assert json.loads(record_path.read_text())[kind] == record[kind]


@pytest.mark.parametrize("entry", ["stage", "build"])
@pytest.mark.parametrize("evidence", ["pending", "failed-deny"])
def test_retry_guard_checks_eve_config_before_reads_or_evidence_mutation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        entry: str, evidence: str) -> None:
    from pipeline import http as http_module

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    clear_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({"instance_id": "site-instance"}))
    record_path, out = active_cleanup_record(tmp_path)
    record = json.loads(record_path.read_text())
    if evidence == "pending":
        record["pending_cleanup"] = {
            "schema_version": 1, "site_instance_id": "site-instance",
            "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                      "serial": "1111222233334444"}]}
        record_path.write_text(json.dumps(record))
    else:
        _, history_out = active_cleanup_record(tmp_path, "history")
        history_out.mkdir()
        (history_out / "report.json").write_text(json.dumps({
            "site": "SPR1", "dry_run": False, "calls": [{
                "stage": "ecv_register", "provider": "orch", "method": "POST",
                "path": "/appliance/discovered/deny", "params": {"id": "701"},
                "ok": False}]}))
    fake = FakeTransport()
    if entry == "stage":
        io = make_io(tmp_path, fake, out_dir=out)
        result = ecv_register.run(ctx, io)
        assert not result.ok and "ConfigMissingError" in result.summary
        assert not io.calls
    else:
        monkeypatch.setattr(http_module, "urllib_transport", fake)
        monkeypatch.setattr(build_site, "load_stage",
                            lambda name: pytest.fail(f"dispatched {name}"))
        exit_code, report = build_site.run_build(
            ctx.manifest_path, out, dry_run=False, seed_path="none", echo=False,
            source_lab=SOURCE_LAB, stages="orch_group",
            before_dispatch=lambda: pytest.fail("ownership transport was invoked"))
        assert exit_code == 1
        assert "manual reconciliation" in report["stages"][0]["summary"]
        assert not report["calls"]
    assert not fake.seen
    assert json.loads(record_path.read_text()) == record


def test_failed_cleanup_retry_requires_manual_reconciliation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    from pipeline import http as http_module
    from pipeline.stages import StageResult

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in {**PROVIDER_ENV, **EVE_ENV}.items():
        monkeypatch.setenv(key, value)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ssh, console = install_seams(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, instance_id="site-instance")
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(
        json.dumps({"instance_id": "site-instance"}), encoding="utf-8")
    manifest_path = tmp_path / "sites" / "SPR1.json"
    builds = tmp_path / "builds"

    def record(build_id: str, *, instance: str = "site-instance",
               code: str = "SPR1", dry_run: bool = False) -> Path:
        out = builds / f"SPR1-{build_id}"
        (builds / f"{build_id}.json").write_text(json.dumps({
            "build_id": build_id, "code": code, "site_instance_id": instance,
            "dry_run": dry_run, "out_dir": str(out), "status": "running",
        }), encoding="utf-8")
        return out

    original_load = build_site.load_stage

    def load_with_assignment(name: str) -> Any:
        if name == "mac_assign":
            def assign(context: BuildContext, _io: StageIO) -> StageResult:
                context.mac_assigned_tags.update(context.expected_tags.values())
                return StageResult(name, True, [], "assigned")
            return SimpleNamespace(run=assign)
        return original_load(name)

    monkeypatch.setattr(build_site, "load_stage", load_with_assignment)
    rows = [cleanup_row("SPR1-EC01", row_id=701),
            cleanup_row("SPR1-EC02", row_id=702)]
    fake = FakeTransport().add(ok(portal_config()), ok(rows),
                               ok(None), http_error(500))
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    first_out = record("first")
    exit_code, first_report = build_site.run_build(
        manifest_path, first_out, dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB, stages="mac_assign,ecv_register", api_build_id="first")
    assert exit_code == 1
    denies = [call for call in first_report["calls"]
              if call["path"] == "/appliance/discovered/deny"]
    assert [(call["params"]["id"], call["ok"]) for call in denies] == [
        ("701", True), ("702", False)]
    assert json.loads((first_out / "report.json").read_text()) == first_report

    fresh_ctx = make_ctx()
    fresh_ctx.manifest_path = manifest_path
    fresh_ctx.site_instance_id = "site-instance"
    assert not fresh_ctx.mac_assigned_tags
    stage_fake = FakeTransport().add(ok([rows[1]]), ok([]))
    stage_io = make_io(tmp_path, stage_fake)
    result = ecv_register.run(fresh_ctx, stage_io)
    assert not result.ok
    assert "manual reconciliation" in result.summary and "702" in result.summary
    assert all(call["method"] == "GET" for call in stage_io.calls)
    assert not ssh.calls and not console.opens

    # A failed retry and a dry run must not mask the older failure.
    for attempt in ("retry", "retry-again"):
        retry_out = record(attempt)
        fake = FakeTransport().add(ok([rows[1]]), ok([]))
        monkeypatch.setattr(http_module, "urllib_transport", fake)
        monkeypatch.setattr(build_site, "load_stage",
                            lambda name: pytest.fail(f"dispatched {name}"))
        exit_code, report = build_site.run_build(
            manifest_path, retry_out, dry_run=False, seed_path="none",
            echo=False, source_lab=SOURCE_LAB,
            stages="mac_assign,ecv_register,orch_group")
        assert exit_code == 1
        summary = report["stages"][0]["summary"]
        assert "manual reconciliation" in summary
        assert "ec02" in summary and "SPR1-EC02" in summary and "702" in summary
        assert not report["calls"] and not fake.seen
        assert not ssh.calls and not console.opens
        if attempt == "retry":
            monkeypatch.setattr(build_site, "load_stage", original_load)
            dry_out = record("dry", dry_run=True)
            assert build_site.run_build(
                manifest_path, dry_out, dry_run=True, seed_path="none",
                echo=False, source_lab=SOURCE_LAB,
                stages="ecv_register")[0] == 0

    # Once the failed row is gone, an otherwise verified rerun may proceed.
    monkeypatch.setattr(build_site, "load_stage", original_load)
    first_record = builds / "first.json"
    saved = json.loads(first_record.read_text())
    saved["status"] = "failed"
    first_record.write_text(json.dumps(saved))
    ecv_register.reconcile_cleanup(fresh_ctx, "first", ids=["701", "702"],
                                   tags=[], operator="test")
    fake = FakeTransport().add(
        ok(portal_config()), ok(DISCOVERED_ROWS), ok([]), *gate_outcomes())
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    exit_code, report = build_site.run_build(
        manifest_path, record("reconciled"), dry_run=False, seed_path="none",
        echo=False, source_lab=SOURCE_LAB, stages="ecv_register")
    assert exit_code == 0, report
    assert not ssh.calls and not console.opens


@pytest.mark.parametrize("plan_kind", ["file", "symlink", "dangling-symlink"])
def test_blocked_retry_preserves_reused_legacy_report(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, plan_kind: str) -> None:
    from pipeline import http as http_module

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({"instance_id": "site-instance"}))
    path, out = active_cleanup_record(tmp_path, "legacy")
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    out.mkdir()
    report_bytes = json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "701"},
            "ok": False}]}).encode()
    (out / "report.json").write_bytes(report_bytes)
    plan = out / "plan.json"
    target = tmp_path / "plan-target"
    if plan_kind == "file":
        plan.write_bytes(b"old plan\x00")
        plan.chmod(0)
    else:
        if plan_kind == "symlink":
            target.write_bytes(b"target plan")
        plan.symlink_to(target)
    fake = FakeTransport()
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    monkeypatch.setattr(build_site, "load_stage",
                        lambda name: pytest.fail(f"dispatched {name}"))

    for _ in range(2):
        exit_code, report = build_site.run_build(
            ctx.manifest_path, out, dry_run=False, seed_path="none", echo=False,
            stages="ecv_register", source_lab=SOURCE_LAB,
            before_dispatch=lambda: pytest.fail("dispatch was invoked"))
        assert exit_code == 1 and not report["ok"]
        assert "701" in report["stages"][0]["summary"]
        assert not report["calls"] and not fake.seen
        assert (out / "report.json").read_bytes() == report_bytes
        if plan_kind == "file":
            assert plan.stat().st_mode & 0o777 == 0
            plan.chmod(0o600)
            assert plan.read_bytes() == b"old plan\x00"
            plan.chmod(0)
        else:
            assert plan.is_symlink() and os.readlink(plan) == str(target)
            if plan_kind == "symlink":
                assert target.read_bytes() == b"target plan"
            else:
                assert not target.exists()


def test_missing_legacy_report_stays_missing_on_reused_output_retry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from pipeline import http as http_module

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({"instance_id": "site-instance"}))
    path, out = active_cleanup_record(tmp_path, "legacy-missing")
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    out.mkdir()
    (out / "plan.json").write_bytes(b"historical plan")
    fake = FakeTransport()
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    monkeypatch.setattr(build_site, "load_stage",
                        lambda name: pytest.fail(f"dispatched {name}"))

    for _ in range(2):
        exit_code, report = build_site.run_build(
            ctx.manifest_path, out, dry_run=False, seed_path="none", echo=False,
            stages="ecv_register", source_lab=SOURCE_LAB,
            before_dispatch=lambda: pytest.fail("ownership check was invoked"))
        assert exit_code == 1
        assert "Missing legacy R9a build report" in report["stages"][0]["summary"]
        assert not report["calls"] and not fake.seen
        assert not (out / "report.json").exists()
        assert (out / "plan.json").read_bytes() == b"historical plan"
        assert json.loads(path.read_text()) == record


def test_preflight_refusal_never_creates_legacy_report_for_missing_output(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from pipeline import http as http_module

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({
        "instance_id": "site-instance",
    }))
    path, out = active_cleanup_record(tmp_path, "legacy-missing-output")
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    fake = FakeTransport()
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    monkeypatch.setattr(
        build_site, "load_stage",
        lambda name: pytest.fail(f"dispatched {name}"))

    for _ in range(2):
        exit_code, report = build_site.run_build(
            ctx.manifest_path, out, dry_run=False, seed_path="none", echo=False,
            stages="ecv_register", source_lab=SOURCE_LAB,
            before_dispatch=lambda: pytest.fail("dispatch was invoked"))
        assert exit_code == 1
        assert "Missing legacy R9a build report" in report["stages"][0]["summary"]
        assert not report["calls"] and not fake.seen
        assert out.is_dir()
        assert not (out / "report.json").exists()
        assert json.loads(path.read_text()) == record


@pytest.mark.parametrize("report_kind", ["unreadable", "symlink", "dangling-symlink"])
def test_blocked_retry_preserves_existing_report_file(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_kind: str) -> None:
    from pipeline import http as http_module

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({"instance_id": "site-instance"}))
    path, out = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record["pending_cleanup"] = {
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"}]}
    path.write_text(json.dumps(record))
    out.mkdir()
    report = out / "report.json"
    target = tmp_path / "report-target"
    if report_kind == "unreadable":
        report.write_bytes(b"old report\x00")
        report.chmod(0)
    else:
        if report_kind == "symlink":
            target.write_bytes(b"target report")
        report.symlink_to(target)
    fake = FakeTransport()
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    monkeypatch.setattr(build_site, "load_stage",
                        lambda name: pytest.fail(f"dispatched {name}"))
    for _ in range(2):
        code, result = build_site.run_build(
            ctx.manifest_path, out, dry_run=False, seed_path="none", echo=False,
            stages="ecv_register", source_lab=SOURCE_LAB,
            before_dispatch=lambda: pytest.fail("dispatch was invoked"))
        assert code == 1 and not result["calls"] and not fake.seen
        assert "701" in result["stages"][0]["summary"]
        if report_kind == "unreadable":
            assert report.stat().st_mode & 0o777 == 0
            report.chmod(0o600)
            assert report.read_bytes() == b"old report\x00"
            report.chmod(0)
        else:
            assert report.is_symlink() and os.readlink(report) == str(target)
            if report_kind == "symlink":
                assert target.read_bytes() == b"target report"
            else:
                assert not target.exists()


@pytest.mark.parametrize("report_state", ["missing", "corrupt", "symlink"])
@pytest.mark.parametrize("location", ["discovered", "approved", "replacement"])
def test_reconciled_legacy_ids_survive_report_loss(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        report_state: str, location: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, out = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    out.mkdir()
    report_path = out / "report.json"
    report_path.write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "701"},
            "ok": False}]}))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    report_path.unlink()
    if report_state == "corrupt":
        report_path.write_text("{broken")
    elif report_state == "symlink":
        report_path.symlink_to(tmp_path / "missing-report")

    if location == "replacement":
        discovered, approved = DISCOVERED_ROWS, []
    elif location == "discovered":
        discovered, approved = [cleanup_row("SPR1-EC01", row_id=701)], []
    else:
        discovered, approved = [], [cleanup_row("OTHER-EC01", row_id=701)]
    fake = FakeTransport().add(ok(portal_config()), ok(discovered), ok(approved),
                               *gate_outcomes())
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)
    result = ecv_register.run(ctx, io)

    if location == "replacement":
        assert result.ok, result.summary
    else:
        assert not result.ok and "701" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)
    assert not ssh.calls and not console.opens
    assert json.loads(path.read_text())["cleanup_reconciliation"]["evidence"]["failed_ids"] == ["701"]


def test_missing_reconciled_report_does_not_authorize_replacement_deny(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, out = active_cleanup_record(tmp_path, "legacy")
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    out.mkdir()
    report = out / "report.json"
    report.write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "701"},
            "ok": False}]}))
    ecv_register.reconcile_cleanup(ctx, "legacy", ids=["701"], tags=[], operator="test")
    report.unlink()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    _, current = active_cleanup_record(tmp_path, "current")
    fake = FakeTransport().add(ok(portal_config()),
                               ok([cleanup_row("SPR1-EC01", row_id=801)]), ok([]))
    io = make_io(tmp_path, fake, out_dir=current)
    result = ecv_register.run(ctx, io)
    assert not result.ok and "ownership" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)


@pytest.mark.parametrize("tamper", ["blank", "boolean", "duplicate", "foreign", "digest", "missing-evidence"])
def test_legacy_reconciliation_rejects_invalid_acknowledgment(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tamper: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, out = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    out.mkdir()
    report = out / "report.json"
    report.write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "701"},
            "ok": False}]}))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    report.unlink()
    record = json.loads(path.read_text())
    ack = record["cleanup_reconciliation"]
    if tamper == "missing-evidence":
        del ack["evidence"]
    elif tamper == "digest":
        ack["evidence_sha256"] = "wrong"
    else:
        ack["ids"] = {"blank": [""], "boolean": [True],
                      "duplicate": ["701", "701"], "foreign": ["702"]}[tamper]
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


@pytest.mark.parametrize("bad_id", ["", " 701 ", True, None])
@pytest.mark.parametrize("outcome", [False, None, "missing"])
def test_legacy_failed_deny_requires_exact_id(
        tmp_path: Path, bad_id: Any, outcome: Any) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    _, out = active_cleanup_record(tmp_path)
    out.mkdir()
    call = {
        "stage": "ecv_register", "provider": "orch", "method": "POST",
        "path": "/appliance/discovered/deny", "params": {"id": bad_id}}
    if outcome != "missing":
        call["ok"] = outcome
    (out / "report.json").write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [call]}))
    with pytest.raises(ValueError, match="Invalid failed R9a deny ID"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


@pytest.mark.parametrize("call", [
    None, "malformed", [], {}, {"method": "POST"}, {"path": "/appliance/discovered/deny"},
    {"method": "post", "path": "/appliance/discovered/deny"},
    {"stage": None, "provider": "orch", "method": "POST",
     "path": "/appliance/discovered/deny", "params": {"id": "701"}, "ok": False},
    {"stage": "ecv_register", "provider": {}, "method": "POST",
     "path": "/appliance/discovered/deny", "params": {"id": "701"}, "ok": True},
    {"method": "POST", "path": "/appliance/discovered/deny",
     "params": {"id": "701"}, "ok": False},
])
def test_malformed_or_unattributed_legacy_deny_stays_unresolved(
        tmp_path: Path, call: Any) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    _, out = active_cleanup_record(tmp_path)
    out.mkdir()
    (out / "report.json").write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [call]}))

    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


@pytest.mark.parametrize("outcome", ["missing", None, False, 1, "true", True])
def test_legacy_deny_unknown_outcome_is_unresolved_without_replay(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: Any) -> None:
    from pipeline import http as http_module

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    instance_dir = tmp_path / "sites/.instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(
        json.dumps({"instance_id": "site-instance"}))
    path, out = active_cleanup_record(tmp_path, "legacy")
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    out.mkdir()
    call = {
        "stage": "ecv_register", "provider": "orch", "method": "POST",
        "path": "/appliance/discovered/deny", "params": {"id": "00701"},
        "status": "failed", "error": "not proof of dispatch",
    }
    if outcome != "missing":
        call["ok"] = outcome
    report_path = out / "report.json"
    report_path.write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [call]}))
    original_bytes = report_path.read_bytes()
    fake = FakeTransport()
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    if outcome is True:
        ecv_register.refuse_unresolved_cleanup(ctx, None)
    else:
        with pytest.raises(ValueError, match="failed_ids.*00701"):
            ecv_register.refuse_unresolved_cleanup(ctx, None)
        monkeypatch.setattr(build_site, "load_stage",
                            lambda name: pytest.fail(f"dispatched {name}"))
        exit_code, report = build_site.run_build(
            ctx.manifest_path, tmp_path / "retry", dry_run=False,
            seed_path="none", stages="ecv_register", echo=False)
        assert exit_code == 1 and "00701" in report["stages"][0]["summary"]
        assert not report["calls"]
        assert not (tmp_path / "retry/report.json").exists()
    assert not fake.seen
    assert report_path.read_bytes() == original_bytes


def test_changed_legacy_failed_ids_require_new_acknowledgment(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, out = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    out.mkdir()
    call = {"stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "701"},
            "ok": False}
    report = out / "report.json"
    report.write_text(json.dumps({"site": "SPR1", "dry_run": False, "calls": [call]}))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    call["params"]["id"] = "702"
    report.write_text(json.dumps({"site": "SPR1", "dry_run": False, "calls": [call]}))
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701", "702"], tags=[], operator="test")
    ecv_register.refuse_unresolved_cleanup(ctx, None)
    assert ecv_register._retained_cleanup_ids(ctx) == {"701", "702"}


def test_legacy_failed_deny_ids_join_scoped_evidence_for_reconciliation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, out = active_cleanup_record(tmp_path, "combined-evidence")
    ctx.api_build_id = path.stem
    out.mkdir()
    legacy_report_id = "702"
    scoped_marker_id = "701"
    marker = {
        "schema_version": 1, "kind": "refusal",
        "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01",
                  "id": scoped_marker_id}],
    }
    ecv_register._update_pending_cleanup(ctx, path, out, None, marker)
    report = {
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny",
            "params": {"id": legacy_report_id}, "ok": False}],
    }
    (out / "report.json").write_text(json.dumps(report))
    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))

    scoped_path = scoped_cleanup_record(tmp_path, path.stem)
    evidence = ecv_register._cleanup_evidence(ctx)
    assert evidence[scoped_path] == {
        "pending_cleanup": marker,
        "failed_ids": [legacy_report_id],
    }
    with pytest.raises(ValueError, match="every exact row"):
        ecv_register.reconcile_cleanup(
            ctx, path.stem, ids=[scoped_marker_id], tags=[], operator="test")
    ecv_register.reconcile_cleanup(
        ctx, path.stem, ids=[scoped_marker_id, legacy_report_id],
        tags=[], operator="test")
    ecv_register.refuse_unresolved_cleanup(ctx, None)

    retained = ecv_register._retained_cleanup_ids(ctx)
    assert retained == {scoped_marker_id, legacy_report_id}
    for row_id in retained:
        with pytest.raises(ValueError, match=row_id):
            ecv_register._check_retained_cleanup_ids(
                [cleanup_row("OTHER-EC01", row_id=row_id)], retained)


@pytest.mark.parametrize("duplicate", ["newer-same-tag", "unrelated", "keyed-conflict"])
def test_candidate_id_must_be_unique_across_discovery(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, duplicate: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    ctx.mac_assigned_tags.add("SPR1-EC01")
    record_path, out = active_cleanup_record(tmp_path)
    candidate = cleanup_row("SPR1-EC01", row_id=701)
    if duplicate == "newer-same-tag":
        rows = [candidate, cleanup_row("SPR1-EC01", row_id="701", discovered_time=2000)]
    elif duplicate == "unrelated":
        rows = [candidate, cleanup_row("OTHER-EC01", row_id="701")]
    else:
        rows = {"701": candidate, "702": cleanup_row("OTHER-EC01", row_id=701)}
    fake = FakeTransport().add(ok(portal_config()), ok(rows))
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert not result.ok and ("share an id" in result.summary or "Ambiguous" in result.summary)
    assert not any(call["method"] == "POST" for call in io.calls)
    assert not ssh.calls and not console.opens
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]["rows"][0]["id"] is None


def test_keyed_candidate_preserves_explicit_id(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    _, out = active_cleanup_record(tmp_path)
    stale = cleanup_row("SPR1-EC01", row_id=701)
    outcomes = list(cleanup_success_outcomes([stale], include_deny=True))
    outcomes[1] = ok({"701": stale})
    fake = FakeTransport().add(*outcomes)
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    artifact = json.loads((out / "ecv-register-execute.json").read_text())
    assert artifact["stale_rows_retired"]["SPR1-EC01"]["id"] == 701


@pytest.mark.parametrize("bad_id", [" 701 ", True, ""])
def test_invalid_candidate_id_persists_tag_only_refusal(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_id: Any) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    path, out = active_cleanup_record(tmp_path)
    fake = FakeTransport().add(ok(portal_config()),
                               ok([cleanup_row("SPR1-EC01", row_id=bad_id)]))
    io = make_io(tmp_path, fake, out_dir=out)
    result = ecv_register.run(ctx, io)
    assert not result.ok
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]["rows"][0]["id"] is None
    assert not any(call["method"] == "POST" for call in io.calls)


@pytest.mark.parametrize("report_state", ["missing", "unreadable"])
def test_interrupted_cleanup_blocks_before_dispatch_without_report(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        report_state: str) -> None:
    from types import SimpleNamespace
    from app import builds
    from pipeline import http as http_module
    from pipeline.stages import StageResult

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in {**PROVIDER_ENV, **EVE_ENV}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(
        json.dumps({"instance_id": "site-instance"}), encoding="utf-8")
    record_path, out = active_cleanup_record(tmp_path)
    original_load = build_site.load_stage

    def load_with_assignment(name: str) -> Any:
        if name == "mac_assign":
            def assign(context: BuildContext, _io: StageIO) -> StageResult:
                context.mac_assigned_tags.update(context.expected_tags.values())
                return StageResult(name, True, [], "assigned")
            return SimpleNamespace(run=assign)
        return original_load(name)

    rows = [cleanup_row("SPR1-EC01", row_id=701),
            cleanup_row("SPR1-EC02", row_id=702)]
    fake = FakeTransport().add(ok(portal_config()), ok(rows), ok(None))
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    monkeypatch.setattr(build_site, "load_stage", load_with_assignment)
    original_call = StageIO.call

    def interrupt_after_deny(io: StageIO, stage: str, provider: str,
                             method: str, path: str, **kwargs: Any) -> Any:
        if path == "/appliance/discovered/deny":
            before = json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]
            assert [row["id"] for row in before["rows"]] == ["701", "702"]
        result = original_call(io, stage, provider, method, path, **kwargs)
        if path == "/appliance/discovered/deny":
            raise KeyboardInterrupt()
        return result

    monkeypatch.setattr(StageIO, "call", interrupt_after_deny)
    with pytest.raises(KeyboardInterrupt):
        build_site.run_build(
            ctx.manifest_path, out, dry_run=False, seed_path="none", echo=False,
            source_lab=SOURCE_LAB, stages="mac_assign,ecv_register", api_build_id="active")
    marker = json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]
    assert marker == {"schema_version": 1, "site_instance_id": "site-instance",
                      "rows": [
                          {"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                           "serial": "1111222233334444", "portalObjectId": "portal-ec01"},
                          {"appliance": "ec02", "tag": "SPR1-EC02", "id": "702",
                           "serial": "5555666677778888", "portalObjectId": "portal-ec02"}]}
    report_path = out / "report.json"
    assert not any(call["path"] == "/appliance/discovered/deny"
                   for call in json.loads(report_path.read_text())["calls"])
    if report_state == "missing":
        report_path.unlink()
    else:
        report_path.write_text("{invalid")

    assert builds.fail_interrupted_runs() == 1
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"] == marker
    monkeypatch.setattr(StageIO, "call", original_call)
    monkeypatch.setattr(build_site, "load_stage",
                        lambda name: pytest.fail(f"dispatched {name}"))
    changed_tag = cleanup_row("OTHER-EC01", row_id=701)
    retry_fake = FakeTransport().add(ok([changed_tag]), ok([]))
    monkeypatch.setattr(http_module, "urllib_transport", retry_fake)
    _, retry_out = active_cleanup_record(tmp_path, "retry")
    exit_code, report = build_site.run_build(
        ctx.manifest_path, retry_out, dry_run=False, seed_path="none",
        echo=False, source_lab=SOURCE_LAB, stages="ecv_register")
    assert exit_code == 1
    assert "manual reconciliation" in report["stages"][0]["summary"]
    assert "701" in report["stages"][0]["summary"]
    assert all(call["method"] == "GET" for call in report["calls"])
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"] == marker


def test_pending_cleanup_marker_blocks_registration_with_symlinked_builds_root(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app import builds

    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    record_path, out = active_cleanup_record(tmp_path, "symlink-pending")
    ctx.api_build_id = "symlink-pending"
    record = json.loads(record_path.read_text())
    record["out_dir"] = str(out.relative_to(tmp_path))
    record_path.write_text(json.dumps(record))
    marker = {
        "schema_version": 1,
        "site_instance_id": "site-instance",
        "rows": [{
            "appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
            "serial": "1111222233334444",
        }],
    }
    root = tmp_path / "builds"
    target = tmp_path / "canonical-builds"
    root.rename(target)
    root.symlink_to(target, target_is_directory=True)

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    assert ecv_register._current_cleanup_record(ctx, out) == target / record_path.name
    builds.update_cleanup_marker(
        target / record_path.name, build_id=ctx.api_build_id, code="SPR1", instance_id="site-instance",
        out_dir=out, expected=None, marker=marker)

    io = make_io(tmp_path, FakeTransport().add(
        ok([cleanup_row("SPR1-EC01", row_id="701")]), ok([])))
    with pytest.raises(ValueError, match="R9a cleanup evidence"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)

    assert not io.calls
    assert not any(call["method"] == "POST" for call in io.calls)
    assert json.loads((target / record_path.name).read_text(
        encoding="utf-8"))["pending_cleanup"] == marker

    io = make_io(tmp_path, FakeTransport().add(ok([]), ok([])))
    complete_cleanup_readback(ctx, io)
    record = json.loads((target / record_path.name).read_text(encoding="utf-8"))
    assert "pending_cleanup" not in record
    assert record["verified_cleanup"] == marker


@pytest.mark.parametrize("failure", ["no-record", "persist", "wrong-root"])
def test_cleanup_marker_must_persist_before_deny(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    from app import cleanup_store

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    ctx.mac_assigned_tags.add("SPR1-EC01")
    out = tmp_path / "out"
    if failure in ("persist", "wrong-root"):
        _, out = active_cleanup_record(tmp_path)
    if failure == "persist":
        def fail_persist(*args: Any, **kwargs: Any) -> None:
            raise OSError("disk failure")
        monkeypatch.setattr(cleanup_store, "write", fail_persist)
    elif failure == "wrong-root":
        monkeypatch.setenv("DATA_DIR", str(tmp_path / "other-root"))
    fake = FakeTransport().add(ok(portal_config()),
                               ok([cleanup_row("SPR1-EC01", row_id=701)]))
    io = make_io(tmp_path, fake, out_dir=out)
    result = ecv_register.run(ctx, io)
    assert not result.ok
    assert not any(call["path"] == "/appliance/discovered/deny" for call in io.calls)
    if failure == "wrong-root":
        assert "pending_cleanup" not in json.loads(
            (tmp_path / "builds" / "active.json").read_text())


@pytest.mark.parametrize("failure_at", [1, 4, 5])
def test_marker_persistence_failure_survives_registry_update(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_at: int) -> None:
    from app import builds

    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    ctx.mac_assigned_tags.add("SPR1-EC01")
    record_path, out = active_cleanup_record(tmp_path)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setitem(builds._BUILDS, "active", json.loads(record_path.read_text()))
    scoped_path = scoped_cleanup_record(tmp_path)
    scoped_path.parent.mkdir(parents=True)

    fsync = builds.os.fsync
    calls = 0

    def fail_fsync(fd: int) -> None:
        nonlocal calls
        calls += 1
        if calls == failure_at:
            raise OSError("disk failure")
        fsync(fd)
    monkeypatch.setattr(builds.os, "fsync", fail_fsync)
    fake = FakeTransport().add(ok(portal_config()),
                               ok([cleanup_row("SPR1-EC01", row_id=701)]))
    io = make_io(tmp_path, fake, out_dir=out)
    result = ecv_register.run(ctx, io)
    assert not result.ok
    assert not any(call["path"] == "/appliance/discovered/deny" for call in io.calls)
    assert "pending_cleanup" not in builds._BUILDS["active"]
    builds._update("active", lambda rec: rec.update(status="failed"))
    record = json.loads(record_path.read_text())
    assert "pending_cleanup" not in record
    if failure_at in (1, 4):
        assert not scoped_path.exists()
    else:
        assert json.loads(scoped_path.read_text())["pending_cleanup"]["rows"][0]["id"] == "701"
    assert record["unrelated"] == {"preserve": [1, 2]}


def test_successful_deny_remains_pending_if_row_is_approved(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    ctx.mac_assigned_tags.add("SPR1-EC01")
    record_path, out = active_cleanup_record(tmp_path)
    row = cleanup_row("SPR1-EC01", row_id=701)
    fake = FakeTransport().add(ok(portal_config()), ok([row]), ok(None),
                               ok([]), ok([row]))
    io = make_io(tmp_path, fake, out_dir=out)
    result = ecv_register.run(ctx, io)
    assert not result.ok
    assert "manual reconciliation" in result.summary
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]["rows"][0]["id"] == "701"
    assert [call["path"] for call in io.calls if call["method"] == "POST"] == [
        "/appliance/discovered/deny"]


@pytest.mark.parametrize("evidence", [
    None, {}, {"schema_version": 1, "site_instance_id": "site-instance", "rows": []},
    {"schema_version": 1, "site_instance_id": "other", "rows": [
        {"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
         "serial": "1111222233334444"}]},
    {"schema_version": 1, "site_instance_id": "site-instance", "rows": [
        {"appliance": [], "tag": "SPR1-EC01", "id": "701",
         "serial": "1111222233334444"}]},
])
def test_invalid_pending_cleanup_fails_closed(
        tmp_path: Path, evidence: Any) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    record_path, _ = active_cleanup_record(tmp_path)
    record = json.loads(record_path.read_text())
    record["pending_cleanup"] = evidence
    record_path.write_text(json.dumps(record))
    io = make_io(tmp_path, FakeTransport())
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)
    with pytest.raises(ValueError, match="manual reconciliation"):
        complete_cleanup_readback(ctx, io)
    assert not io.calls
    assert json.loads(record_path.read_text())["pending_cleanup"] == evidence


def test_pending_cleanup_clears_only_after_complete_readback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app import builds

    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    record_path, _ = active_cleanup_record(tmp_path)
    marker = {"schema_version": 1, "site_instance_id": "site-instance",
              "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                        "serial": "1111222233334444"}]}
    record = json.loads(record_path.read_text())
    record["pending_cleanup"] = marker
    record_path.write_text(json.dumps(record))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setitem(builds._BUILDS, "active", dict(record))

    io = make_io(tmp_path, FakeTransport().add(ok([]), ok({"rows": None})))
    with pytest.raises(ValueError, match="manual reconciliation"):
        complete_cleanup_readback(ctx, io)
    assert json.loads(record_path.read_text())["pending_cleanup"] == marker

    disk = json.loads(record_path.read_text())
    disk["unrelated"] = {"new": "disk state"}
    record_path.write_text(json.dumps(disk))
    io = make_io(tmp_path, FakeTransport().add(ok([]), ok([])))
    complete_cleanup_readback(ctx, io)
    disk = json.loads(record_path.read_text())
    assert "pending_cleanup" not in disk
    assert disk["unrelated"] == {"new": "disk state"}
    builds._update("active", lambda rec: rec.update(status="failed"))
    disk = json.loads(record_path.read_text())
    assert "pending_cleanup" not in disk
    assert disk["verified_cleanup"] == marker
    assert disk["unrelated"] == {"new": "disk state"}
    io = make_io(tmp_path, FakeTransport().add(
        ok([cleanup_row("OTHER-EC01", row_id=701)]), ok([])))
    with pytest.raises(ValueError, match="manual reconciliation"):
        complete_cleanup_readback(ctx, io)


@pytest.mark.parametrize(
    ("payload", "should_clear"),
    [
        ({"701": cleanup_row("SPR1-EC01", row_id="702")}, False),
        ({"702": cleanup_row("OTHER-EC01", row_id="702")}, True),
    ],
)
def test_keyed_cleanup_readback_preserves_and_validates_row_ids(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        payload: dict[str, Any], should_clear: bool) -> None:
    set_eve_env(monkeypatch)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    record_path, _ = active_cleanup_record(tmp_path)
    marker = {"schema_version": 1, "site_instance_id": "site-instance",
              "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                        "serial": "1111222233334444"}]}
    record = json.loads(record_path.read_text())
    record["pending_cleanup"] = marker
    record_path.write_text(json.dumps(record))
    io = make_io(tmp_path, FakeTransport().add(ok(payload), ok([])))

    if should_clear:
        complete_cleanup_readback(ctx, io)
        record = json.loads(record_path.read_text())
        assert "pending_cleanup" not in record
        assert record["verified_cleanup"] == marker
        assert [call["method"] for call in io.calls] == ["GET", "GET"]
    else:
        with pytest.raises(ValueError, match="Cannot verify pending"):
            complete_cleanup_readback(ctx, io)
        assert json.loads(record_path.read_text())["pending_cleanup"] == marker
        assert [call["method"] for call in io.calls] == ["GET"]


@pytest.mark.parametrize("failure_at", [1, 2])
def test_cleanup_status_update_fsync_failure_does_not_publish_or_lose_evidence(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_at: int) -> None:
    from app import builds

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    (tmp_path / "builds").mkdir()
    record_path, _ = active_cleanup_record(tmp_path)
    record = json.loads(record_path.read_text())
    marker = {"schema_version": 1, "site_instance_id": "site-instance",
              "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                        "serial": "1111222233334444"}]}
    record["pending_cleanup"] = marker
    record_path.write_text(json.dumps(record))
    monkeypatch.setitem(builds._BUILDS, "active", dict(record))
    fsync = builds.os.fsync
    calls = 0

    def fail_fsync(fd: int) -> None:
        nonlocal calls
        calls += 1
        if calls == failure_at:
            raise OSError("disk failure")
        fsync(fd)

    monkeypatch.setattr(builds.os, "fsync", fail_fsync)
    with pytest.raises(OSError, match="disk failure"):
        builds._update("active", lambda rec: rec.update(status="failed"))
    assert builds._BUILDS["active"]["status"] == "running"
    assert json.loads(record_path.read_text())["pending_cleanup"] == marker


@pytest.mark.parametrize("failure_at", [1, 2])
@pytest.mark.parametrize("status_update", [False, True])
def test_uncertain_cleanup_clear_keeps_evidence_across_retry_and_restart(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        failure_at: int, status_update: bool) -> None:
    from app import builds

    set_eve_env(monkeypatch)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    record_path, _ = active_cleanup_record(tmp_path)
    marker = {"schema_version": 1, "site_instance_id": "site-instance",
              "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                        "serial": "1111222233334444"}]}
    record = json.loads(record_path.read_text())
    record["pending_cleanup"] = marker
    record_path.write_text(json.dumps(record))
    monkeypatch.setitem(builds._BUILDS, "active", dict(record))

    fsync = builds.os.fsync
    calls = 0

    def fail_fsync(fd: int) -> None:
        nonlocal calls
        calls += 1
        if calls == failure_at:
            raise OSError("disk failure")
        fsync(fd)

    monkeypatch.setattr(builds.os, "fsync", fail_fsync)
    io = make_io(tmp_path, FakeTransport().add(ok([]), ok([])))
    with pytest.raises(ValueError, match="Cannot persist R9a cleanup evidence"):
        complete_cleanup_readback(ctx, io)
    assert builds._BUILDS["active"]["pending_cleanup"] == marker
    monkeypatch.setattr(builds.os, "fsync", fsync)
    if status_update:
        builds._update("active", lambda rec: rec.update(status="failed"))
        if failure_at == 2:
            assert "pending_cleanup" not in builds._BUILDS["active"]
            assert builds._BUILDS["active"]["verified_cleanup"] == marker
    monkeypatch.delitem(builds._BUILDS, "active")

    disk = json.loads(record_path.read_text())
    assert marker in (disk.get("pending_cleanup"), disk.get("verified_cleanup"))
    if failure_at == 2:
        assert "pending_cleanup" not in disk
        assert disk["verified_cleanup"] == marker
    io = make_io(tmp_path, FakeTransport().add(
        ok([cleanup_row("OTHER-EC01", row_id=701)]), ok([])))
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert all(call["method"] == "GET" for call in io.calls)


@pytest.mark.parametrize("field,value", [
    ("code", "OTHER"), ("site_instance_id", "other"), ("dry_run", True),
])
def test_other_build_markers_do_not_block(
        tmp_path: Path, field: str, value: Any) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    record_path, _ = active_cleanup_record(tmp_path)
    record = json.loads(record_path.read_text())
    record[field] = value
    record["pending_cleanup"] = None
    record_path.write_text(json.dumps(record))
    io = make_io(tmp_path, FakeTransport())
    ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert not io.calls
    assert json.loads(record_path.read_text())["pending_cleanup"] is None


@pytest.mark.parametrize("history", [
    "other-instance", "other-site", "dry-run", "other-row",
    "successful-deny", "different-call", "unrelated-live-tag",
])
def test_unrelated_cleanup_history_does_not_block(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, history: str) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    out = tmp_path / "builds" / "SPR1-history"
    out.mkdir()
    call = {"stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "702"},
            "ok": False}
    record = {"build_id": "history", "code": "SPR1",
              "site_instance_id": "site-instance", "dry_run": False,
              "out_dir": str(out)}
    if history == "other-instance":
        record["site_instance_id"] = "other"
    elif history == "other-site":
        record["code"] = "OTHER"
    elif history == "dry-run":
        record["dry_run"] = True
    elif history == "other-row":
        call["params"] = {"id": "999"}
    elif history == "successful-deny":
        call["ok"] = True
    else:
        call["stage"] = "orch_group"
    (tmp_path / "builds" / "history.json").write_text(
        json.dumps(record), encoding="utf-8")
    (out / "report.json").write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [call]}), encoding="utf-8")
    fake = FakeTransport().add(ok([cleanup_row("SPR1-EC02", row_id=702)]), ok([]))
    if history == "unrelated-live-tag":
        fake = FakeTransport().add(ok([cleanup_row("OTHER-EC02", row_id=702)]), ok([]))
    io = make_io(tmp_path, fake)
    if history == "other-row":
        with pytest.raises(ValueError, match="999.*manual reconciliation"):
            ecv_register.refuse_unresolved_cleanup(ctx, io)
    else:
        ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert not io.calls


def test_failed_cleanup_in_approved_rows_is_refused(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    out = tmp_path / "builds" / "SPR1-history"
    out.mkdir()
    (tmp_path / "builds" / "history.json").write_text(json.dumps({
        "build_id": "history", "code": "SPR1", "site_instance_id": "site-instance",
        "dry_run": False, "out_dir": str(out)}), encoding="utf-8")
    (out / "report.json").write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "702"},
            "ok": False}]}), encoding="utf-8")
    fake = FakeTransport().add(ok([]), ok([cleanup_row("SPR1-EC02", row_id=702)]))
    with pytest.raises(ValueError, match=r"702.*manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, make_io(tmp_path, fake))


@pytest.mark.parametrize("kind", ["pending_cleanup", "verified_cleanup"])
@pytest.mark.parametrize("row_id", ["701", None])
def test_offline_reconciliation_is_explicit_and_evidence_bound(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        kind: str, row_id: str | None) -> None:
    from app import builds

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    record_path, _ = active_cleanup_record(tmp_path)
    record = json.loads(record_path.read_text())
    record["status"] = "failed"
    record[kind] = {
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": row_id}],
    }
    record_path.write_text(json.dumps(record))
    io = make_io(tmp_path, FakeTransport())
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert not io.calls
    with pytest.raises(ValueError, match="every exact row"):
        ecv_register.reconcile_cleanup(ctx, "active", ids=[], tags=[], operator="test")
    ids, tags = (["701"], []) if row_id else ([], ["SPR1-EC01"])
    ecv_register.reconcile_cleanup(ctx, "active", ids=ids, tags=tags, operator="test")
    assert json.loads(record_path.read_text())[kind] == record[kind]
    ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert not io.calls

    monkeypatch.setitem(builds._BUILDS, "active", dict(record))
    builds._update("active", lambda value: value.update(status="ok"))
    assert json.loads(record_path.read_text())["cleanup_reconciliation"]["operator"] == "test"
    changed = json.loads(record_path.read_text())
    changed[kind]["rows"][0]["tag"] = "CHANGED"
    record_path.write_text(json.dumps(changed))
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert not io.calls


@pytest.mark.parametrize("kind", ["pending_cleanup", "verified_cleanup", "failed_ids"])
@pytest.mark.parametrize("location", ["discovered", "approved"])
@pytest.mark.parametrize("stale", [False, True])
@pytest.mark.parametrize("row_tag", ["OTHER-EC01", "SPR1-EC01"])
def test_acknowledged_exact_id_cannot_be_denied_or_adopted(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        kind: str, location: str, stale: bool, row_tag: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    path, out = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record["status"] = "failed"
    if kind == "failed_ids":
        out.mkdir()
        (out / "report.json").write_text(json.dumps({
            "site": "SPR1", "dry_run": False, "calls": [{
                "stage": "ecv_register", "provider": "orch", "method": "POST",
                "path": "/appliance/discovered/deny", "params": {"id": "701"},
                "ok": False}]}))
    else:
        record[kind] = {
            "schema_version": 1, "site_instance_id": "site-instance",
            "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                      "serial": "1111222233334444"}],
        }
    path.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    reconciled = json.loads(path.read_text())
    if stale:
        ctx.mac_assigned_tags.add("SPR1-EC01")
    retained = cleanup_row(row_tag, row_id=701)
    candidate = cleanup_row("SPR1-EC01", row_id=801)
    discovered = ([candidate] if stale else [])
    if location == "discovered":
        discovered.append(retained)
    approved = [retained] if location == "approved" else []
    fake = FakeTransport().add(ok(portal_config()), ok(discovered), ok(approved))
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert not result.ok and "701" in result.summary and "manual reconciliation" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)
    assert not ssh.calls and not console.opens
    assert json.loads(path.read_text()) == reconciled


def _retain_reconciled_cleanup_id(ctx: BuildContext, tmp_path: Path,
                                  row_id: str = "701") -> None:
    history, out = active_cleanup_record(tmp_path, "history")
    out.mkdir()
    record = json.loads(history.read_text())
    record.update(status="failed", verified_cleanup={
        "schema_version": 1, "kind": "refusal",
        "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": row_id}],
    })
    history.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(
        ctx, "history", ids=[row_id], tags=[], operator="test")


@pytest.mark.parametrize("location", ["discovered", "approved"])
@pytest.mark.parametrize("record_exists", [True, False])
def test_retained_id_conflict_records_new_stale_candidate_refusal(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        location: str, record_exists: bool) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    _retain_reconciled_cleanup_id(ctx, tmp_path)
    path, out = active_cleanup_record(tmp_path)
    ctx.mac_assigned_tags.add("SPR1-EC01")
    conflict = cleanup_row("OTHER-EC01", row_id=701)
    candidate = cleanup_row("SPR1-EC01", row_id=801)
    discovered = [candidate]
    approved = []
    if location == "discovered":
        discovered.insert(0, conflict)
    else:
        approved.append(conflict)
    fake = FakeTransport().add(ok(portal_config()), ok(discovered), ok(approved))
    install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake, out_dir=out)
    if not record_exists:
        path.unlink()

    result = ecv_register.run(ctx, io)

    assert not result.ok and "701" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)
    if record_exists:
        refusal = json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]
        assert refusal == {
            "schema_version": 1, "kind": "refusal",
            "site_instance_id": "site-instance",
            "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "801"}],
        }
    else:
        assert "could not be persisted" in result.summary


def test_retained_id_conflict_with_only_protected_stale_candidate_keeps_record(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    _retain_reconciled_cleanup_id(ctx, tmp_path)
    path, out = active_cleanup_record(tmp_path)
    original = path.read_bytes()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    row = cleanup_row("SPR1-EC01", row_id=701)
    fake = FakeTransport().add(ok(portal_config()), ok([row]), ok([]))
    install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert not result.ok and "701" in result.summary
    assert path.read_bytes() == original
    assert not any(call["method"] == "POST" for call in io.calls)


def test_retained_id_conflict_warm_retry_when_old_id_is_gone(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    _retain_reconciled_cleanup_id(ctx, tmp_path)
    path, out = active_cleanup_record(tmp_path)
    ctx.mac_assigned_tags.add("SPR1-EC01")
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([cleanup_row("OTHER-EC01", row_id=701),
            cleanup_row("SPR1-EC01", row_id=801)]),
        ok([]))
    install_seams(monkeypatch, console=FakeConsole({}))
    first = ecv_register.run(ctx, make_io(tmp_path, fake, out_dir=out))
    assert not first.ok and "701" in first.summary
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]["rows"][0]["id"] == "801"

    record = json.loads(path.read_text())
    record["status"] = "failed"
    path.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(
        ctx, "active", ids=["801"], tags=[], operator="test")
    _, retry_out = active_cleanup_record(tmp_path, "retry")
    ctx.api_build_id = "retry"
    fresh_rows = [dict(row, discoveredTime=10**15) for row in DISCOVERED_ROWS]
    retry_fake = FakeTransport().add(
        ok(portal_config()), ok(fresh_rows), ok([]), *gate_outcomes())
    retry_io = make_io(tmp_path, retry_fake, out_dir=retry_out)

    retry = ecv_register.run(ctx, retry_io)

    assert retry.ok, retry.summary
    assert not any(call["method"] == "POST" for call in retry_io.calls)
    assert not retry_fake.outcomes


@pytest.mark.parametrize("location", ["discovered", "approved"])
@pytest.mark.parametrize("stale", [False, True])
def test_acknowledged_id_allows_different_id_same_tag(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        location: str, stale: bool) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, _ = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record["status"] = "failed"
    record["verified_cleanup"] = {
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"}],
    }
    path.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    if stale:
        ctx.mac_assigned_tags.add("SPR1-EC01")
    discovered = ([dict(row, discoveredTime=10**15) for row in DISCOVERED_ROWS]
                  if location == "discovered" else [])
    approved = DISCOVERED_ROWS if location == "approved" else []
    fake = FakeTransport().add(ok(portal_config()), ok(discovered), ok(approved),
                               *gate_outcomes())
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    assert not fake.outcomes and not ssh.calls and not console.opens
    assert not any(call["method"] == "POST" for call in io.calls)
    assert json.loads(path.read_text())["verified_cleanup"] == record["verified_cleanup"]


@pytest.mark.parametrize("bad_rows", [
    [{"id": None}], [{"id": " 701 "}], [{"id": 9}, {"id": "9"}],
    {"rows": None}, {"rows": [], "data": [{"id": 701}]},
])
def test_retained_id_requires_unambiguous_registration_reads(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_rows: Any) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, _ = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record.update(status="failed", verified_cleanup={
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"}]})
    path.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    fake = FakeTransport().add(ok(portal_config()), ok(bad_rows))
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)
    result = ecv_register.run(ctx, io)
    assert not result.ok and "manual reconciliation" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)
    assert not ssh.calls and not console.opens


def test_acknowledged_retry_reuses_reads_then_preserves_post_deny_readback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    history, _ = active_cleanup_record(tmp_path, "history")
    record = json.loads(history.read_text())
    record.update(status="failed", verified_cleanup={
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"}]})
    history.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(ctx, "history", ids=["701"], tags=[], operator="test")
    current, out = active_cleanup_record(tmp_path, "current")
    ctx.api_build_id = "current"
    fake = FakeTransport().add(
        ok(portal_config()), ok([cleanup_row("SPR1-EC01", row_id=801)]), ok([]),
        ok(None), ok([]), ok([]), ok([]), ok([]),
        ok([dict(row, discoveredTime=1000.0) for row in DISCOVERED_ROWS]),
        ok([]), *gate_outcomes())
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    assert [call["path"] for call in io.calls[:6]] == [
        "/spPortal/config", "/appliance/discovered", "/appliance/approved",
        "/appliance/discovered/deny", "/appliance/discovered", "/appliance/approved"]
    assert json.loads(scoped_cleanup_record(tmp_path, "current").read_text())["verified_cleanup"]["rows"][0]["id"] == "801"
    assert not fake.outcomes


@pytest.mark.parametrize("binding", [
    "completed", "other-running", "unbound", "wrong-id", "wrong-instance",
    "dry-run", "running",
])
@pytest.mark.parametrize("ownership", ["proven", "refused"])
def test_cleanup_evidence_requires_explicit_running_build(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        binding: str, ownership: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    ctx.mac_assigned_tags.add("SPR1-EC01")
    path, out = active_cleanup_record(tmp_path)
    if binding == "completed":
        record = json.loads(path.read_text())
        record["status"] = "ok"
        path.write_text(json.dumps(record))
        other, _ = active_cleanup_record(tmp_path, "other")
        other_record = json.loads(other.read_text())
        other_record["out_dir"] = str(out)
        other.write_text(json.dumps(other_record))
    elif binding in ("wrong-id", "wrong-instance", "dry-run"):
        record = json.loads(path.read_text())
        key, value = {
            "wrong-id": ("build_id", "other"),
            "wrong-instance": ("site_instance_id", "other"),
            "dry-run": ("dry_run", True),
        }[binding]
        record[key] = value
        path.write_text(json.dumps(record))
    elif binding == "other-running":
        _, out = active_cleanup_record(tmp_path, "other")
    elif binding == "unbound":
        ctx.api_build_id = None
    before = {p.name: p.read_bytes() for p in (tmp_path / "builds").glob("*.json")}
    row = cleanup_row("SPR1-EC01", row_id=701,
                      serial="wrong" if ownership == "refused" else None)
    fake = FakeTransport().add(*cleanup_success_outcomes([row], include_deny=True))
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    denies = [call for call in io.calls if call["path"] == "/appliance/discovered/deny"]
    if binding == "running":
        assert result.ok == (ownership == "proven"), result.summary
        assert bool(denies) == (ownership == "proven")
        record = json.loads(scoped_cleanup_record(tmp_path).read_text())
        assert ("verified_cleanup" if ownership == "proven" else "pending_cleanup") in record
    else:
        assert not result.ok and not denies
        assert {p.name: p.read_bytes() for p in (tmp_path / "builds").glob("*.json")} == before


@pytest.mark.parametrize("kind", ["pending_cleanup", "verified_cleanup"])
@pytest.mark.parametrize("mutation", ["changed", "removed"])
@pytest.mark.parametrize("replacement", [False, True])
def test_rereconciliation_retains_old_marker_ids(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        kind: str, mutation: str, replacement: bool) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, _ = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record.update(status="failed", **{kind: {
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"}]}})
    path.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    record = json.loads(path.read_text())
    if mutation == "changed":
        record[kind]["rows"][0]["id"] = "702"
    else:
        del record[kind]
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)
    ids = ["701", "702"] if mutation == "changed" else ["701"]
    ecv_register.reconcile_cleanup(ctx, "active", ids=ids, tags=[], operator="test")
    ecv_register.reconcile_cleanup(ctx, "active", ids=ids, tags=[], operator="test")
    assert ecv_register._retained_cleanup_ids(ctx) == set(ids)

    rows = DISCOVERED_ROWS if replacement else [cleanup_row("OTHER-EC01", row_id=701)]
    fake = FakeTransport().add(ok(portal_config()), ok(rows), ok([]), *gate_outcomes())
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)
    result = ecv_register.run(ctx, io)
    if replacement:
        assert result.ok, result.summary
    else:
        assert not result.ok and "701" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)
    assert not ssh.calls and not console.opens


@pytest.mark.parametrize("damage", ["invalid-json", "unreadable", "invalid-marker"])
def test_scoped_cleanup_damage_is_isolated_from_other_instances_and_mist(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str) -> None:
    from app import main

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    build_path, out = active_cleanup_record(tmp_path)
    marker = {"schema_version": 1, "site_instance_id": "site-instance",
              "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                        "serial": "1111222233334444"}]}
    ecv_register._update_pending_cleanup(ctx, build_path, out, None, marker)
    scoped = scoped_cleanup_record(tmp_path)
    if damage == "invalid-json":
        scoped.write_text("{broken")
    elif damage == "invalid-marker":
        record = json.loads(scoped.read_text())
        record["pending_cleanup"] = None
        scoped.write_text(json.dumps(record))
    else:
        original_read = Path.read_text

        def unreadable(path: Path, *args: Any, **kwargs: Any) -> str:
            if path == scoped:
                raise PermissionError("test")
            return original_read(path, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", unreadable)

    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)
    other_instance = make_ctx()
    other_instance.manifest_path = ctx.manifest_path
    other_instance.site_instance_id = "another-instance"
    ecv_register.refuse_unresolved_cleanup(other_instance, None)
    other_site = make_ctx()
    other_site.code = "OTHER"
    other_site.manifest_path = tmp_path / "sites" / "OTHER.json"
    other_site.site_instance_id = "other-instance"
    ecv_register.refuse_unresolved_cleanup(other_site, None)

    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True, "code_inventory_complete": True,
        "options": {"mist_codes": [], "orchestrator_codes": []}})
    monkeypatch.setattr(main.builds, "instance_provisional_mist_site_ids", lambda code: set())
    assert main._execute_code_admission("SPR1") == (None, [])


@pytest.mark.parametrize("damage", ["unreadable", "missing-instance"])
def test_unattributable_legacy_damage_stops_edgeconnect_without_guessing_site(
        tmp_path: Path, damage: str) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    damaged = tmp_path / "builds" / "e23a8d87d20444c5bfde4bf1cc93467d.json"
    if damage == "unreadable":
        damaged.write_text("{broken")
    else:
        damaged.write_text(json.dumps({
            "build_id": damaged.stem, "code": "SPR1", "dry_run": False,
            "pending_cleanup": {"rows": []}}))
    other = make_ctx()
    other.code = "OTHER"
    other.manifest_path = tmp_path / "sites" / "OTHER.json"
    other.site_instance_id = "other-instance"
    for candidate in (ctx, other):
        with pytest.raises(ValueError, match="no provable site.*attribution"):
            ecv_register.refuse_unresolved_cleanup(candidate, None)


@pytest.mark.parametrize("missing", ["code", "site_instance_id", "both"])
def test_legacy_report_only_failure_with_missing_attribution_blocks(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    from app import main

    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, out = active_cleanup_record(tmp_path, "legacy-report")
    record = json.loads(path.read_text())
    record["status"] = "failed"
    for key in (("code", "site_instance_id") if missing == "both" else (missing,)):
        record.pop(key)
    path.write_text(json.dumps(record))
    out.mkdir()
    (out / "report.json").write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "701"},
            "ok": False}]}))
    with pytest.raises(ValueError, match="manual reconciliation") as error:
        ecv_register.refuse_unresolved_cleanup(ctx, None)
    if missing == "code":
        assert "701" in str(error.value)
        ecv_register.reconcile_cleanup(ctx, "legacy-report", ids=["701"],
                                       tags=[], operator="test")
        ecv_register.refuse_unresolved_cleanup(ctx, None)
        assert ecv_register._retained_cleanup_ids(ctx) == {"701"}
    else:
        assert "no provable site instance attribution" in str(error.value)
    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True, "code_inventory_complete": True,
        "options": {"mist_codes": [], "orchestrator_codes": []}})
    monkeypatch.setattr(main.builds, "instance_provisional_mist_site_ids", lambda code: set())
    assert main._execute_code_admission("SPR1") == (None, [])


@pytest.mark.parametrize("kind", ["code", "report", "instance"])
def test_unrelated_unattributed_legacy_history_does_not_block(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    from app import main

    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, out = active_cleanup_record(tmp_path, "unrelated")
    record = json.loads(path.read_text())
    record["status"] = "failed"
    if kind == "code":
        record["code"] = "OTHER"
        record.pop("site_instance_id")
    elif kind == "instance":
        record["site_instance_id"] = "other-instance"
        record.pop("code")
    else:
        record.pop("code")
        record.pop("site_instance_id")
        out = tmp_path / "builds" / "OTHER-unrelated"
        record["out_dir"] = str(out)
        out.mkdir()
        (out / "report.json").write_text(json.dumps({
            "site": "OTHER", "dry_run": False, "calls": []}))
    path.write_text(json.dumps(record))
    ecv_register.refuse_unresolved_cleanup(ctx, None)
    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True, "code_inventory_complete": True,
        "options": {"mist_codes": [], "orchestrator_codes": []}})
    monkeypatch.setattr(main.builds, "instance_provisional_mist_site_ids", lambda code: set())
    assert main._execute_code_admission("SPR1") == (None, [])


def test_unattributed_unreadable_report_fails_closed(tmp_path: Path) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, _ = active_cleanup_record(tmp_path, "unknown")
    record = json.loads(path.read_text())
    record.pop("code")
    record.pop("site_instance_id")
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="no provable site attribution"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


def test_legacy_history_with_unknown_execution_mode_fails_closed(tmp_path: Path) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, _ = active_cleanup_record(tmp_path, "unknown-mode")
    record = json.loads(path.read_text())
    record.pop("dry_run")
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="no provable execution mode"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


@pytest.mark.parametrize("field,value", [
    ("code", " bad-code "), ("site_instance_id", " "),
])
def test_malformed_legacy_attribution_is_not_proof_of_unrelated_history(
        tmp_path: Path, field: str, value: str) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, _ = active_cleanup_record(tmp_path, "malformed")
    record = json.loads(path.read_text())
    record[field] = value
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="no provable site"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


def test_shared_report_cannot_attribute_legacy_history_to_another_site(
        tmp_path: Path) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, _ = active_cleanup_record(tmp_path, "unattributed")
    record = json.loads(path.read_text())
    record.pop("code")
    record.pop("site_instance_id")
    out = tmp_path / "builds" / "OTHER-shared"
    out.mkdir()
    (out / "report.json").write_text(json.dumps({
        "site": "OTHER", "dry_run": False, "calls": []}))
    record["out_dir"] = str(out)
    path.write_text(json.dumps(record))
    (tmp_path / "builds" / "other.json").write_text(json.dumps({
        "build_id": "other", "code": "OTHER", "site_instance_id": "other-instance",
        "dry_run": False, "status": "failed", "out_dir": str(out)}))
    with pytest.raises(ValueError, match="no provable site attribution"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


def test_unreadable_legacy_build_directory_fails_closed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    original_iterdir = Path.iterdir

    def unreadable(path: Path) -> Any:
        if path == tmp_path / "builds":
            raise PermissionError("test")
        return original_iterdir(path)

    monkeypatch.setattr(Path, "iterdir", unreadable)
    with pytest.raises(ValueError, match="no provable site attribution"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


@pytest.mark.parametrize("damage", ["missing", "corrupt", "missing-directory"])
def test_unreadable_legacy_report_is_not_treated_as_clean(
        tmp_path: Path, damage: str) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, out = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record["status"] = "failed"
    if damage == "missing-directory":
        record.pop("out_dir")
    else:
        out.mkdir()
        if damage == "corrupt":
            (out / "report.json").write_text("{broken")
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)


def test_scoped_evidence_survives_corrupt_build_record_and_reconciliation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    build_path, out = active_cleanup_record(tmp_path)
    marker = {"schema_version": 1, "site_instance_id": "site-instance",
              "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701",
                        "serial": "1111222233334444"}]}
    ecv_register._update_pending_cleanup(ctx, build_path, out, None, marker)
    build_path.write_text("{broken")
    with pytest.raises(ValueError, match="701.*manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)
    other = make_ctx()
    other.code = "OTHER"
    other.manifest_path = tmp_path / "sites" / "OTHER.json"
    other.site_instance_id = "other-instance"
    ecv_register.refuse_unresolved_cleanup(other, None)
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    ecv_register.refuse_unresolved_cleanup(ctx, None)
    assert ecv_register._retained_cleanup_ids(ctx) == {"701"}


@pytest.mark.parametrize("scoped", [False, True])
def test_rereconciliation_retains_marker_and_tag_only_refusal(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scoped: bool) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    build_path, out = active_cleanup_record(tmp_path)
    marker = {"schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
              "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"},
                       {"appliance": "ec02", "tag": "SPR1-EC02", "id": None}]}
    if scoped:
        ecv_register._update_pending_cleanup(ctx, build_path, out, None, marker)
        path = scoped_cleanup_record(tmp_path)
    else:
        path = build_path
        record = json.loads(path.read_text())
        record["pending_cleanup"] = marker
        path.write_text(json.dumps(record))
    build = json.loads(build_path.read_text())
    build["status"] = "failed"
    build_path.write_text(json.dumps(build))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=["SPR1-EC02"], operator="test")
    record = json.loads(path.read_text())
    record.pop("pending_cleanup")
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="manual reconciliation"):
        ecv_register.refuse_unresolved_cleanup(ctx, None)
    for _ in range(2):
        ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=["SPR1-EC02"], operator="test")
    evidence = ecv_register._cleanup_evidence(ctx)[path]
    assert evidence["retained_markers"] == [marker]
    assert ecv_register._retained_cleanup_ids(ctx) == {"701"}
    ecv_register.refuse_unresolved_cleanup(ctx, None)


@pytest.mark.parametrize("failure", ["key-conflict", "missing-id", "http", "approved", "post-deny"])
def test_ambiguous_cleanup_read_blocks_fresh_retry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    from types import SimpleNamespace
    from pipeline import http as http_module
    from pipeline.stages import StageResult

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for key, value in {**PROVIDER_ENV, **EVE_ENV}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({"instance_id": "site-instance"}))
    if failure == "approved":
        history, _ = active_cleanup_record(tmp_path, "history")
        record = json.loads(history.read_text())
        record.update(status="failed", verified_cleanup={
            "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
            "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "700"}]})
        history.write_text(json.dumps(record))
        ecv_register.reconcile_cleanup(ctx, "history", ids=["700"], tags=[], operator="test")
    path, out = active_cleanup_record(tmp_path)
    original_load = build_site.load_stage

    def load_with_assignment(name: str) -> Any:
        if name == "mac_assign":
            def assign(context: BuildContext, _io: StageIO) -> StageResult:
                assert context.api_build_id == "active"
                context.mac_assigned_tags.add("SPR1-EC01")
                if failure == "key-conflict":
                    context.mac_assigned_tags.add("SPR1-EC02")
                return StageResult(name, True, [], "assigned")
            return SimpleNamespace(run=assign)
        return original_load(name)

    row = cleanup_row("SPR1-EC01", row_id=701)
    responses = {
        "key-conflict": [ok({"702": row})],
        "missing-id": [ok([{"applianceInfo": {"site": "OTHER"}}])],
        "http": [http_error(500)],
        "approved": [ok([row]), ok({"rows": None})],
        "post-deny": [ok([row]), ok(None), ok({"rows": None})],
    }
    fake = FakeTransport().add(ok(portal_config()), *responses[failure])
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    monkeypatch.setattr(build_site, "load_stage", load_with_assignment)
    code, report = build_site.run_build(
        ctx.manifest_path, out, dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB, stages="mac_assign,ecv_register", api_build_id="active")
    assert code == 1
    marker = json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]
    denies = [call for call in report["calls"] if call["path"] == "/appliance/discovered/deny"]
    if failure == "post-deny":
        assert len(denies) == 1 and marker["rows"][0]["id"] == "701"
        assert "kind" not in marker
    else:
        assert not denies
        assert marker["kind"] == "refusal"
        expected = [{"appliance": "ec01", "tag": "SPR1-EC01", "id": None}]
        if failure == "key-conflict":
            expected.append({"appliance": "ec02", "tag": "SPR1-EC02", "id": None})
        assert marker["rows"] == expected

    retry_fake = FakeTransport()
    monkeypatch.setattr(http_module, "urllib_transport", retry_fake)
    monkeypatch.setattr(build_site, "load_stage",
                        lambda name: pytest.fail(f"dispatched {name}"))
    _, retry_out = active_cleanup_record(tmp_path, "retry")
    code, retry = build_site.run_build(
        ctx.manifest_path, retry_out, dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB, stages="ecv_register", api_build_id="retry",
        before_dispatch=lambda: pytest.fail("dispatch was invoked"))
    assert code == 1 and "manual reconciliation" in retry["stages"][0]["summary"]
    assert not retry["calls"] and not retry_fake.seen
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"] == marker


@pytest.mark.parametrize("phase", ["poll", "gate"])
def test_retained_id_reappearance_on_later_registration_read(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    path, _ = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record.update(status="failed", verified_cleanup={
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": "701"}]})
    path.write_text(json.dumps(record))
    ecv_register.reconcile_cleanup(ctx, "active", ids=["701"], tags=[], operator="test")
    retained = cleanup_row("OTHER-EC01", row_id=701)
    if phase == "poll":
        outcomes = (ok(portal_config()), ok([]), ok([]), ok([]), ok([]),
                    ok([retained]))
    else:
        outcomes = (ok(portal_config()), ok(DISCOVERED_ROWS), ok([]),
                    ok([]), ok(gate_world()["staged"]), ok([retained]))
    fake = FakeTransport().add(*outcomes)
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake)
    result = ecv_register.run(ctx, io)
    assert not result.ok and "701" in result.summary and "manual reconciliation" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)


def test_offline_reconciliation_cli_requires_every_recorded_identifier(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    import sys
    from pipeline import reconcile_cleanup as cli

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path, include_record=False)
    instance_dir = tmp_path / "sites" / ".instances"
    instance_dir.mkdir()
    (instance_dir / "SPR1.json").write_text(json.dumps({"instance_id": "site-instance"}))
    path, out = active_cleanup_record(tmp_path)
    record = json.loads(path.read_text())
    record["status"] = "failed"
    record["pending_cleanup"] = {
        "schema_version": 1, "kind": "refusal", "site_instance_id": "site-instance",
        "rows": [{"appliance": "ec01", "tag": "SPR1-EC01", "id": None}],
    }
    path.write_text(json.dumps(record))
    out.mkdir()
    (out / "report.json").write_text(json.dumps({
        "site": "SPR1", "dry_run": False, "calls": [{
            "stage": "ecv_register", "provider": "orch", "method": "POST",
            "path": "/appliance/discovered/deny", "params": {"id": "702"},
            "ok": False}]}))
    monkeypatch.setattr(sys, "argv", ["reconcile_cleanup", "SPR1", "active"])
    cli.main()
    assert "702" in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", [
        "reconcile_cleanup", "SPR1", "active", "--attest", "--operator", "test",
        "--tag", "SPR1-EC01"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 1
    assert "cleanup_reconciliation" not in json.loads(path.read_text())
    monkeypatch.setattr(sys, "argv", [
        "reconcile_cleanup", "SPR1", "active", "--attest", "--operator", "test",
        "--tag", "SPR1-EC01", "--id", "702"])
    cli.main()
    io = make_io(tmp_path, FakeTransport())
    ecv_register.refuse_unresolved_cleanup(ctx, io)
    assert not io.calls


@pytest.mark.parametrize("case", [
    "wrong-id", "wrong-directory", "shared-directory", "outside",
    "parent-traversal", "artifact-symlink", "nested-symlink", "directory-symlink",
])
def test_cleanup_identity_rejects_foreign_or_symlinked_artifacts(
        tmp_path: Path, case: str) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    builds = tmp_path / "builds"
    path = builds / "build-1.json"
    record = json.loads(path.read_text())
    out = Path(record["out_dir"])
    artifact = out / "ecv-register-execute.json"
    if case == "wrong-id":
        record["build_id"] = "other"
    elif case == "wrong-directory":
        record["out_dir"] = str(builds / "SPR1-20260101T000001Z-build-1")
    elif case == "shared-directory":
        (builds / "other.json").write_text(json.dumps({"out_dir": str(out)}))
    elif case == "outside":
        record["artifacts"] = [str(tmp_path / "ecv-register-execute.json")]
    elif case == "parent-traversal":
        record["artifacts"] = ["../foreign/ecv-register-execute.json"]
    elif case == "artifact-symlink":
        target = tmp_path / "identity.json"
        target.write_text(artifact.read_text())
        artifact.unlink()
        artifact.symlink_to(target)
    elif case == "nested-symlink":
        target = tmp_path / "foreign"
        target.mkdir()
        (target / artifact.name).write_text(artifact.read_text())
        (out / "nested").symlink_to(target, target_is_directory=True)
        record["artifacts"] = ["nested/ecv-register-execute.json"]
    else:
        target = tmp_path / "foreign-build"
        out.rename(target)
        out.symlink_to(target, target_is_directory=True)
    path.write_text(json.dumps(record))
    identity, _ = ecv_register._cleanup_build_identity(ctx, "site-instance", "ec01")
    assert identity is None


@pytest.mark.parametrize("form", ["bare", "absolute", "writer-relative"])
def test_cleanup_identity_accepts_writer_artifact_forms(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, form: str) -> None:
    monkeypatch.chdir(tmp_path)
    ctx = make_ctx()
    Path("data").mkdir()
    cleanup_build(ctx, Path("data"))
    path = Path("data/builds/build-1.json")
    record = json.loads(path.read_text())
    artifact = Path(record["out_dir"]) / "ecv-register-execute.json"
    record["artifacts"] = [
        {"bare": artifact.name, "absolute": str(artifact.resolve()),
         "writer-relative": str(artifact)}[form]]
    path.write_text(json.dumps(record))
    identity, error = ecv_register._cleanup_build_identity(ctx, "site-instance", "ec01")
    assert not error and identity["serial"] == "1111222233334444"


def test_cleanup_identity_accepts_unsuffixed_writer_directory(tmp_path: Path) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    record_path = tmp_path / "builds" / "build-1.json"
    record = json.loads(record_path.read_text())
    old = Path(record["out_dir"])
    new = old.parent / "SPR1-20260101T000000Z"
    old.rename(new)
    record["out_dir"] = str(new)
    record_path.write_text(json.dumps(record))
    identity, error = ecv_register._cleanup_build_identity(ctx, "site-instance", "ec01")
    assert not error and identity["serial"] == "1111222233334444"


@pytest.mark.parametrize("code", [None, "OTHER", "", 123, "SPR1"])
def test_cleanup_identity_requires_artifact_site_code(
        tmp_path: Path, code: Any) -> None:
    ctx = make_ctx()
    cleanup_build(ctx, tmp_path)
    artifact = (tmp_path / "builds" / "SPR1-20260101T000000Z-build-1"
                / "ecv-register-execute.json")
    payload = json.loads(artifact.read_text())
    if code is None:
        payload.pop("code")
    else:
        payload["code"] = code
    artifact.write_text(json.dumps(payload))

    identity, error = ecv_register._cleanup_build_identity(ctx, "site-instance", "ec01")

    if code == "SPR1":
        assert not error and identity["serial"] == "1111222233334444"
    else:
        assert identity is None and "site code" in error


@pytest.mark.parametrize("code", [None, "OTHER"])
def test_wrong_or_missing_artifact_site_refuses_cleanup(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str | None) -> None:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    set_eve_env(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    cleanup_build(ctx, tmp_path)
    _, out = active_cleanup_record(tmp_path)
    artifact = (tmp_path / "builds" / "SPR1-20260101T000000Z-build-1"
                / "ecv-register-execute.json")
    payload = json.loads(artifact.read_text())
    if code is None:
        payload.pop("code")
    else:
        payload["code"] = code
    artifact.write_text(json.dumps(payload))
    fake = FakeTransport().add(
        ok(portal_config()), ok([cleanup_row("SPR1-EC01", row_id=701)]))
    ssh, console = install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake, out_dir=out)

    result = ecv_register.run(ctx, io)

    assert not result.ok and "site code" in result.summary
    assert not any(call["method"] == "POST" for call in io.calls)
    assert not ssh.calls and not console.opens
    assert json.loads(scoped_cleanup_record(tmp_path).read_text())["pending_cleanup"]["kind"] == "refusal"


def test_first_build_without_preassignment_rows_needs_no_ownership_record(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    fake = FakeTransport().add(*cleanup_success_outcomes(
        [], include_deny=False))
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    assert not any(call["method"] == "POST"
                   and call["path"] == "/appliance/discovered/deny"
                   for call in io.calls)


def test_fresh_or_other_site_rows_are_skipped_without_identity_proof(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1000.0)
    ctx = make_ctx()
    ctx.mac_assigned_tags.add("SPR1-EC01")
    rows = [
        cleanup_row("SPR1-EC01", row_id=701, discovered_time=1000.0),
        cleanup_row("OTHER-EC01", row_id=702, discovered_time=999.0),
    ]
    fake = FakeTransport().add(*cleanup_success_outcomes(
        rows, include_deny=False))
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    assert not any(call["method"] == "POST"
                   and call["path"] == "/appliance/discovered/deny"
                   for call in io.calls)


def test_warm_rerun_with_no_assigned_tags_never_denies(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),               # discovery pre-check (no R9a read)
        ok([]),               # approved pre-check
        ok([]),               # appliance tree
        ok([]),               # denied pre-check
        ok(DISCOVERED_ROWS),  # poll
        ok([]),               # approved poll
        *gate_outcomes(),
    )
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    io = make_io(tmp_path, fake)

    result = ecv_register.run(ctx, io)

    assert result.ok, result.summary
    assert not any(call["method"] == "POST"
                   and call["path"] == "/appliance/discovered/deny"
                   for call in io.calls)


# -------------------------------------------------- idempotency flavors
def test_console_already_authenticated_never_resends_credentials(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-08 live evidence, run ORO1-20261208T153938Z] A console
    whose guest tty carries an EARLIER session's login answers the
    connect nudge with the operator prompt '> ' instead of 'login:'.
    That is state, not a guess: the stage adopts the shell, escalates
    with 'enable', and NEVER sends admin/admin — a re-attached console is not a credential
    puzzle (the old code died here demanding a login prompt)."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    scripts = {}
    for appliance, tag in (("ec01", "SPR1-EC01"),
                            ("ec02", "SPR1-EC02")):
        node = f"Spring-Taylor-{appliance}"
        # nudge -> operator prompt -> pre-check show carries the tag
        # (STALE: no orch row) -> clear -> re-register -> verify
        scripts[NODE_PORTS[f"Spring-Taylor-ecv{appliance[-2:]}"]] = [
            f"{node} > ",            # adopted at operator level
            f"{node} # ",            # enable -> privileged
            show_block(tag, prompt=f"{node} # "),
            "(config)#",
            "no system registration\n(config)#",
            registration_echo(appliance, tag),
            f"{node} # ",            # exit configure mode
            "Configuration saved\n" + f"{node} # ",
            show_block(tag, prompt=f"{node} # "),
        ]
        fake = FakeTransport().add(ok(portal_config()), ok([]), ok([]), ok([]),
                               ok([]),               # denied pre-check (R9b)
                               ok(DISCOVERED_ROWS),  # poll — discovered
                               ok([]),               # poll — approved
                               *gate_outcomes())     # convergence gate
    console = FakeConsole(scripts)
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    entry = detail["appliances"][0]
    assert entry["already_registered"] is False
    assert entry["stale_console_registration"] is True
    assert entry["registered"] is True
    # the adoption sent the nudge + the pre-check show ONLY — the
    # factory credential was never typed on an already-open session
    for session, tag in zip(console.sessions, ("SPR1-EC01", "SPR1-EC02")):
        assert session.sent == [
            "", "enable",
            "show system registration",
            "configure terminal",
            "no system registration",
            f'system registration {PORTAL_KEY} "{PORTAL_ACCOUNT}" '
            f"{PORTAL_GROUP} {tag}",
            "exit",
            "write memory",
            "show system registration",
        ]
        assert "admin" not in session.sent


def test_idempotent_discovery_precheck_zero_console_writes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC3 flavor 1: the pre-check discovery read already carries both
    tags -> ZERO console writes (no ps, no telnet, no registration), a
    discovery fast-path entry per appliance, zero polls."""
    set_eve_env(monkeypatch)
    fake = FakeTransport().add(ok(portal_config()), ok(DISCOVERED_ROWS),
                               ok([]),               # approved pre-check
                               *gate_outcomes())     # convergence gate
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert ssh.calls == [] and console.opens == []   # ZERO console work
    # config + discovered pre-check + approved pre-check (2026-12-08) +
    # the convergence gate's five reads (first-iteration fast path)
    assert len(io.calls) == 8
    detail = execute_detail(tmp_path)
    assert detail["discovery"]["polls"] == 0
    # the gate passed on iteration 1 with ZERO writes (re-run doctrine)
    gate = detail["preconfig_convergence"]
    assert gate["fast_path"] is True and gate["iterations"] == 1
    assert [entry["nePk"] for entry in gate["appliances"]] == \
        ["19.NE", "20.NE"]
    assert gate["appliances"][0]["readback"] == {
        "hostName": "Spring-Taylor-EC01", "site": "SPR1",
        "ip": "10.10.10.11", "softwareVersion": None,
        "regionName": "NorthAmerica",
        # [Card t_61afb1c0] the recorded ownership identity lives in the
        # readback it came from, so the evidence is self-describing.
        "portalObjectId": "portal-19",
        "serial": "001BBC463300",
    }
    for entry in detail["appliances"]:
        assert entry["already_registered"] is True
        assert entry["registered"] is True
        assert entry["tag_matches"] is True
        assert entry["console_port"] is None
        assert entry["poll_attempts"] == 0
        assert entry["serial"] in ("1111222233334444",
                                    "5555666677778888")
    assert ("registration verified from orch state (site tag present; "
            "zero console reads): ec01, ec02") \
        in result.summary
    assert "every tag already in discovery (zero polls)" in result.summary
    no_secrets_anywhere(result.summary, json.dumps(io.calls),
                        json.dumps(detail))


def test_enrolled_combined_mac_assign_verifies_identity_then_register_skips_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The post-join boundary holds across both stages in sequence: tree
    enrollment requires read-only identity probes before MAC assignment's
    fast path; registration then verifies tags without another console."""
    set_eve_env(monkeypatch)
    tree = gate_world()["tree"]
    mac_fake = FakeTransport().add(ok(tree), ok(DISCOVERED_ROWS), ok([]))
    console = FakeConsole({
        NODE_PORTS["Spring-Taylor-ecv01"]: ["Spring-Taylor-EC01 # "],
        NODE_PORTS["Spring-Taylor-ecv02"]: ["Spring-Taylor-EC02 # "],
    })
    ssh, console = install_seams(monkeypatch, console=console)
    mac_result = mac_assign.run(make_ctx(), make_io(tmp_path, mac_fake))

    register_fake = FakeTransport().add(
        ok(portal_config()), ok(DISCOVERED_ROWS), ok([]), *gate_outcomes())
    register_result = ecv_register.run(
        make_ctx(), make_io(tmp_path, register_fake))

    assert mac_result.ok, mac_result.summary
    assert register_result.ok, register_result.summary
    assert len(ssh.calls) == 1
    assert len(console.opens) == 2
    assert all(session.sent == [""] for session in console.sessions)
    assert "fast path — enrolled" in mac_result.summary
    assert "registration verified from orch state" in register_result.summary


def test_idempotent_approved_reconciliation_zero_console_writes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-08 live calibration, runs 80d355bf/3592cb95] An
    appliance APPROVED on an earlier run NEVER returns to the
    discovered list (it graduated past discovery) — the pre-check
    reconciles via GET /appliance/approved: tags found there are
    satisfied with ZERO console writes and ZERO polls instead of
    burning the whole discovery budget waiting for a row that cannot
    exist.

    Post-join doctrine: the approved site tag is the registration record;
    no liveness outcome can authorize a console touch on an enrolled box.
    """
    set_eve_env(monkeypatch)
    approved = [   # live shape: applianceInfo.site carries the tag,
        {"id": 32, "approved": True,   # NO hostname on a discovery-era row
         "applianceInfo": {"site": "SPR1-EC01",
                           "serial": "1111222233334444"}},
        {"id": 33, "approved": True,
         "applianceInfo": {"site": "SPR1-EC02",
                           "serial": "5555666677778888"}},
    ]
    fake = FakeTransport().add(
        ok(portal_config()),  # 1 R1 portal config
        ok([]),               # 2 discovery pre-check
        ok(approved),         # 3 approved pre-check (2026-12-08)
        *gate_outcomes(ne_pks=("36.NE", "37.NE")),  # convergence gate
    )
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    assert ssh.calls == [] and console.opens == []   # ZERO console work
    # config + discovered + approved + the convergence gate's five reads
    assert len(io.calls) == 8
    assert [call["path"] for call in io.calls] == [
        "/spPortal/config",
        "/appliance/discovered",
        "/appliance/approved",
        "/appliance/discovered",
        "/gms/appliance/preconfiguration",
        "/appliance/approved",
        "/appliance",
        "/regions/appliances",
    ]
    detail = execute_detail(tmp_path)
    assert detail["discovery"]["polls"] == 0
    for entry in detail["appliances"]:
        assert entry["registered"] is True
        assert entry["tag_matches"] is True
        assert entry["console_port"] is None
        assert entry["poll_attempts"] == 0
        assert "registration verified from orch state" in entry["skip_reason"]
        assert "live_probe_ne_pk" not in entry
        assert "ghost_row_replaced" not in entry
    no_secrets_anywhere(result.summary, json.dumps(io.calls),
                        json.dumps(detail))


def test_poll_matches_box_approved_before_the_poll_started(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-11, ORO1 build 66cfa922 — the FALSE NEGATIVE this
    fix exists for] ec01 was registered, auto-applied and APPROVED out
    of ``/appliance/discovered`` BEFORE the poll began (its preconfig
    apply started 19:16:26; the poll ran 19:18:28-19:28:28 and never
    saw the tag again), so a discovery-only poll reported "never
    discovered" for a box that was already approved.

    Here the pre-check sees BOTH lists empty (the boxes still need the
    console registration), and the FIRST poll iteration finds the tags
    ONLY in the approved list — the discovered read is scripted empty,
    so nothing there can ever match.  The poll passes on iteration 1
    and the box goes straight to the preconfig convergence gate."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    world = gate_world()
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),                      # discovery pre-check — empty
        ok([]),                      # approved pre-check — empty
        ok([]),                      # appliance tree — cold
        ok([]),                      # denied pre-check (R9b)
        ok([]),                      # poll 1 — discovered: EMPTY
        ok(world["approved"]),       # poll 1 — approved: both tags
        *gate_outcomes(),            # convergence gate (fast path)
    )
    console = FakeConsole(happy_console_scripts())
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    # the poll read BOTH lists, in order, on its one iteration
    paths = [call["url"][len(ORCH_BASE):] for call in fake.seen]
    assert paths == [
        "/spPortal/config",
        "/appliance/discovered", "/appliance/approved",   # pre-check
        "/appliance",                                    # cold gate
        "/appliance/denied",                              # R9b
        "/appliance/discovered", "/appliance/approved",   # poll 1
        # the convergence gate (first-iteration fast path)
        "/appliance/discovered",
        "/gms/appliance/preconfiguration",
        "/appliance/approved",
        "/appliance",
        "/regions/appliances",
    ]
    detail = execute_detail(tmp_path)
    assert detail["discovery"]["polls"] == 1
    # both matches came from the APPROVED list — zero discovered matches
    assert detail["discovery"]["matched_list"] == {
        "ec01": "approved", "ec02": "approved",
    }
    for entry, approved_id in zip(detail["appliances"], (71, 72)):
        assert entry["matched_list"] == "approved"
        assert entry["poll_attempts"] == 1
        assert "discovery_id" not in entry      # never seen in discovered
        assert entry["approved_id"] == approved_id
    # matched on iteration 1: no poll wait at all
    assert 15.0 not in sleeps
    gate = detail["preconfig_convergence"]
    assert gate["fast_path"] is True
    no_secrets_anywhere(result.summary, json.dumps(io.calls),
                        json.dumps(detail))


def test_poll_iteration_reads_both_lists_and_can_match_either(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-11, both-lists poll] EVERY iteration reads
    ``/appliance/discovered`` AND ``/appliance/approved``: iteration 1
    sees neither tag (one paced 15 s wait), iteration 2 finds ec01 in
    DISCOVERED and ec02 in APPROVED — one iteration, two lists, both
    resolved (the half-and-half case the old discovery-only poll could
    never close)."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    world = gate_world()
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]), ok([]), ok([]), ok([]),      # pre-checks + cold tree
        ok([]), ok([]),                      # poll 1: neither list
        ok([DISCOVERED_ROWS[0]]),            # poll 2 — discovered: ec01
        ok([world["approved"][1]]),          # poll 2 — approved: ec02
        *gate_outcomes(),                    # convergence gate
    )
    console = FakeConsole(happy_console_scripts())
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    paths = [call["url"][len(ORCH_BASE):] for call in fake.seen]
    # two poll iterations, each reading BOTH lists
    assert paths == [
        "/spPortal/config",
        "/appliance/discovered", "/appliance/approved",
        "/appliance",
        "/appliance/denied",
        "/appliance/discovered", "/appliance/approved",   # poll 1
        "/appliance/discovered", "/appliance/approved",   # poll 2
        "/appliance/discovered",
        "/gms/appliance/preconfiguration",
        "/appliance/approved",
        "/appliance",
        "/regions/appliances",
    ]
    detail = execute_detail(tmp_path)
    assert detail["discovery"]["polls"] == 2
    assert detail["discovery"]["matched_list"] == {
        "ec01": "discovered", "ec02": "approved",
    }
    entry01, entry02 = detail["appliances"]
    assert entry01["discovery_id"] == 91 and entry01["matched_list"] \
        == "discovered"
    assert "discovery_id" not in entry02
    assert entry02["approved_id"] == 72 and entry02["matched_list"] \
        == "approved"
    assert [entry["poll_attempts"] for entry in detail["appliances"]] \
        == [2, 2]
    # ONE 15 s wait between the two iterations (nothing else sleeps it)
    assert sleeps.count(15.0) == 1
    no_secrets_anywhere(result.summary, json.dumps(io.calls),
                        json.dumps(detail))


def test_approved_tag_never_falls_through_to_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Post-join invariant supersedes the old ghost-row console recovery:
    an approved site tag is orch registration state and never authorizes
    SSH port discovery or a console open."""
    set_eve_env(monkeypatch)
    approved = [
        {"id": 32, "approved": True,
         "applianceInfo": {"site": "SPR1-EC01",
                           "serial": "1111222233334444"}},
        {"id": 33, "approved": True,
         "applianceInfo": {"site": "SPR1-EC02",
                           "serial": "5555666677778888"}},
    ]
    fake = FakeTransport().add(
        ok(portal_config()), ok([]), ok(approved), *gate_outcomes(),
    )
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert ssh.calls == [] and console.opens == []
    assert not any("/appliance/rest" in call["path"] for call in io.calls)
    detail = execute_detail(tmp_path)
    assert all("zero console reads" in entry["skip_reason"]
               for entry in detail["appliances"])


def test_stale_console_tag_no_orch_row_clears_and_reregisters(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[ALP1 fc9e9697, 2026-12-10] AC3 flavor 2 REVERSED: a console
    carrying the expected tag while NO Orchestrator row does is a
    STALE registration (the row was deleted underneath — live evidence:
    35.NE/Alpharetta-Taylor-EC01, re-phones-home tagless).  The clear
    path runs — `no system registration` + re-set — and the poll then
    converges on poll 2.  Skipping (the old behavior) burns the whole
    discovery budget waiting for a tag that can never appear."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),               # discovery pre-check: nothing yet
        ok([]),               # approved pre-check (2026-12-08)
        ok([]),               # appliance tree: cold
        ok([]),               # denied pre-check (R9b, 2026-12-10)
        ok([]),               # poll 1 — discovered
        ok([]),               # poll 1 — approved (both-lists)
        ok(DISCOVERED_ROWS),  # poll 2 — discovered -> both tags
        ok([]),               # poll 2 — approved
        *gate_outcomes(),     # convergence gate
    )
    console = FakeConsole({
        NODE_PORTS["Spring-Taylor-ecv01"]:
            stale_tag_script("ec01", "SPR1-EC01"),
        NODE_PORTS["Spring-Taylor-ecv02"]:
            stale_tag_script("ec02", "SPR1-EC02"),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    ec01, ec02 = console.sessions
    for session, tag in ((ec01, "SPR1-EC01"), (ec02, "SPR1-EC02")):
        # login -> pre-check show -> STALE clear path -> re-register
        assert session.sent == [
            "", "admin", "admin", "enable",
            "show system registration",
            "configure terminal",
            "no system registration",
            f'system registration {PORTAL_KEY} "{PORTAL_ACCOUNT}" '
            f"{PORTAL_GROUP} {tag}",
            "exit",
            "write memory",
            "show system registration",
        ]
    detail = execute_detail(tmp_path)
    for entry in detail["appliances"]:
        assert entry["already_registered"] is False
        assert entry["stale_console_registration"] is True
        assert entry["registered"] is True
        assert entry["tag_matches"] is True
        assert entry["cleared_previous_tag"] == entry["tag"]
    assert detail["discovery"]["polls"] == 2
    telnet_records = [c for c in io.calls if c["method"] == "TELNET"]
    assert [r["status"] for r in telnet_records] == \
        ["registered", "registered"]
    no_secrets_anywhere(result.summary, json.dumps(io.calls),
                        json.dumps(detail))


# --------------------------------------------- denied-row unlock (R9b)
def test_denied_rows_for_our_tags_are_unlocked_before_the_poll(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[live 2026-12-10, runs 2dd9a7b2/76a3b4d8] deleting site appliances
    in the orch UI moves still-phoning-home boxes to /appliance/denied,
    and a denied serial NEVER re-enters discovery.  The stage unlocks OUR
    rows (POST /appliance/rediscoverAppliance?id=<denied row id>, query
    param — live-calibrated) before the poll; an unrelated denied row is
    never touched."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    denied_rows = [
        # unrelated deny (another operator's) — recorded, never unlocked
        {"id": 8, "applianceInfo": {"site": "Unassigned",
                                    "serial": "00-1B-BC-1F-46-D3",
                                    "hostname": "ECV-USJJ2"}},
        # ours: the ORO1-style post-deletion wall, Spring tags here
        {"id": 41, "applianceInfo": {"site": "SPR1-EC01",
                                     "serial": "001BBC463332",
                                     "hostname": "silverpeak-866609"}},
        {"id": 44, "applianceInfo": {"site": "SPR1-EC02",
                                     "serial": "001BBC463334",
                                     "hostname": "silverpeak-409a34"}},
    ]
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),               # discovery pre-check
        ok([]),               # approved pre-check
            ok([]),               # appliance tree: cold
        ok(denied_rows),      # denied pre-check (R9b)
        ok(None),             # POST rediscoverAppliance?id=41 (ec01)
        ok(None),             # POST rediscoverAppliance?id=44 (ec02)
        ok([]),               # poll 1 — discovered
        ok([]),               # poll 1 — approved (both-lists)
        ok(DISCOVERED_ROWS),  # poll 2 — discovered -> both tags
        ok([]),               # poll 2 — approved
        *gate_outcomes(),     # convergence gate
    )
    console = FakeConsole(happy_console_scripts())
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    rediscover = [c for c in fake.seen
                  if c["method"] == "POST" and "rediscoverAppliance" in c["url"]]
    assert sorted(c["url"].rsplit("id=", 1)[1] for c in rediscover) \
        == ["41", "44"]  # OUR rows only — the unrelated id 8 is untouched
    detail = execute_detail(tmp_path)
    assert detail["denied_cleared"] == {"ec01": 41, "ec02": 44}
    assert "cleared denied row(s) blocking rediscovery" in result.summary
    assert "ec01 (row 41)" in result.summary and "ec02 (row 44)" \
        in result.summary
    no_secrets_anywhere(result.summary, json.dumps(io.calls),
                        json.dumps(detail))


def test_denied_row_without_id_refuses_loudly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A denied row carrying OUR tag but no id cannot be unlocked — the
    stage refuses loudly instead of guessing an operand."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),
        ok([]),
        ok([]),
        ok([{"applianceInfo": {"site": "SPR1-EC01",
                               "serial": "001BBC463332",
                               "hostname": "silverpeak-866609"}}]),
    )
    install_seams(monkeypatch, console=FakeConsole({}))
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert "carries no id" in result.summary
    assert "rediscoverAppliance" not in json.dumps(io.calls)


# --------------------------------------------- poll failure semantics
def test_zero_serial_row_never_satisfies_the_poll(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC4: a discovered row with serial 000000000000 is SEEN but never
    treated as success; budget expiry fails LOUDLY listing the observed
    non-secret fields."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "DISCOVERY_POLL_BUDGET_S", 0.0)
    zero_rows = [
        {"id": 91, "applianceInfo": {"site": "SPR1-EC01",
                                      "serial": "000000000000",
                                      "hostname": "Spring-Taylor-EC01"}},
    ]
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),        # discovery pre-check
        ok([]),        # approved pre-check (2026-12-08)
            ok([]),        # appliance tree: cold
        ok([]),        # denied pre-check (R9b, 2026-12-10)
        ok(zero_rows), # poll 1 — discovered: zero-serial rows never satisfy
        ok([]),        # poll 1 — approved (both-lists)
        ok([]),        # poll 1 — appliance tree (corroboration read: no proof)
    )
    console = FakeConsole(happy_console_scripts())
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "discovery poll expired without every tag" in result.summary
    assert "zero-serial: seen but never usable" in result.summary
    assert "'000000000000'" in result.summary     # observed, non-secret
    assert "CALIBRATION" not in result.summary    # no hostname-only row
    assert not (tmp_path / "out" / "ecv-register-execute.json").exists()
    assert (tmp_path / "out" / "ecv-register-plan.json").exists()
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


def test_calibration_stop_hostname_row_with_different_site(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC5: a discovered row whose hostname matches but whose
    applianceInfo.site differs from the derived tag is a CALIBRATION
    STOP — reported with its observed fields, never matched, never
    approved."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "DISCOVERY_POLL_BUDGET_S", 0.0)
    off_rows = [
        {"id": 91, "applianceInfo": {"site": "SPRING1-WEIRD",
                                      "serial": "1111222233334444",
                                      "hostname": "Spring-Taylor-EC01"}},
    ]
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),        # discovery pre-check
        ok([]),        # approved pre-check (2026-12-08)
        ok([]),        # appliance tree: cold
        ok([]),        # denied pre-check (R9b, 2026-12-10)
        ok(off_rows),  # poll 1 — discovered: hostname/site mismatch
        ok([]),        # poll 1 — approved (both-lists)
    )
    console = FakeConsole(happy_console_scripts())
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert "CALIBRATION STOP" in result.summary
    assert "'SPRING1-WEIRD'" in result.summary
    assert "do NOT approve" in result.summary
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


# ------------------------------------------------------- wrong-tag path
def test_wrong_console_tag_clears_then_resets(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC6: the console shows a DIFFERENT tag -> the documented clear
    path (`no system registration`) precedes the re-set; the observed
    old tag is recorded (non-secret), empty trailing tokens never sent
    as \"\"."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),               # discovery pre-check
        ok([]),               # approved pre-check (2026-12-08)
        ok([]),               # appliance tree: cold
        ok([]),               # denied pre-check (R9b, 2026-12-10)
        ok([]),               # poll 1 — discovered
        ok([]),               # poll 1 — approved (both-lists)
        ok(DISCOVERED_ROWS),  # poll 2 — discovered
        ok([]),               # poll 2 — approved
        *gate_outcomes(),     # convergence gate
    )
    console = FakeConsole({
        NODE_PORTS["Spring-Taylor-ecv01"]:
            wrong_tag_script("ec01", "OLDTAG9", "SPR1-EC01"),
        NODE_PORTS["Spring-Taylor-ecv02"]:
            wrong_tag_script("ec02", "OLDTAG8", "SPR1-EC02"),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    ec01, _ec02 = console.sessions
    assert ec01.sent == [
        "",              # the connect nudge (idle getty reprints)
        "admin", "admin",
        "enable",
        "show system registration",
        "configure terminal",
        "no system registration",
        f'system registration {PORTAL_KEY} "{PORTAL_ACCOUNT}" '
        f"{PORTAL_GROUP} SPR1-EC01",
        "exit",
        "write memory",
        "show system registration",
    ]
    assert '""' not in " ".join(ec01.sent)   # no empty-string tokens
    detail = execute_detail(tmp_path)
    assert detail["appliances"][0]["cleared_previous_tag"] == "OLDTAG9"
    assert detail["appliances"][1]["cleared_previous_tag"] == "OLDTAG8"
    no_secrets_anywhere(result.summary, json.dumps(io.calls),
                        json.dumps(detail))


# ------------------------------------------------------ console refusal
def test_login_rejection_stops_after_two_attempts(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC7: a console that rejects admin/admin is retried ONCE, then
    the stage STOPS with a loud refusal naming the credential problem —
    no third attempt, no guessing, no registration line ever sent."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    fake = FakeTransport().add(ok(portal_config()), ok([]))
    console = FakeConsole(reject=True)
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "failed after 2 attempts" in result.summary
    assert "admin/admin" in result.summary
    assert "step=login:username attempt=1/4" in result.summary
    assert "console password is unknowable by design" in result.summary
    assert len(console.opens) == 2            # exactly LOGIN_ATTEMPTS
    for session in console.sessions:
        assert session.sent == ["", "admin"]  # nudge + user only: password never reached
    # the poll never ran — the failed console record is the evidence
    telnet_records = [c for c in io.calls if c["method"] == "TELNET"]
    assert telnet_records[0]["ok"] is False
    assert "admin/admin" in telnet_records[0]["error"]
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


# ------------------------------------- transient console-state retry
class BuildTextSession:
    """[LIVE run 7ec22e73, 2026-12-13 00:46:02] the post-reboot
    transition console: the first read still answers ``login:``, then
    the box prints BUILD TEXT instead of ``Password:`` — no prompt, no
    output, the whole 20 s gone (the live tail)."""

    def __init__(self) -> None:
        self.sent: list[str] = []
        self.closed = False
        self.reads = 0

    def read_until(self, pattern: str, timeout: float) -> str:
        return self.read_until_any([pattern], timeout)

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        self.reads += 1
        if "login:" in patterns:
            return "Spring-Taylor-ec01 login:"
        raise TimeoutError(
            f"console never showed {patterns!r} within 20s "
            "(last output: \"1-dev 2026-09-27 12:22:16 x86_64\\r\\n"
            "sptest@ecos-build-2:unknown'\\r\\n\\n\")")

    def send_line(self, text: str) -> None:
        self.sent.append(text)

    def close(self) -> None:
        self.closed = True


class TransientThenReadyConsole(FakeConsole):
    """First open of a transient port -> the build-text session; every
    LATER open -> that port's scripted session on a FRESH console."""

    def __init__(self, scripts: dict[int, list[str]],
                 transient_ports: tuple[int, ...] = ()) -> None:
        super().__init__(scripts)
        self.transient_ports = tuple(transient_ports)

    def __call__(self, host: str, port: int, *,
                 connect_timeout: float = 10.0) -> Any:
        port = int(port)
        self.opens.append((host, port))
        if port in self.transient_ports and sum(
                1 for _h, p in self.opens if p == port) == 1:
            session: Any = BuildTextSession()
        else:
            session = FakeSession(list(self.scripts[port]))
        self.sessions.append(session)
        return session


def test_transient_no_prompt_retries_fresh_and_credentials_never_do(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[LIVE — run 7ec22e73, 00:46:02] attempt 1 meets the box's
    post-reboot transition (``login:`` visible, then BUILD TEXT where
    ``Password:`` should be) — a transient console STATE, so the login
    re-opens the console FRESH and attempt 2 completes the ladder and
    the registration proceeds.  A CREDENTIAL rejection is never retried
    by that budget: the ladder keeps its own stop-after-two doctrine
    and the transient counter adds ZERO opens."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)

    # ---- attempt 1 transient (build text), attempt 2 fresh + ready --
    fake = FakeTransport().add(*happy_outcomes())
    console = TransientThenReadyConsole(
        {NODE_PORTS["Spring-Taylor-ecv01"]:
         fresh_console_script("ec01", "SPR1-EC01"),
         NODE_PORTS["Spring-Taylor-ecv02"]:
         fresh_console_script("ec02", "SPR1-EC02")},
        transient_ports=(NODE_PORTS["Spring-Taylor-ecv01"],))
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    # the retry happened: ecv01 was opened TWICE (fresh open per
    # attempt), ecv02 once
    assert sum(1 for _h, p in console.opens
               if p == NODE_PORTS["Spring-Taylor-ecv01"]) == 2
    assert sum(1 for _h, p in console.opens
               if p == NODE_PORTS["Spring-Taylor-ecv02"]) == 1
    # the failed session was closed BEFORE the fresh one was opened
    assert console.sessions[0].closed is True
    # exactly one LOGIN_RETRY_INTERVAL_S between the two attempts
    assert sleeps.count(ecv_register.LOGIN_RETRY_INTERVAL_S) == 1
    assert "registered on console" in result.summary
    detail = execute_detail(tmp_path)
    assert all(entry["registered"] is True
               for entry in detail["appliances"])
    no_secrets_anywhere(result.summary, json.dumps(io.calls))

    # ---- a CREDENTIAL rejection is NEVER retried by that budget -----
    sleeps.clear()
    rejecting = FakeConsole(reject=True)
    install_seams(monkeypatch, console=rejecting)
    fake2 = FakeTransport().add(ok(portal_config()), ok([]))
    io2 = make_io(tmp_path, fake2)
    result2 = ecv_register.run(make_ctx(), io2)

    assert result2.ok is False
    assert result2.summary.startswith("ValueError:")
    assert "failed after 2 attempts" in result2.summary
    assert "admin/admin" in result2.summary
    assert "console password is unknowable by design" in result2.summary
    # the ladder's OWN two attempts (the unchanged stop-after-two
    # doctrine): the transient budget (LOGIN_ATTEMPTS) adds ZERO
    # opens — a wrong password never reaches a third attempt, and the
    # 5 s transient interval is never spent on it.
    assert len(rejecting.opens) == 2
    assert sleeps.count(ecv_register.LOGIN_RETRY_INTERVAL_S) == 0
    no_secrets_anywhere(result2.summary, json.dumps(io2.calls))


@pytest.mark.parametrize("fail_after", ["configure terminal",
                                       "no system registration"])
def test_pre_write_no_prompt_retries_fresh(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        fail_after: str) -> None:
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    port = NODE_PORTS["Spring-Taylor-ecv01"]
    script = (fresh_console_script("ec01", "SPR1-EC01")
              if fail_after == "configure terminal"
              else wrong_tag_script("ec01", "OLDTAG9", "SPR1-EC01"))

    class PreWriteTimeoutSession(FakeSession):
        def read_until_any(self, patterns: list[str], timeout: float) -> str:
            if self.sent and self.sent[-1] == fail_after:
                raise TimeoutError(
                    f"console never showed any of {patterns!r} within 20s "
                    "(last output: \"1-dev 2026-09-27 12:22:16 x86_64\r\n"
                    "sptest@ecos-build-2:unknown'\r\n\r\n\")")
            return super().read_until_any(patterns, timeout)

    class PreWriteTransientConsole(FakeConsole):
        def __call__(self, host: str, port: int, *,
                     connect_timeout: float = 10.0) -> Any:
            if port == NODE_PORTS["Spring-Taylor-ecv01"] and not self.opens:
                self.opens.append((host, port))
                session = PreWriteTimeoutSession(script)
                self.sessions.append(session)
                return session
            if port == NODE_PORTS["Spring-Taylor-ecv01"]:
                assert self.sessions[0].closed
            return super().__call__(host, port, connect_timeout=connect_timeout)

    console = PreWriteTransientConsole({
        port: script,
        NODE_PORTS["Spring-Taylor-ecv02"]:
            fresh_console_script("ec02", "SPR1-EC02"),
    })

    def sleep_after_close(seconds: float) -> None:
        if seconds == ecv_register.LOGIN_RETRY_INTERVAL_S:
            assert console.sessions[0].closed
        sleeps.append(seconds)

    monkeypatch.setattr(ecv_register.time, "sleep", sleep_after_close)
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, FakeTransport().add(*happy_outcomes()))
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert sum(p == port for _host, p in console.opens) == 2
    assert sleeps.count(ecv_register.LOGIN_RETRY_INTERVAL_S) == 1
    failed, retried = console.sessions[:2]
    assert failed.closed
    assert failed.sent[:5] == ["", "admin", "admin", "enable",
                               "show system registration"]
    assert failed.sent[-1] == fail_after
    assert retried.sent[:5] == failed.sent[:5]
    assert not any(line.startswith("system registration ")
                   for line in failed.sent)
    detail = execute_detail(tmp_path)
    assert all(entry["registered"] for entry in detail["appliances"])
    no_secrets_anywhere(result.summary, json.dumps(io.calls), json.dumps(detail))


def test_configure_timeout_reconnects_in_config_mode(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    sleeps = patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    port = NODE_PORTS["Spring-Taylor-ecv01"]
    script = fresh_console_script("ec01", "SPR1-EC01")

    class ConfigureTimeoutSession(FakeSession):
        def read_until_any(self, patterns: list[str], timeout: float) -> str:
            if self.sent and self.sent[-1] == "configure terminal":
                raise TimeoutError(
                    f"console never showed any of {patterns!r} within 20s "
                    "(last output: \"1-dev 2026-09-27 12:22:16 x86_64\r\n"
                    "sptest@ecos-build-2:unknown'\r\n\r\n\")")
            return super().read_until_any(patterns, timeout)

    class ConfigModeRetryConsole(FakeConsole):
        def __call__(self, host: str, port: int, *,
                     connect_timeout: float = 10.0) -> Any:
            self.opens.append((host, port))
            if len(self.opens) == 1:
                session = ConfigureTimeoutSession(script)
            else:
                assert self.sessions[0].closed
                session = FakeSession(
                    [f"{node} (config)#", f"{node} # ", *script[4:]])
            self.sessions.append(session)
            return session

    console = ConfigModeRetryConsole()
    monkeypatch.setattr(ecv_register, "open_console", console)
    ledger = CallLedger()
    entry = ecv_register._register_on_console(
        make_ctx(), make_io(tmp_path, FakeTransport()), ledger, lambda _: None,
        "eve-host-fake-ecvreg", port, "ec01", "SPR1-EC01",
        PORTAL_KEY, PORTAL_ACCOUNT, PORTAL_GROUP)

    assert len(console.opens) == 2
    assert sleeps.count(ecv_register.LOGIN_RETRY_INTERVAL_S) == 1
    failed, retried = console.sessions
    assert failed.closed
    assert failed.sent == ["", "admin", "admin", "enable",
                           "show system registration", "configure terminal"]
    assert retried.sent[:4] == ["", "exit", "show system registration",
                                "configure terminal"]
    registrations = [line for session in console.sessions for line in session.sent
                     if line.startswith("system registration ")]
    assert len(registrations) == 1
    assert registrations[0] in retried.sent
    assert entry["registered"] is True
    assert entry["tag_matches"] is True
    output = capsys.readouterr()
    no_secrets_anywhere(json.dumps(entry), json.dumps(ledger.records),
                        output.out, output.err)


@pytest.mark.parametrize(
    ("fail_after", "readback", "registration_count", "clear", "stale"),
    [
        ("registration", "absent", 2, False, False),
        ("registration", "matching", 1, False, False),
        ("registration", "matching-config", 1, False, False),
        ("registration", "matching", 1, False, True),
        ("registration", "unreadable", 1, False, False),
        ("registration", "unreadable_failure", 1, False, False),
        ("registration", "different", 2, True, False),
        ("registration_send", "matching", 1, False, False),
        ("exit", "matching", 1, False, False),
        ("write memory", "matching", 1, False, False),
        ("verify", "matching", 1, False, False),
    ],
)
def test_post_write_timeout_rechecks_before_retry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        fail_after: str, readback: str, registration_count: int,
        clear: bool, stale: bool) -> None:
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    port = NODE_PORTS["Spring-Taylor-ecv01"]
    if readback == "unreadable_failure":
        monkeypatch.setattr(ecv_register, "REGISTRATION_SETTLE_BUDGET_S", 0.0)
    script = fresh_console_script("ec01", "SPR1-EC01")
    first_script = (stale_tag_script("ec01", "SPR1-EC01")
                    if stale else script)

    class PostWriteTimeoutSession(FakeSession):
        def send_line(self, text: str) -> None:
            super().send_line(text)
            if fail_after == "registration_send" and text.startswith(
                    "system registration "):
                raise OSError("connection lost after registration write")

        def read_until_any(self, patterns: list[str], timeout: float) -> str:
            last = self.sent[-1] if self.sent else ""
            if ((fail_after == "registration"
                 and last.startswith("system registration "))
                    or last == fail_after
                    or (fail_after == "verify"
                        and last == "show system registration"
                        and self.sent.count(last) == 2)):
                raise TimeoutError(
                    "console never showed a prompt within 20s "
                    "(last output: 1-dev 2026-09-27 x86_64)")
            return super().read_until_any(patterns, timeout)

    if readback == "absent":
        retry_script = script
    elif readback == "different":
        retry_script = wrong_tag_script("ec01", "OLDTAG9", "SPR1-EC01")
    else:
        retry_script = [
            *script[:4],
            show_block("SPR1-EC01" if readback in (
                "matching", "matching-config") else ""),
            f"{node} # ",
            show_block("" if readback == "unreadable_failure"
                       else "SPR1-EC01"),
        ]
        retry_script[0] = f"{PORTAL_KEY} {PORTAL_ACCOUNT}\n{node} login:"
        if readback == "matching-config":
            retry_script[:4] = [f"{node} (config) # ", f"{node} # "]

    class PostWriteRetryConsole(FakeConsole):
        def __call__(self, host: str, requested_port: int, *,
                     connect_timeout: float = 10.0) -> Any:
            self.opens.append((host, requested_port))
            if requested_port == port and len(self.sessions) == 0:
                session = PostWriteTimeoutSession(first_script)
            else:
                assert self.sessions[0].closed
                session = FakeSession(self.scripts[requested_port])
            self.sessions.append(session)
            return session

    console = PostWriteRetryConsole({
        port: retry_script,
        NODE_PORTS["Spring-Taylor-ecv02"]:
            fresh_console_script("ec02", "SPR1-EC02"),
    })

    def sleep_after_close(seconds: float) -> None:
        if seconds == ecv_register.LOGIN_RETRY_INTERVAL_S:
            assert console.sessions[0].closed
        sleeps.append(seconds)

    monkeypatch.setattr(ecv_register.time, "sleep", sleep_after_close)
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, FakeTransport().add(*happy_outcomes()))
    result = ecv_register.run(make_ctx(), io)

    assert sum(opened_port == port for _, opened_port in console.opens) == 2
    assert sleeps.count(ecv_register.LOGIN_RETRY_INTERVAL_S) == 1
    failed, retried = console.sessions[:2]
    assert failed.closed and retried.closed
    assert sum(line.startswith("system registration ")
               for session in (failed, retried) for line in session.sent) \
        == registration_count
    assert ("no system registration" in retried.sent) is clear
    assert "write memory" in retried.sent
    if readback in ("matching", "matching-config", "unreadable",
                    "unreadable_failure"):
        assert "configure terminal" not in retried.sent
    if readback == "matching-config":
        assert retried.sent[:4] == ["", "exit", "show system registration",
                                    "write memory"]
    if readback == "unreadable_failure":
        assert not result.ok
        assert "registration verification failed" in result.summary
        artifacts = "\n".join(
            path.read_text(encoding="utf-8")
            for path in (tmp_path / "out").glob("*.json"))
        no_secrets_anywhere(result.summary, json.dumps(io.calls), artifacts)
        return
    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    entry = next(item for item in detail["appliances"]
                 if item["appliance"] == "ec01")
    assert entry["registered"] is True
    expected_cleared = "OLDTAG9" if clear else "SPR1-EC01" if stale else None
    assert entry["cleared_previous_tag"] == expected_cleared
    assert entry.get("stale_console_registration", False) is stale
    no_secrets_anywhere(result.summary, json.dumps(io.calls), json.dumps(detail))


def test_slow_first_boot_login_uses_longer_response_timeout(
        monkeypatch: pytest.MonkeyPatch) -> None:
    class SlowLoginSession(FakeSession):
        def __init__(self) -> None:
            super().__init__(["Spring-Taylor-ec01 login:", "Password:",
                              "Spring-Taylor-ec01 > ",
                              "Spring-Taylor-ec01 # "])
            self.reads: list[tuple[str, float]] = []
            self.settle_timeout: float | None = None

        def read_until_any(self, patterns: list[str], timeout: float) -> str:
            self.settle_timeout = timeout
            return super().read_until_any(patterns, timeout)

        def read_until(self, pattern: str, timeout: float) -> str:
            self.reads.append((pattern, timeout))
            if pattern == ecv_register.PROMPT_OP and timeout <= 20:
                raise TimeoutError("console never showed '> ' within 20s")
            return super().read_until(pattern, timeout)

    session = SlowLoginSession()
    monkeypatch.setattr(ecv_register, "open_console",
                        lambda host, port: session)
    monkeypatch.setattr(ecv_register.time, "sleep", lambda seconds: None)

    result, login_evidence, shell_prompt = ecv_register._console_login(
        "unused", 51701, "ec01")

    assert result is session
    assert login_evidence == "Spring-Taylor-ec01 login:"
    assert shell_prompt == "Spring-Taylor-ec01 #"
    assert session.sent == ["", "admin", "admin", "enable"]
    assert session.settle_timeout == ecv_register.CONSOLE_READ_TIMEOUT_S == 20.0
    assert ecv_register.LOGIN_RESPONSE_TIMEOUT_S >= 60.0
    assert session.reads == [
        (ecv_register.PASSWORD_PROMPT, ecv_register.LOGIN_RESPONSE_TIMEOUT_S),
        (ecv_register.PROMPT_OP, ecv_register.LOGIN_RESPONSE_TIMEOUT_S),
        (ecv_register.PROMPT_PRIV, ecv_register.LOGIN_RESPONSE_TIMEOUT_S),
    ]


@pytest.mark.parametrize("config_prompt", ["(config)#", "(config) # "])
def test_ready_config_prompt_is_normalized(config_prompt: str) -> None:
    class ConfigSession(FakeSession):
        def read_until(self, pattern: str, timeout: float) -> str:
            assert timeout == ecv_register.LOGIN_RESPONSE_TIMEOUT_S
            return super().read_until(pattern, timeout)

    session = ConfigSession(["Spring-Taylor-ec01 # "])
    prompt = f"Spring-Taylor-ec01 {config_prompt}"

    result, login_evidence, shell_prompt = ecv_register._console_login(
        "unused", 51701, "ec01", ready_session=session, ready_prompt=prompt)

    assert result is session
    assert session.sent == ["exit"]
    assert login_evidence == prompt.strip()
    assert shell_prompt == "Spring-Taylor-ec01 #"


def test_live_config_prompt_consumes_privileged_suffix(
        monkeypatch: pytest.MonkeyPatch) -> None:
    session = TelnetConsole.__new__(TelnetConsole)
    session._buf = "Spring-Taylor-ec01 (config) # "
    sent: list[str] = []
    monkeypatch.setattr(session, "send_line", sent.append)
    monkeypatch.setattr(session, "_recv_some",
                        lambda: "exit\r\nSpring-Taylor-ec01 # ")
    monkeypatch.setattr(ecv_register, "open_console",
                        lambda host, port: session)

    result, login_evidence, shell_prompt = ecv_register._console_login(
        "unused", 51701, "ec01")

    assert result is session
    assert sent == ["", "exit"]
    assert login_evidence == "Spring-Taylor-ec01 (config) #"
    assert shell_prompt == "exit\nSpring-Taylor-ec01 #"
    assert session._buf == " "


def test_post_auth_login_prompt_after_clear_retries_and_retains_evidence(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    port = NODE_PORTS["Spring-Taylor-ecv01"]

    class LostSessionAfterClear(FakeSession):
        def read_until_any(self, patterns: list[str], timeout: float) -> str:
            if self.sent and self.sent[-1] == "no system registration":
                raise TimeoutError("console read timed out: login:")
            return super().read_until_any(patterns, timeout)

    class ClearThenRetryConsole(FakeConsole):
        def __call__(self, host: str, requested_port: int, *,
                     connect_timeout: float = 10.0) -> Any:
            requested_port = int(requested_port)
            self.opens.append((host, requested_port))
            if requested_port == port and len([
                    opened_port for _opened_host, opened_port in self.opens
                    if opened_port == port]) == 1:
                session: Any = LostSessionAfterClear([
                    f"{node} login:", "Password:", f"{node} > ",
                    f"{node} # ", show_block("SPR1-EC01",
                                              prompt=f"{node} # "),
                    "(config)#",
                ])
            else:
                session = FakeSession(self.scripts[requested_port])
            self.sessions.append(session)
            return session

    console = ClearThenRetryConsole({
        port: fresh_console_script("ec01", "SPR1-EC01"),
        NODE_PORTS["Spring-Taylor-ecv02"]:
            fresh_console_script("ec02", "SPR1-EC02"),
    })

    def sleep_after_close(seconds: float) -> None:
        if seconds == ecv_register.LOGIN_RETRY_INTERVAL_S:
            assert console.sessions[0].closed
        sleeps.append(seconds)

    monkeypatch.setattr(ecv_register.time, "sleep", sleep_after_close)
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, FakeTransport().add(*happy_outcomes()))
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert sum(opened_port == port
               for _host, opened_port in console.opens) == 2
    assert sleeps.count(ecv_register.LOGIN_RETRY_INTERVAL_S) == 1
    failed, retried = console.sessions[:2]
    assert failed.closed
    assert failed.sent[-1] == "no system registration"
    assert not any(line.startswith("system registration ")
                   for line in failed.sent)
    assert retried.sent[:5] == ["", "admin", "admin", "enable",
                                "show system registration"]
    detail = execute_detail(tmp_path)
    ecv01 = next(entry for entry in detail["appliances"]
                 if entry["appliance"] == "ec01")
    assert ecv01["registered"] is True
    assert ecv01["cleared_previous_tag"] == "SPR1-EC01"
    assert ecv01["stale_console_registration"] is True
    no_secrets_anywhere(result.summary, json.dumps(io.calls), json.dumps(detail))


def test_clear_send_applies_then_fails_retains_evidence(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    port = NODE_PORTS["Spring-Taylor-ecv01"]
    appliance_tag: str | None = "SPR1-EC01"

    class ClearSendFailureSession(FakeSession):
        def send_line(self, text: str) -> None:
            nonlocal appliance_tag
            super().send_line(text)
            if text == "no system registration":
                appliance_tag = None
                raise OSError("connection lost after clear")

    class ClearSendRetryConsole(FakeConsole):
        def __call__(self, host: str, requested_port: int, *,
                     connect_timeout: float = 10.0) -> Any:
            requested_port = int(requested_port)
            self.opens.append((host, requested_port))
            if requested_port == port and appliance_tag is not None:
                session = ClearSendFailureSession(
                    stale_tag_script("ec01", appliance_tag))
            elif requested_port == port:
                assert self.sessions[0].closed
                session = FakeSession(
                    fresh_console_script("ec01", "SPR1-EC01"))
            else:
                session = FakeSession(self.scripts[requested_port])
            self.sessions.append(session)
            return session

    console = ClearSendRetryConsole({
        NODE_PORTS["Spring-Taylor-ecv02"]:
            fresh_console_script("ec02", "SPR1-EC02"),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, FakeTransport().add(*happy_outcomes()))
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert sum(opened_port == port for _host, opened_port in console.opens) == 2
    assert sleeps.count(ecv_register.LOGIN_RETRY_INTERVAL_S) == 1
    failed, retried = console.sessions[:2]
    assert failed.closed
    assert failed.sent[-1] == "no system registration"
    assert appliance_tag is None
    assert retried.sent[:5] == ["", "admin", "admin", "enable",
                                "show system registration"]
    detail = execute_detail(tmp_path)
    ecv01 = next(entry for entry in detail["appliances"]
                 if entry["appliance"] == "ec01")
    assert ecv01["registered"] is True
    assert ecv01["cleared_previous_tag"] == "SPR1-EC01"
    assert ecv01["stale_console_registration"] is True
    no_secrets_anywhere(result.summary, json.dumps(io.calls), json.dumps(detail))
    for artifact in (tmp_path / "out").rglob("*"):
        if artifact.is_file():
            no_secrets_anywhere(artifact.read_text(encoding="utf-8"))


def test_console_rejects_registration_line_fails_loudly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An 'Unrecognized command' reply to the registration line is a
    loud failure (the reply itself is never recorded verbatim)."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    script = [
        f"{node} login:", "Password:", f"{node} > ", f"{node} # ",
        "show system registration\nNo registration configured\n"
        f"{node} # ",
        "(config)#",
        "  system   registration  " + PORTAL_KEY + '  "'
        + PORTAL_ACCOUNT + '"\n'
        'Unrecognized command ""\n(config)#',
    ]
    fake = FakeTransport().add(ok(portal_config()), ok([]))
    console = FakeConsole({NODE_PORTS["Spring-Taylor-ecv01"]: script})
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert "the console rejected the registration line" in result.summary
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


class TimeoutMidRegistrationSession:
    """[2026-12-08 review fix] A fresh-box console that TIMES OUT on the
    read right after the registration write — the raw TimeoutError
    mirrors TelnetConsole.read_until's real shape and carries the last
    120 console chars, i.e. the ECHOED registration line (key + account
    name).  The seam must convert this to a redacted ValueError before
    anything reaches a summary, ledger, or artifact."""

    def __init__(self, tag: str) -> None:
        self.node = "Spring-Taylor-ec01"
        self.tag = tag
        self.sent: list[str] = []
        self.closed = False
        self._step = 0

    def read_until(self, pattern: str, timeout: float) -> str:
        return self.read_until_any([pattern], timeout)

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        # [2026-12-08 live calibration] operator prompt is '> ' (never
        # '#'); the write reply stays in configure mode
        scripted = [
            (f"{self.node} login:", "login:"),
            ("Password:", "Password:"),
            (f"{self.node} > ", ">"),
            (f"{self.node} # ", " #"),
            ("show system registration\nNo registration configured\n"
             f"{self.node} # ", "show system registration"),
            ("(config)#", "(config)"),
        ]
        if self._step < len(scripted):
            text = scripted[self._step][0]
            self._step += 1
            assert any(p in text for p in patterns), \
                f"no console landmark {patterns!r} scripted in {text!r}"
            return text
        raise TimeoutError(
            "read_until timed out waiting for the post-write prompt; "
            "last output:   system   registration  " + PORTAL_KEY
            + '  "' + PORTAL_ACCOUNT + '"  fakegroup1 ' + self.tag)

    def send_line(self, text: str) -> None:
        self.sent.append(text)

    def close(self) -> None:
        self.closed = True


class TimeoutSessionsConsole:
    """Returns a fresh registration-timeout session on each open."""

    def __init__(self) -> None:
        self.sessions: list[TimeoutMidRegistrationSession] = []
        self.calls: list[tuple[str, int]] = []

    def __call__(self, host: str, port: int) -> Any:
        if self.sessions:
            assert self.sessions[-1].closed
        self.calls.append((host, int(port)))
        session = TimeoutMidRegistrationSession("SPR1-EC01")
        self.sessions.append(session)
        return session


def test_console_timeout_mid_registration_leaks_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-08 review fix, blocking finding 1] A read_until TIMEOUT
    on the read right after the registration line was sent — the exact
    moment the echoed key + account name sit in the console tail — maps
    to a FAILED stage (never escapes run()'s handler), and the key and
    account name never reach the summary, the ledger (including the
    console-failed record's error field), or any artifact."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    fake = FakeTransport().add(ok(portal_config()), ok([]))
    console = TimeoutSessionsConsole()
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    # mapped to a failed StageResult (the raw TimeoutError never
    # escapes run()'s except (HttpCallError, ValueError))
    assert result.ok is False
    assert "console interaction with ec01" in result.summary
    assert "redacted" in result.summary.lower()
    assert "step=registration-reply attempt=4/4" in result.summary
    # the registration line WAS sent before the timeout
    assert all(sum(sent.startswith("system registration ")
                   for sent in session.sent) == 1
               for session in console.sessions)
    assert len(console.calls) == ecv_register.LOGIN_ATTEMPTS
    assert f"after {ecv_register.LOGIN_ATTEMPTS} attempts" in result.summary
    # SECRET-ECHO GUARD over every surface: summary, the whole ledger
    # (the console-failed record's error field included), and every
    # out/*.json artifact written by the stage
    artifacts = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((tmp_path / "out").glob("*.json")))
    no_secrets_anywhere(result.summary, json.dumps(io.calls), artifacts)
    assert "step=registration-reply attempt=4/4" in json.dumps(io.calls)
    assert "system registration" not in result.summary
    # the failed console session is still closed
    assert all(session.closed for session in console.sessions)


@pytest.mark.parametrize(
    ("step", "operation"),
    [
        ("precheck-show", "read"),
        ("configure-terminal", "read"),
        ("stale-clear", "read"),
        ("registration-send", "send"),
        ("registration-reply", "read"),
        ("exit-config", "read"),
        ("write-memory", "read"),
        ("verify-show", "read"),
    ],
)
def test_console_failure_reports_last_step_and_attempt(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        step: str, operation: str) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "LOGIN_ATTEMPTS", 2)
    script = (wrong_tag_script("ec01", "OLDTAG9", "SPR1-EC01")
              if step == "stale-clear"
              else fresh_console_script("ec01", "SPR1-EC01"))
    command = {
        "precheck-show": "show system registration",
        "configure-terminal": "configure terminal",
        "stale-clear": "no system registration",
        "registration-send": "system registration ",
        "registration-reply": "system registration ",
        "exit-config": "exit",
        "write-memory": "write memory",
        "verify-show": "show system registration",
    }[step]

    class FailingSession(FakeSession):
        def matches_step(self, text: str) -> bool:
            return (text.startswith(command)
                    and (step != "verify-show"
                         or self.sent.count("show system registration") == 2))

        def send_line(self, text: str) -> None:
            super().send_line(text)
            if operation == "send" and self.matches_step(text):
                raise OSError("connection lost")

        def read_until_any(self, patterns: list[str], timeout: float) -> str:
            if (operation == "read" and self.sent
                    and self.matches_step(self.sent[-1])):
                raise TimeoutError(
                    f"console never showed any of {patterns!r}\n"
                    "last output: system registration " + PORTAL_KEY
                    + " " + PORTAL_ACCOUNT)
            return super().read_until_any(patterns, timeout)

    sessions: list[FailingSession] = []

    def open_failing(host: str, port: int) -> FailingSession:
        session = FailingSession(script)
        sessions.append(session)
        return session

    install_seams(monkeypatch, console=open_failing)
    io = make_io(tmp_path, FakeTransport().add(ok(portal_config()), ok([])))
    result = ecv_register.run(make_ctx(), io)

    assert not result.ok
    label = f"step={step} attempt=2/2"
    assert label in result.summary
    assert label in json.dumps(io.calls)
    assert len(sessions) == 2
    assert "system registration" not in result.summary
    if step == "configure-terminal":
        assert "'(config) #'" in result.summary
        assert "'(config)#'" in result.summary
    artifacts = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (tmp_path / "out").glob("*.json"))
    no_secrets_anywhere(result.summary, json.dumps(io.calls), artifacts)


def test_login_failure_reports_outer_retry_attempt(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)

    class FirstSession(FakeSession):
        def read_until_any(self, patterns: list[str], timeout: float) -> str:
            if self.sent and self.sent[-1] == "configure terminal":
                raise TimeoutError("connection lost")
            return super().read_until_any(patterns, timeout)

    sessions: list[Any] = []

    def open_session(host: str, port: int) -> Any:
        session = (FirstSession(fresh_console_script("ec01", "SPR1-EC01"))
                   if not sessions else RejectingSession())
        sessions.append(session)
        return session

    install_seams(monkeypatch, console=open_session)
    io = make_io(tmp_path, FakeTransport().add(ok(portal_config()), ok([])))
    result = ecv_register.run(make_ctx(), io)

    assert not result.ok
    assert "step=login:username attempt=2/4" in result.summary
    assert "step=login:username attempt=2/4" in json.dumps(io.calls)
    assert all(session.closed for session in sessions)
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


def test_verify_show_settles_within_budget(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-08 live evidence, runs c73aab43/32be3e7b] The Site
    field settles only after the appliance completes its portal
    handshake: the FIRST verify show reads unset, the retry inside the
    settle budget sees the tag, and the stage approves — exactly what
    the live boxes did (write stuck; immediate verify false-negatived;
    a later probe showed the tag)."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    script = [
        f"{node} login:", "Password:", f"{node} > ", f"{node} # ",
        "show system registration\nNo registration configured\n"
        f"{node} # ",
        "(config)#",
        registration_echo("ec01", "SPR1-EC01"),
        f"{node} # ",                                 # exit configure
        "Configuration saved\n" + f"{node} # ",       # write memory
        show_block("(unset)", prompt=f"{node} # "),  # settles late...
        show_block("SPR1-EC01", prompt=f"{node} # "),  # ...then lands
    ]
    node2 = "Spring-Taylor-ec02"
    script2 = [
        f"{node2} login:", "Password:", f"{node2} > ", f"{node2} # ",
        show_block("SPR1-EC02", prompt=f"{node2} # "),  # stale tag
        "(config)#",
        "no system registration\n(config)#",
        registration_echo("ec02", "SPR1-EC02"),
        f"{node2} # ",
        "Configuration saved\n" + f"{node2} # ",
        show_block("SPR1-EC02", prompt=f"{node2} # "),
    ]
    fake = FakeTransport().add(ok(portal_config()), ok([]), ok([]), ok([]),
                               ok([]),               # denied pre-check (R9b)
                               ok(DISCOVERED_ROWS),  # poll — discovered
                               ok([]),               # poll — approved
                               *gate_outcomes())     # convergence gate
    console = FakeConsole({NODE_PORTS["Spring-Taylor-ecv01"]: script,
                           NODE_PORTS["Spring-Taylor-ecv02"]: script2})
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    ec01 = next(e for e in detail["appliances"]
                if e["appliance"] == "ec01")
    assert ec01["registered"] is True
    assert ec01["tag_matches"] is True
    # one settle wait between the unset show and the landed one
    assert 15.0 in sleeps


def test_verify_show_without_tag_fails_loudly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R8: a verify show that does not carry the expected tag after the
    write (and does not settle within the budget) is a loud failure —
    nothing is approved."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    # expire the settle budget at once: one unset show, then refuse
    monkeypatch.setattr(ecv_register, "REGISTRATION_SETTLE_BUDGET_S",
                        0.0)
    node = "Spring-Taylor-ec01"
    script = [
        f"{node} login:", "Password:", f"{node} > ", f"{node} # ",
        "show system registration\nNo registration configured\n"
        f"{node} # ",
        "(config)#",
        registration_echo("ec01", "SPR1-EC01"),
        f"{node} # ",                                  # exit configure
        "Configuration saved\n" + f"{node} # ",       # write memory
        show_block("(unset)", prompt=f"{node} # "),   # tag did not stick
    ]
    fake = FakeTransport().add(ok(portal_config()), ok([]))
    console = FakeConsole({NODE_PORTS["Spring-Taylor-ecv01"]: script})
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert "registration verification failed for ec01" in result.summary
    assert "nothing is approved" in result.summary
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


# ------------------------------------------------------- pre-call gates
def test_missing_eve_env_config_missing_before_any_call(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC8: no EVE_SSH_USER -> legible ConfigMissingError naming the
    vars BEFORE any transport/console call (the seams never fire)."""
    clear_eve_env(monkeypatch)
    monkeypatch.setenv("EVE_HOST", EVE_ENV["EVE_HOST"])
    monkeypatch.setenv("EVE_SSH_KEY", EVE_ENV["EVE_SSH_KEY"])
    fake = FakeTransport()
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ConfigMissingError:")
    assert "config-missing" in result.summary
    assert "'eve'" in result.summary
    assert "EVE_SSH_USER" in result.summary
    assert "EVE_HOST" not in result.summary       # names ONLY the missing
    assert fake.seen == [] and ssh.calls == [] and console.opens == []
    assert io.calls == []
    assert not (tmp_path / "out" / "ecv-register-execute.json").exists()
    assert (tmp_path / "out" / "ecv-register-plan.json").exists()


def test_portal_config_missing_key_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R1 without registration.key: loud refusal, no console opened, no
    registration attempted with a guessed credential."""
    set_eve_env(monkeypatch)
    broken = {"registration": {"account": PORTAL_ACCOUNT,
                              "group": PORTAL_GROUP}}
    fake = FakeTransport().add(ok(broken))
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert "registration.key" in result.summary
    assert "refusing to register with a guessed credential" \
        in result.summary
    assert ssh.calls == [] and console.opens == []
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


def test_portal_config_empty_group_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty registration.group makes a TAGGED registration
    inexpressible (the tag rides positionally after the group; ECOS
    rejects \"\" arguments) -> fail FAST, before any console opens."""
    set_eve_env(monkeypatch)
    no_group = {"registration": {"key": PORTAL_KEY,
                                 "account": PORTAL_ACCOUNT, "group": ""}}
    fake = FakeTransport().add(ok(no_group))
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert "empty registration.group" in result.summary
    assert "Site TAG rides positionally" in result.summary
    assert ssh.calls == [] and console.opens == []
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


def test_portal_config_unusable_shape_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A non-dict / registration-less config answer refuses loudly."""
    set_eve_env(monkeypatch)
    fake = FakeTransport().add(ok([1, 2, 3]))
    install_seams(monkeypatch)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)
    assert result.ok is False
    assert "unusable shape" in result.summary

    fake2 = FakeTransport().add(ok({"portal": True}))
    io2 = make_io(tmp_path, fake2)
    result2 = ecv_register.run(make_ctx(), io2)
    assert result2.ok is False
    assert "no 'registration' object" in result2.summary


def test_missing_console_port_loud_failure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R3: no qemu_wrapper line for the site's EC-Vs -> the node is not
    running; loud failure pointing at eve_start, never a guess."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    fake = FakeTransport().add(ok(portal_config()), ok([]))
    install_seams(monkeypatch, ssh=FakeSsh(empty=True))
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert "no running qemu_wrapper console line matches ec01" \
        in result.summary
    assert "run eve_start first" in result.summary
    assert not (tmp_path / "out" / "ecv-register-execute.json").exists()


# -------------------------------------------------------- dry-run parity
def test_dry_run_byte_identical_zero_calls(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dry run writes the plan unconditionally, makes ZERO calls, and
    two runs produce byte-identical artifacts (even with live-looking
    seams installed and the env unset)."""
    clear_eve_env(monkeypatch)
    ssh, console = install_seams(monkeypatch)
    outs = []
    for run in ("a", "b"):
        out = tmp_path / run
        io = StageIO(dry_run=True, out_dir=out)
        result = ecv_register.run(make_ctx(), io)
        assert result.ok, result.summary
        assert result.artifacts == ["ecv-register-plan.json"]
        assert io.calls == []
        outs.append((out / "ecv-register-plan.json").read_bytes())
    assert outs[0] == outs[1]   # byte-identical dry-run output
    assert ssh.calls == [] and console.opens == []
    assert not (tmp_path / "a" / "ecv-register-execute.json").exists()


def test_dry_run_with_env_set_still_never_connects(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dry run never reads env — a fully-set execute env changes nothing
    on the dry-run path."""
    set_eve_env(monkeypatch)
    ssh, console = install_seams(monkeypatch)
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    assert io.calls == []
    assert ssh.calls == [] and console.opens == []


def test_plan_artifact_shape(tmp_path: Path) -> None:
    """The plan is ctx-derived: tags, console sequence, poll budgets,
    the discovery-refresh side effect, and the calibration caveat."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    ecv_register.run(make_ctx(), io)
    plan = json.loads(
        (tmp_path / "out" / "ecv-register-plan.json").read_text(
            encoding="utf-8"))
    assert plan["site"] == "SPR1"
    assert plan["appliances"] == ["ec01", "ec02"]
    assert plan["expected_tags"] == {"ec01": "SPR1-EC01",
                                     "ec02": "SPR1-EC02"}
    assert 'system registration <CLOUD_PORTAL_ACCOUNT_KEY> ' \
        '"<CLOUD_PORTAL_ACCOUNT>" <group> <TAG>' \
        in plan["console_sequence"]
    assert plan["discovery_poll"]["interval_s"] == 15.0
    assert plan["discovery_poll"]["budget_s"] == 600.0
    assert "server-side discovery refresh" \
        in plan["discovery_poll"]["side_effect"]
    assert "000000000000" in plan["discovery_poll"]["match"]
    assert "FIRST LIVE RUN is the end-to-end calibration" \
        in plan["calibration"]
    assert plan["env_required"] == ["ORCH_HOST", "ORCH_API_KEY",
                                    "EVE_HOST", "EVE_SSH_USER",
                                    "EVE_SSH_KEY"]


# ------------------------------------------------ pure helper unit tests
def test_registration_line_builder() -> None:
    """Key FIRST, quoted account name second, then positional group and
    TAG; trailing empty tokens omitted, never sent as \"\"."""
    line = ecv_register.registration_line(
        "KEY123", "Acme Portal", "grp1", "SPR1-EC01")
    assert line == 'system registration KEY123 "Acme Portal" grp1 SPR1-EC01'
    # an empty tag omits the trailing site token (never a "" arg)
    assert ecv_register.registration_line(
        "KEY123", "Acme Portal", "grp1", "") == \
        'system registration KEY123 "Acme Portal" grp1'
    # a needed tag with an empty group is inexpressible -> refuse
    with pytest.raises(ValueError, match="Site TAG rides positionally"):
        ecv_register.registration_line("KEY123", "Acme Portal", "", "T1")
    # [2026-12-08 review fix, nit 4] per-token normalization: padded
    # tokens strip, and a whitespace-only group is EMPTY — either the
    # refusal above (tag needed) or a clean omission (no tag), never a
    # whitespace token on the command line
    assert ecv_register.registration_line(
        "  KEY123  ", " Acme Portal ", "  grp1  ", " SPR1-EC01 ") == \
        'system registration KEY123 "Acme Portal" grp1 SPR1-EC01'
    with pytest.raises(ValueError, match="Site TAG rides positionally"):
        ecv_register.registration_line("KEY123", "Acme Portal", "   ", "T1")
    assert ecv_register.registration_line(
        "KEY123", "Acme Portal", "   ", "") == \
        'system registration KEY123 "Acme Portal"'


def test_redact_console_text_drops_echoes_and_redacts_tokens() -> None:
    """Echo suppression (pitfalls #18): whitespace-mangled echoes drop,
    >=16-char alnum tokens blank, exact-match is never the mechanism."""
    mangled = ("  system   registration   " + PORTAL_KEY + '  "'
               + PORTAL_ACCOUNT + '"  fakegroup1  SPR1-EC01')
    assert ecv_register.redact_console_text(mangled) == ""
    # the key on its own data line redacts to a placeholder
    redacted = ecv_register.redact_console_text(
        "  Account Key   :  " + PORTAL_KEY + "\nSite: SPR1-EC01")
    assert PORTAL_KEY not in redacted
    assert "<REDACTED>" in redacted
    assert "Site: SPR1-EC01" in redacted
    # the show command's own echo line drops too
    assert ecv_register.redact_console_text(
        "show system registration\nnothing else") == "nothing else"
    # short alnum tokens (<16) pass through untouched
    assert ecv_register.redact_console_text("Site: SPR1-EC01") \
        == "Site: SPR1-EC01"


def test_registration_state_readings() -> None:
    """Booleans only: tag present, key-echo => registered, a different
    site value => the observed tag for the clear path."""
    tagged = show_block("SPR1-EC01")
    registered, matches, observed = \
        ecv_register._registration_state(tagged, "SPR1-EC01")
    # same-tag observed feeds the STALE clear path (fc9e9697): the
    # console tag is re-registered, `no system registration` first
    assert (registered, matches, observed) == (True, True, "SPR1-EC01")
    fresh = ("show system registration\nNo registration configured\n"
             "Spring-Taylor-ec01#")
    registered, matches, observed = \
        ecv_register._registration_state(fresh, "SPR1-EC01")
    assert (registered, matches, observed) == (False, False, None)
    other = show_block("OLDTAG9")
    registered, matches, observed = \
        ecv_register._registration_state(other, "SPR1-EC01")
    assert (registered, matches, observed) == (True, False, "OLDTAG9")


def test_match_discovered_row_rules() -> None:
    """Success = applianceInfo.site == TAG (case-insensitive) AND serial
    != 000000000000 — never order, never a bare hostname match."""
    rows = [
        {"id": 90, "applianceInfo": {"site": "spr1-ec01",
                                      "serial": "000000000000"}},
        {"id": 91, "applianceInfo": {"site": "SPR1-EC01",
                                      "serial": "1111222233334444"}},
        {"id": 92, "applianceInfo": {"site": "",
                                      "hostname": "Spring-Taylor-EC01"}},
    ]
    assert ecv_register.match_discovered_row(rows, "SPR1-EC01")["id"] \
        == 91
    # zero-serial row never satisfies, even with the tag present
    assert ecv_register.match_discovered_row(rows[:1], "spr1-ec01") is None
    # hostname alone never matches
    assert ecv_register.match_discovered_row(rows[2:], "SPR1-EC01") is None
    assert ecv_register.match_discovered_row([], "SPR1-EC01") is None
    assert ecv_register.match_discovered_row(rows, "") is None


# --------------------------------------------- shared tag helper (R2)
def test_expected_tags_shared_single_derivation() -> None:
    """R2: BuildContext.expected_tags is THE derivation — the
    orch_group / preconfig_ztp wrappers agree exactly, a manifest
    override wins, blank/missing values derive CODE-EC0n, standalone
    drops ec02."""
    ctx = make_ctx()
    expected = {"ec01": "SPR1-EC01", "ec02": "SPR1-EC02"}
    assert ctx.expected_tags == expected
    # the three stages share ONE implementation — never drift
    assert orch_group._expected_tags(ctx) == expected
    assert preconfig_ztp._expected_tags(ctx) == expected

    override = make_ctx(appliance_tags={"ec01": "CUSTOM-TAG-1"})
    assert override.expected_tags == {"ec01": "CUSTOM-TAG-1",
                                       "ec02": "SPR1-EC02"}
    # a blank-but-present value is treated as missing and derives
    blank = make_ctx(appliance_tags={"ec01": "   ", "ec02": ""})
    assert blank.expected_tags == expected


def test_expected_tags_standalone_only_ec01() -> None:
    manifest = spring_manifest(deployment_type="standalone")
    manifest["vrrp"] = None
    manifest["lan"]["ec02_ip"] = None
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    assert ctx.appliances == ["ec01"]
    assert ctx.expected_tags == {"ec01": "SPR1-EC01"}


def test_orch_group_tag_of_reads_live_verified_site_carrier() -> None:
    """Cross-stage contract: the live-verified tag carrier is
    applianceInfo.site (spec §0 probes 4+5) — orch_group's matcher
    reads it, so what ecv_register polls for is exactly what
    orch_group approves by."""
    row = {"id": 91, "applianceInfo": {"site": "Pittsgrove2",
                                        "serial": "1111222233334444"}}
    assert orch_group._tag_of(row) == "PITTSGROVE2"
    assert orch_group._match_discovered([row], "pittsgrove2") is row
    # the historical top-level spellings still win first
    assert orch_group._tag_of({"tag": "Orlando1"}) == "ORLANDO1"
    # no carrier at all -> empty, never a guess
    assert orch_group._tag_of({"applianceInfo": {}}) == ""


def test_stage_order_position_both_lanes() -> None:
    """The stage sits after eve_start in BOTH lanes.  [ZTP lane redesign
    v2, Greg 2026-12-09] preconfig_ztp moved to the FRONT of the default
    lane ("first build out the preconfig, then create the eve lab, then
    start it, then apply preconfig upon discovery") — the staged rows
    exist before the lab boots, and with autoApply=true the orch applies
    them at the discovery this stage polls; [ZTP preconfig-only lane,
    Greg 2026-12-11] mac_assign now sits IMMEDIATELY after eve_start and
    BEFORE ecv_register (MACs in place before the registration/gate
    phase) while orch_group (group create only) still sits directly
    BEFORE ecv_register in the default lane and directly AFTER it in the
    wizard lane — so both compositions are asserted as explicit tuples
    rather than one filtered STAGE_ORDER."""
    ztp = stages_for_lane("preconfig_ztp")
    wizard = stages_for_lane("wizard")
    assert ztp == tuple(ZTP_LANE_STAGES)
    assert wizard == tuple(WIZARD_LANE_STAGES)
    # default lane: preconfig -> lab -> start -> MAC assign -> group -> register
    assert ztp.index("preconfig_ztp") < ztp.index("eve_lab")
    assert ztp.index("eve_start") + 1 == ztp.index("mac_assign")
    assert ztp.index("mac_assign") < ztp.index("ecv_register")
    assert ztp.index("orch_group") + 1 == ztp.index("ecv_register")
    # wizard lane: lab -> start -> register -> group (byte-identical)
    assert wizard.index("eve_start") + 1 == wizard.index("ecv_register")
    assert wizard.index("ecv_register") + 1 == wizard.index("orch_group")
    assert "ecv_register" not in DECLARATIVE_STAGES
    # the wizard lane's golden composition is untouched: 9 stages, no
    # declarative / ZTP-only / opt-in stages
    assert len(wizard) == 9
    assert set(wizard).isdisjoint(DECLARATIVE_STAGES)
    assert set(wizard).isdisjoint(LANE_ZTP_ONLY_STAGES)
    assert set(wizard).isdisjoint(OPT_IN_STAGES)


# --------------------------------------------------- build-level wiring
def test_build_failure_skips_later_stages_and_keeps_secrets_out(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Build level: a failed ecv_register stops the run — later stages
    land in stages_skipped, the ledger rides report.json, and the
    echoed key/name never reach the report."""
    from pipeline import http as http_module

    for key, value in {**PROVIDER_ENV, **EVE_ENV}.items():
        monkeypatch.setenv(key, value)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "DISCOVERY_POLL_BUDGET_S", 0.0)
    install_seams(monkeypatch, console=FakeConsole(happy_console_scripts()))
    zero_rows = [
        {"id": 91, "applianceInfo": {"site": "SPR1-EC01",
                                      "serial": "000000000000",
                                      "hostname": "Spring-Taylor-EC01"}},
        {"id": 92, "applianceInfo": {"site": "SPR1-EC02",
                                      "serial": "000000000000",
                                      "hostname": "Spring-Taylor-EC02"}},
    ]
    fake = FakeTransport().add(
        ok(portal_config()),
        ok([]),        # discovery pre-check
        ok([]),        # approved pre-check (2026-12-08)
            ok([]),        # appliance tree: cold
        ok([]),        # denied pre-check (R9b, 2026-12-10)
        ok(zero_rows), # poll — discovered: zero-serial rows never satisfy
        ok([]),        # poll — approved (both-lists)
        ok([]),        # poll — appliance tree (corroboration read: no proof)
    )
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(spring_manifest()),
                             encoding="utf-8")
    exit_code, report = build_site.run_build(
        manifest_path, tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB,
        stages="ecv_register,console_plan",
    )

    assert exit_code == 1 and report["ok"] is False
    assert report["stages_run"] == ["ecv_register"]
    assert report["stages_skipped"] == ["console_plan"]
    stage = report["stages"][0]
    assert stage["ok"] is False
    assert stage["summary"].startswith("ValueError:")
    assert "zero-serial: seen but never usable" in stage["summary"]
    # the flattened ledger rides the report — scrubbed of secrets.
    # Landed calls: config + pre-check (orch ledger) + the ONE ps read
    # + both telnet sessions (the stage's own ledger) + the poll GET.
    no_secrets_anywhere(json.dumps(report))
    # +1: the approved pre-check reconciliation GET (2026-12-08); +1 more:
    # the denied pre-check GET (R9b, 2026-12-10); +1 more: the both-lists
    # poll's approved read (2026-12-11); +1 more: the poll's zero-serial
    # corroboration tree read (2026-12-14 — one per iteration)
    assert report["landed_calls"] == 11


def test_build_fast_path_runs_clean_and_stops_before_orch_group(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Build level happy path: the idempotent discovery fast path
    (pre-check rows already tagged) leaves ZERO console work, the
    stage lands ok, and the run continues into orch_group's dispatches
    (faked empty here — the stage-level suites cover their detail)."""
    from pipeline import http as http_module

    for key, value in {**PROVIDER_ENV, **EVE_ENV}.items():
        monkeypatch.setenv(key, value)
    patch_sleep(monkeypatch)
    install_seams(monkeypatch)
    fake = FakeTransport().add(
        ok(portal_config()),
        ok(DISCOVERED_ROWS),
        ok([]),               # approved pre-check (nothing pends -> no R9b)
        *gate_outcomes(),     # convergence gate
    )
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(spring_manifest()),
                             encoding="utf-8")
    exit_code, report = build_site.run_build(
        manifest_path, tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB,
        stages="ecv_register",
    )

    assert exit_code == 0 and report["ok"] is True
    assert report["stages_run"] == ["ecv_register"]
    # config + discovered + approved pre-checks (2026-12-08) + the
    # convergence gate's five reads
    assert report["landed_calls"] == 8
    no_secrets_anywhere(json.dumps(report))


# ------------------------------------------- [2026-12-09] ALP1 settle fixes
class SilentThenReadyConsole:
    """The ALP1 world (live evidence 2026-12-09): the first N opens hit a
    MID-BOOT console — nudge, then pure silence (TimeoutError carrying
    the wrapper title escape, exactly the real client's shape).  The
    next open lands on the settled box ALREADY AUTHENTICATED at its
    operator prompt (the tty outlived the earlier session)."""

    def __init__(self, silent_opens: int, scripts: dict[int, list[str]],
                 ports: dict[str, int]) -> None:
        self.silent_opens = silent_opens
        self.scripts = dict(scripts)
        self.ports = ports
        self.opens: list[int] = []
        self.sessions: list[Any] = []

    def __call__(self, host: str, port: int, *,
                 connect_timeout: float = 10.0) -> Any:
        self.opens.append(int(port))
        if len(self.opens) <= self.silent_opens:
            session: Any = _SilentSession(f"ec{len(self.opens)}")
        else:
            node = next(n for n, p in self.ports.items() if p == port)
            appliance = "ecv" + node.split("ecv")[1]
            script = list(self.scripts[int(port)])
            # the settled console is past login: first read -> operator
            script = [line for line in script
                      if "login:" not in line and "Password:" not in line]
            session = FakeSession(script)
        self.sessions.append(session)
        return session


class _SilentSession:
    """Nudge, then nothing — the mid-boot console."""

    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.sent: list[str] = []
        self.closed = False

    def read_until(self, pattern: str, timeout: float) -> str:
        raise TimeoutError(
            "console never showed " + repr([pattern])
            + " (last output: '\\x1b]0;alpharetta-taylor-ecv0"
            + self.tag + "\\x07\\r\\n\\r\\n')")

    read_until_any = read_until

    def send_line(self, text: str) -> None:
        self.sent.append(text)

    def close(self) -> None:
        self.closed = True


def test_silent_midboot_console_settles_then_adopts(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[ALP1 2026-12-09] a console that answers NOTHING right after
    eve_start is mid-boot, not credential-broken: the stage keeps
    nudging within the settle budget, then ADOPTS the authenticated
    prompt without ever sending admin/admin."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    # real monotonic + zero interval: three silent opens burn ~0s wall
    monkeypatch.setattr(ecv_register, "CONSOLE_SETTLE_INTERVAL_S", 0.0)
    fake = FakeTransport().add(*happy_outcomes())
    console = SilentThenReadyConsole(
        silent_opens=3,
        scripts={NODE_PORTS["Spring-Taylor-ecv01"]:
                 fresh_console_script("ec01", "SPR1-EC01"),
                 NODE_PORTS["Spring-Taylor-ecv02"]:
                 fresh_console_script("ec02", "SPR1-EC02")},
        ports={n: NODE_PORTS[n] for n in
               ("Spring-Taylor-ecv01", "Spring-Taylor-ecv02")})
    monkeypatch.setattr(ecv_register, "open_console", console)
    monkeypatch.setattr(ecv_register, "ssh_exec", FakeSsh())
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    # ec01 burned 3 silent opens before adopting; ec01+ec02 together
    assert len(console.opens) >= 5
    # the ADOPTED sessions never saw a credential
    for session in console.sessions[3:]:
        assert "admin" not in session.sent
        assert session.sent[:1] == [""]        # nudge only on connect
    # settle sleeps were taken (one per silent open)
    assert sleeps.count(0.0) >= 3
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


def test_silent_console_never_settles_fails_as_boot_not_credentials(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A console that stays silent past the settle budget fails naming
    the BOOT problem — never 'fix the credential source' (the old
    2x20s window mislabeled ALP1's mid-boot silence as credentials)."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "CONSOLE_SETTLE_BUDGET_S", 0.0)
    fake = FakeTransport().add(ok(portal_config()), ok([]))
    console = SilentThenReadyConsole(
        silent_opens=99, scripts={}, ports={})
    monkeypatch.setattr(ecv_register, "open_console", console)
    monkeypatch.setattr(ecv_register, "ssh_exec", FakeSsh())
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok is False
    assert "never answered" in result.summary
    assert "NOT a credential verdict" in result.summary
    assert "fix the credential source" not in result.summary
    # the very first silent open raised — no credential ever attempted
    assert all("admin" not in (s.sent or []) for s in console.sessions)


# ============================================ preconfig convergence gate
def _gate_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *,
              gate_tail: tuple[Any, ...],
              **manifest_overrides: Any
              ) -> tuple[Any, FakeTransport, StageIO, list[float]]:
    """Run the stage against a scripted gate world: the pre-check finds
    both tags (nothing pends -> no denied read, no poll, no console) and
    then the gate consumes ``gate_tail``."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    install_seams(monkeypatch)
    fake = FakeTransport().add(ok(portal_config()), ok(DISCOVERED_ROWS),
                               ok([]), *gate_tail)
    io = make_io(tmp_path, fake)
    return ecv_register.run(make_ctx(**manifest_overrides), io), fake, io, sleeps


def test_gate_nudges_until_the_starving_row_applies(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[live ORO1, 2026-12-11] the orch's autoApply queue drains ONE
    staged row per ``/appliance/discovered`` refresh: iteration 1 sees
    row 31 unapplied (taskstatus 0), the second nudge lands it and
    iteration 2 passes.  Budget stays generous; the interval sleep is
    the only wait."""
    # a small budget under patched sleep: iteration 2 is deterministic, so
    # the deadline is never reached — and a regression fails in ms, not 1800s
    monkeypatch.setattr(ecv_register, "PRECONFIG_GATE_BUDGET_S", 5.0)
    world = gate_world()
    starving = [
        world["staged"][0],
        dict(world["staged"][1], taskstatus=0, completionstatus=False,
             nepk=""),
    ]
    round1 = gate_outcomes(staged=starving)
    result, fake, _io, sleeps = _gate_run(
        tmp_path, monkeypatch,
        # /regions/appliances is read only by a PASSING iteration, so the
        # starving round scripts exactly the four reads every iteration makes
        gate_tail=(*round1[:4], ok({"actionGroupId": 700}),
                   *gate_outcomes()))

    assert result.ok, result.summary
    gate = execute_detail(tmp_path)["preconfig_convergence"]
    assert gate["iterations"] == 2
    assert gate["fast_path"] is False
    # ONE staged-list read per iteration (the id=N param does not filter)
    staged_reads = [c for c in fake.seen
                    if c["url"].endswith("/appliance/preconfiguration")]
    assert len(staged_reads) == 2
    # one pre-check discovery read + EXACTLY TWO NUDGES (the reads that
    # drain the orch's autoApply queue — one staged row per refresh)
    nudge_reads = [c for c in fake.seen
                   if c["url"].endswith("/appliance/discovered")]
    assert len(nudge_reads) == 3
    assert sleeps == [ecv_register.PRECONFIG_GATE_INTERVAL_S]


def test_gate_enrollment_ne_pk_comes_from_appliance_tree_live_shape(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[live run 2387dce] approved rows carry no identity keys; the
    appliance tree's top-level nePk proves the applied row is enrolled."""
    world = gate_world(ne_pks=("41.NE", "42.NE"))
    assert all(not any(key in row for key in ("nePk", "nepk", "ne_pk",
                                              "hostName", "site"))
               for row in world["approved"])
    result, _fake, _io, _sleeps = _gate_run(
        tmp_path, monkeypatch,
        gate_tail=gate_outcomes(ne_pks=("41.NE", "42.NE")))

    assert result.ok, result.summary


def test_gate_records_portal_object_identity_for_decommission(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Card t_61afb1c0] the register artifact must carry the identity a
    LIVE orchestrator row carries — ``portalObjectId`` + ``nePk`` per
    appliance — or decommission can never prove ownership of the site it
    built.  Live tree-row shape: ``id``/``nePk``/``portalObjectId``/
    ``groupId``/``hostName``.
    """
    result, _fake, _io, _sleeps = _gate_run(
        tmp_path, monkeypatch, gate_tail=gate_outcomes())

    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    by_appliance = {row["appliance"]: row for row in detail["appliances"]}
    assert by_appliance["ec01"]["nePk"] == "19.NE"
    assert by_appliance["ec01"]["portalObjectId"] == "portal-19"
    assert by_appliance["ec01"]["groupId"] == "19.Network"
    assert by_appliance["ec02"]["nePk"] == "20.NE"
    assert by_appliance["ec02"]["portalObjectId"] == "portal-20"
    # the convergence block records the same identity (its own evidence)
    assert {row["appliance"]: row["portalObjectId"]
            for row in detail["preconfig_convergence"]["appliances"]} == {
        "ec01": "portal-19", "ec02": "portal-20"}


def test_gate_refuses_when_the_tree_row_has_no_portal_identity(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A build record without the portal identity is undecommissionable, so
    the build fails loudly HERE instead of shipping a site that can never
    be torn down (card t_61afb1c0)."""
    world = gate_world()
    tree = [dict(row) for row in world["tree"]]
    for row in tree:
        row.pop("portalObjectId")
    result, _fake, _io, _sleeps = _gate_run(
        tmp_path, monkeypatch, gate_tail=gate_outcomes(tree=tree))

    assert result.ok is False
    assert "carries no portalObjectId" in result.summary
    assert "undecommissionable" in result.summary


def test_zero_serial_approved_row_is_corroborated_by_the_appliance_tree(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-14, CYC7] one box of a fresh EC-V pair kept
    ``applianceInfo.serial == '000000000000'`` on its approved row for the
    whole run — enrolled, applied, real serial on the tree — and the
    zero-serial guard failed a complete registration.  The row is usable
    ONLY because the appliance tree proves the identity (our site code +
    our rendered hostname + a real serial); the placeholder is replaced by
    the tree's serial and the provenance is recorded.
    """
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    install_seams(monkeypatch)
    world = gate_world()
    approved = json.loads(json.dumps(world["approved"]))
    approved[1]["applianceInfo"]["serial"] = "000000000000"
    discovered = [DISCOVERED_ROWS[0]]  # only ec01 shows in discovery
    fake = FakeTransport().add(
        ok(portal_config()),
        ok(discovered),        # pre-check: discovered
        ok(approved),          # pre-check: approved (ec02 zero-serial)
        ok(world["tree"]),     # the ONE corroboration read
        *gate_outcomes())      # the gate's five reads (nothing pends → no denied read)
    io = make_io(tmp_path, fake)
    result = ecv_register.run(make_ctx(), io)

    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    by_appliance = {row["appliance"]: row for row in detail["appliances"]}
    assert by_appliance["ec02"]["already_registered"] is True
    assert by_appliance["ec02"]["serial"] == "001BBC463301"
    assert by_appliance["ec02"]["serial_source"] == "appliance-tree"
    assert by_appliance["ec02"]["matched_on"] == "zero-serial-row+tree"
    # ec01 matched from discovery and needs no corroboration at all
    assert "serial_source" not in by_appliance["ec01"]
    # exactly ONE corroboration tree read before the gate — never one per
    # appliance (the gate's own /appliance readback comes later).
    first_gate_read = next(index for index, call in enumerate(fake.seen)
                           if call["url"].endswith(
                               "/gms/appliance/preconfiguration"))
    pre_gate_tree = [call for call in fake.seen[:first_gate_read]
                     if call["url"].endswith("/appliance")]
    assert len(pre_gate_tree) == 1


def test_tree_identity_proof_requires_site_hostname_and_real_serial() -> None:
    """The corroboration rule is strict: site code AND rendered hostname
    AND a non-zero serial.  Nothing weaker ever proves an appliance."""
    ctx = make_ctx()
    good = {"nePk": "19.NE", "hostName": "Spring-Taylor-EC01",
            "site": "SPR1", "serial": "001BBC463300"}
    assert ecv_register._tree_row_proves_identity(ctx, [good], "ec01")[0] == good
    for mutated in ({**good, "site": "OTHER"},
                    {**good, "hostName": "Spring-Taylor-EC02"},
                    {**good, "serial": "000000000000"},
                    {**good, "site": ""}):
        assert ecv_register._tree_row_proves_identity(
            ctx, [mutated], "ec01")[0] is None


def test_gate_tree_without_applied_ne_pk_stays_lagging(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The membership rule remains strict when no enrolled tree row carries
    the staged row's applied nePk, preserving the existing lag message."""
    world = gate_world(ne_pks=("41.NE", "42.NE"))
    tree = [dict(row) for row in world["tree"]]
    tree[0].pop("nePk")
    result, _fake, _io, _sleeps = _gate_run(
        tmp_path, monkeypatch,
        gate_tail=gate_outcomes(
            ne_pks=("41.NE", "42.NE"), tree=tree))

    assert result.ok is False
    assert "staged row applied nePk 41.NE is not in the approved list yet" \
        in result.summary


def test_gate_starvation_explicitly_approves_then_applies_once(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A tagged discovery starved past the nudge budget is approved once,
    joined to the appliance tree by its factory hostname, and applied once."""
    monkeypatch.setattr(ecv_register, "PRECONFIG_GATE_BUDGET_S", 5.0)
    monkeypatch.setattr(ecv_register, "APPROVE_NUDGE_BUDGET_S", 0.0)
    world = gate_world()
    starving = [
        dict(world["staged"][0], taskstatus=0, completionstatus=False,
             nepk=""),
        world["staged"][1],
    ]
    discovered = [{
        "id": 53,
        "applianceInfo": {"site": TAGS[0],
                          "hostname": "silverpeak-911816"},
    }]
    approved_ec02 = [world["approved"][1]]
    factory_tree = [
        {"nePk": "19.NE", "hostName": "silverpeak-911816"},
        world["tree"][1],
    ]
    group_tree = [{"id": "28.Network", "name": "Spring",
                   "parentId": "6.Network"}]
    result, fake, _io, _sleeps = _gate_run(
        tmp_path, monkeypatch,
        gate_tail=(
            ok(discovered), ok(starving), ok(approved_ec02), ok(factory_tree),
            ok(group_tree), ok("19.NE"), ok({"actionGroupId": 701}),
            *gate_outcomes(),
        ))

    assert result.ok, result.summary
    approve_calls = [c for c in fake.seen
                     if "/appliance/discovered/approve" in c["url"]]
    assert len(approve_calls) == 1
    approve = approve_calls[0]
    assert approve["url"].endswith("/appliance/discovered/approve?id=53")
    assert json.loads(approve["body"]) == {
        "id": "28.Network", "latitude": 30.0927438,
        "longitude": -95.4546079,
        "networkRole": 0,
    }
    apply_calls = [c for c in fake.seen
                   if "/gms/appliance/preconfiguration/apply" in c["url"]]
    assert len(apply_calls) == 1
    assert apply_calls[0]["url"].endswith(
        "/gms/appliance/preconfiguration/apply?preconfigId=30&nePk=19.NE")
    assert fake.seen.index(approve) < fake.seen.index(apply_calls[0])


def test_gate_duplicate_discovery_rows_approves_live_named_row(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A stale factory row listed first must never pin fallback approval."""
    monkeypatch.setattr(ecv_register, "PRECONFIG_GATE_BUDGET_S", 5.0)
    world = gate_world()
    starving = [dict(world["staged"][0], taskstatus=0,
                     completionstatus=False, nepk=""), world["staged"][1]]
    duplicate = [
        {"id": 53, "applianceInfo": {"site": TAGS[0],
         "hostname": "silverpeak-911816", "softwareVersion": "9.6.4.1"},
         "reachabilityStatus": "unreachable"},
        {"id": 54, "applianceInfo": {"site": TAGS[0],
         "hostname": "Spring-Taylor-EC01", "softwareVersion": "9.7.2.1"},
         "reachabilityStatus": "reachable"},
    ]
    tree = [{"nePk": "19.NE", "hostName": "Spring-Taylor-EC01"},
            world["tree"][1]]
    result, fake, _io, _sleeps = _gate_run(
        tmp_path, monkeypatch,
        gate_tail=(
            ok(duplicate), ok(starving), ok([world["approved"][1]]), ok(tree),
            ok([{"id": "28.Network", "name": "Spring",
                 "parentId": "6.Network"}]),
            ok("19.NE"), ok({"actionGroupId": 701}), *gate_outcomes(),
        ))
    assert result.ok, result.summary
    approve_urls = [c["url"] for c in fake.seen
                    if "/appliance/discovered/approve" in c["url"]]
    assert approve_urls == [ORCH_BASE +
                            "/appliance/discovered/approve?id=54"]


def test_gate_approved_in_progress_is_write_free(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An approved row already at taskstatus >= 1 gets no fallback write."""
    world = gate_world()
    in_progress = [dict(world["staged"][0], taskstatus=1,
                        completionstatus=False), world["staged"][1]]
    result, fake, _io, _sleeps = _gate_run(
        tmp_path, monkeypatch, gate_tail=gate_outcomes(staged=in_progress))

    assert result.ok is False
    writes = [c for c in fake.seen if c["method"] == "POST" and (
        "/appliance/discovered/approve" in c["url"] or
        "/gms/appliance/preconfiguration/apply" in c["url"])]
    assert writes == []


def test_gate_approved_but_unapplied_applies_without_second_approve(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Approval is authoritative even when its row has a null nePk; the
    factory hostname supplies nePk from the appliance tree for apply."""
    monkeypatch.setattr(ecv_register, "PRECONFIG_GATE_BUDGET_S", 5.0)
    world = gate_world()
    unapplied = [
        dict(world["staged"][0], taskstatus=0, completionstatus=False,
             nepk=""),
        world["staged"][1],
    ]
    approved = [
        {"id": 53, "nePk": None,
         "applianceInfo": {"site": TAGS[0],
                           "hostname": "silverpeak-911816"}},
        world["approved"][1],
    ]
    factory_tree = [
        {"nePk": "19.NE", "hostName": "silverpeak-911816"},
        world["tree"][1],
    ]
    result, fake, _io, _sleeps = _gate_run(
        tmp_path, monkeypatch,
        gate_tail=(
            ok([]), ok(unapplied), ok(approved), ok(factory_tree),
            ok({"actionGroupId": 702}), *gate_outcomes(),
        ))

    assert result.ok, result.summary
    assert not any("/appliance/discovered/approve" in c["url"]
                   for c in fake.seen)
    apply_calls = [c for c in fake.seen
                   if "/gms/appliance/preconfiguration/apply" in c["url"]]
    assert len(apply_calls) == 1
    assert apply_calls[0]["url"].endswith(
        "/gms/appliance/preconfiguration/apply?preconfigId=30&nePk=19.NE")


def test_gate_budget_expiry_waits_for_in_flight_apply(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Main-budget expiry cannot kill an orch apply that is still running;
    the next poll observes its healthy completion and passes."""
    world = gate_world()
    in_flight = [
        dict(world["staged"][0], taskstatus=1, completionstatus=False,
             starttime=1765518901000, endtime=0),
        world["staged"][1],
    ]
    result, fake, _io, sleeps = _gate_run(
        tmp_path, monkeypatch,
        gate_tail=(*gate_outcomes(staged=in_flight)[:4], *gate_outcomes()))

    assert result.ok, result.summary
    assert execute_detail(tmp_path)["preconfig_convergence"]["iterations"] == 2
    assert sleeps == [ecv_register.PRECONFIG_GATE_INTERVAL_S]
    assert not any(c["method"] == "POST" for c in fake.seen)


def test_gate_in_flight_apply_absolute_backstop_names_stuck_row(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A never-ending apply is bounded after the main budget and reports
    the row id, starttime, and elapsed wait."""
    monkeypatch.setattr(ecv_register, "APPLY_FINISH_WAIT_S", 0.0)
    world = gate_world()
    in_flight = [
        world["staged"][0],
        dict(world["staged"][1], taskstatus=1, completionstatus=False,
             starttime=1765518901000, endtime=0),
    ]
    result, _fake, _io, sleeps = _gate_run(
        tmp_path, monkeypatch,
        gate_tail=gate_outcomes(staged=in_flight)[:4])

    assert result.ok is False
    assert "row 31" in result.summary
    assert "starttime=1765518901000" in result.summary
    assert "elapsed=" in result.summary
    assert sleeps == []


def test_gate_budget_expiry_names_the_lagging_box(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Budget expiry fails LOUDLY: the lagging box, its row id and the
    exact taskstatus/completionstatus that never converged."""
    world = gate_world()
    lagging = [
        world["staged"][0],
        dict(world["staged"][1], taskstatus=0, completionstatus=False,
             nepk=""),
    ]
    result, _fake, _io, sleeps = _gate_run(
        tmp_path, monkeypatch, gate_tail=gate_outcomes(staged=lagging))

    assert result.ok is False
    assert "preconfig convergence gate expired after 0s" in result.summary
    assert "ec02 (Spring-Taylor-EC02)" in result.summary
    assert "taskstatus=0" in result.summary
    assert "completionstatus=False" in result.summary
    assert "nepk='<empty>'" in result.summary
    assert sleeps == []          # budget 0: no sleep, no spin


def test_gate_readbacks_name_the_box_and_the_field(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every readback miss FAILS NAMING THE BOX AND THE FIELD: hostName,
    site, IP, the ecos_version pin and the region."""
    world = gate_world()

    def tree_with(**overrides: Any) -> list[dict[str, Any]]:
        tree = [dict(row) for row in world["tree"]]
        tree[0] = dict(tree[0], **overrides)
        return tree

    cases: list[tuple[dict[str, Any], dict[str, Any], str]] = [
        ({"tree": tree_with(hostName="Someone-Else-EC01")}, {},
         "hostName == 'Someone-Else-EC01'"),
        ({"tree": tree_with(applianceInfo={"site": "SPR9"})}, {},
         "site == 'SPR9'"),
        # [2026-12-13] an empty tree `ip` is now a WARNING, not a failure: the
        # orchestrator fills it after the post-upgrade reboot (both cold-run
        # boxes had leases + 9.7.2.1 minutes after this check ran).  Reachability
        # is asserted by the verify stage.
        # [2026-12-13, ORO1 cold ZTP] a preconfig autoApply does NOT
        # upgrade a factory-fresh EC-V, so this pin can no longer fail the
        # gate: appliance_upgrade (next in the lane) owns the upgrade and
        # its post-verify enforces the same pin.  Proven by ORO1's box
        # applying its whole config and sitting on 9.6.4.1 for the full
        # 30-minute gate while every other site runs 9.7.2.1.
        ({"regions": {"19.NE": {"regionId": 2, "regionName": "EMEA"},
                      "20.NE": {"regionId": 2, "regionName": "EMEA"}}}, {},
         "regionName == 'EMEA'"),
    ]
    # the version pin is a WARNING, exercised separately below
    for index, (gate_kwargs, manifest_kwargs, fragment) in enumerate(cases):
        out = tmp_path / f"case-{index}"
        result, _fake, _io, _sleeps = _gate_run(
            out, monkeypatch, gate_tail=gate_outcomes(**gate_kwargs),
            **manifest_kwargs)
        assert result.ok is False, result.summary
        assert fragment in result.summary, result.summary
        # the box is named alongside the field
        assert "ec01 (Spring-Taylor-EC01)" in result.summary
        no_secrets_anywhere(result.summary)


def test_gate_bank_switch_lands_the_pinned_release(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The staged YAML upgrades the box; the gate only fixes the bank.

    Live ORO1 rows 62/63 logged "Upgraded Appliance" yet both boxes
    rebooted with next_partition=false and stayed on the old release.
    The error-handling path posts the bank switch and re-reads
    /systemInfo — a landed switch is a PASS, not a warning.
    """
    monkeypatch.setattr(ecv_register, "ACTIVATION_WAIT_S", 60.0)
    monkeypatch.setattr(ecv_register, "ACTIVATION_POLL_S", 30.0)
    world = gate_world()
    tree = [dict(row) for row in world["tree"]]
    tree[0] = dict(tree[0], softwareVersion="10.3.0.0")
    result, fake, _io, _sleeps = _gate_run(
        tmp_path / "land", monkeypatch,
        gate_tail=gate_outcomes(tree=tree) + (
            ok([{"partition": 1, "build_version": "10.3.0.0",
                 "active": True, "next_boot": True},
                {"partition": 2, "build_version": "10.4.2.1",
                 "active": False, "next_boot": False}]),  # banks
            ok(None),                                  # POST /appliance/rest
            ok({"releaseWithoutPrefix": "10.4.2.1"}),  # /systemInfo lands
            # ec02 lags too — same three answers
            ok([{"partition": 1, "build_version": "10.3.0.0",
                 "active": True, "next_boot": True},
                {"partition": 2, "build_version": "10.4.2.1",
                 "active": False, "next_boot": False}]),
            ok(None),
            ok({"releaseWithoutPrefix": "10.4.2.1"}),
        ), ecos_version="10.4.2.1")
    assert result.ok is True, result.summary
    detail = execute_detail(tmp_path / "land")
    activation = detail["preconfig_convergence"]["activation"]["ec01"]
    assert activation["bank_switch"] == "landed"
    assert activation["observed"] == "10.4.2.1"
    assert activation["installed_on_partition"] == 2
    assert any("appliance/rest" in str(call.get("path") or "")
               for call in _io.calls), [c.get("path") for c in _io.calls]
    no_secrets_anywhere(result.summary)


def test_gate_fails_loudly_when_the_bank_switch_does_not_land(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No silent pass: an image that never activates names the cause."""
    monkeypatch.setattr(ecv_register, "ACTIVATION_WAIT_S", 30.0)
    monkeypatch.setattr(ecv_register, "ACTIVATION_POLL_S", 30.0)
    world = gate_world()
    tree = [dict(row) for row in world["tree"]]
    tree[0] = dict(tree[0], softwareVersion="10.3.0.0")
    result, _fake, _io, _sleeps = _gate_run(
        tmp_path / "stuck", monkeypatch,
        gate_tail=gate_outcomes(tree=tree) + (
            ok([{"partition": 1, "build_version": "10.3.0.0",
                 "active": True, "next_boot": True},
                {"partition": 2, "build_version": "10.4.2.1",
                 "active": False, "next_boot": False}]),   # banks
            ok(None),                                  # POST /appliance/rest
            ok({"releaseWithoutPrefix": "10.3.0.0"}),  # still the old bank
        ), ecos_version="10.4.2.1")
    assert result.ok is False, result.summary
    assert "installed on partition 2" in result.summary
    assert "still reports 10.3.0.0" in result.summary
    assert "appliance_upgrade" in result.summary
    no_secrets_anywhere(result.summary)


def test_gate_fails_naming_the_missing_build_when_no_partition_has_it(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The YAML never installed the pin -> say so, don't guess a reboot."""
    world = gate_world()
    tree = [dict(row) for row in world["tree"]]
    tree[0] = dict(tree[0], softwareVersion="10.3.0.0")
    result, _fake, _io, _sleeps = _gate_run(
        tmp_path / "missing", monkeypatch,
        gate_tail=gate_outcomes(tree=tree) + (
            ok([{"partition": 1, "build_version": "10.3.0.0",
                 "active": True, "next_boot": True}]),   # banks: no 10.4.2.1
        ), ecos_version="10.4.2.1")
    assert result.ok is False, result.summary
    assert "NO partition carries that build" in result.summary
    assert "p1=10.3.0.0" in result.summary
    no_secrets_anywhere(result.summary)


def test_gate_settles_an_unreadable_partition_readback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rebooting box answers non-JSON — settle it, don't call it absent."""
    monkeypatch.setattr(ecv_register, "BANKS_READ_ATTEMPTS", 2)
    monkeypatch.setattr(ecv_register, "BANKS_READ_INTERVAL_S", 0.0)
    world = gate_world()
    tree = [dict(row) for row in world["tree"]]
    tree[0] = dict(tree[0], softwareVersion="10.3.0.0")
    fake_body = b"<html>gateway timeout</html>"
    result, _fake, _io, _sleeps = _gate_run(
        tmp_path / "unreadable", monkeypatch,
        gate_tail=gate_outcomes(tree=tree) + (
            (200, fake_body),                       # unreadable readback
            ok([{"partition": 1, "build_version": "10.3.0.0",
                 "active": True, "next_boot": True},
                {"partition": 2, "build_version": "10.4.2.1",
                 "active": False, "next_boot": False}]),   # settles
            ok(None),                                  # POST /appliance/rest
            ok({"releaseWithoutPrefix": "10.4.2.1"}),
            # ec02 lags too
            ok([{"partition": 1, "build_version": "10.3.0.0",
                 "active": True, "next_boot": True},
                {"partition": 2, "build_version": "10.4.2.1",
                 "active": False, "next_boot": False}]),
            ok(None),
            ok({"releaseWithoutPrefix": "10.4.2.1"}),
        ), ecos_version="10.4.2.1")
    assert result.ok is True, result.summary
    detail = execute_detail(tmp_path / "unreadable")
    assert detail["preconfig_convergence"]["activation"]["ec01"]["bank_switch"] \
        == "landed"


def test_gate_is_skipped_in_the_wizard_lane(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The wizard lane has no staged preconfig rows: the gate is
    lane-gated, so its golden run never reads /gms/appliance/
    preconfiguration and the detail carries no convergence block."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    install_seams(monkeypatch)
    # 3 reads only: portal + discovery pre-check (both tags found) +
    # approved pre-check -> nothing pends, so no denied read, no poll,
    # no console and no staged-preconfig read at all
    fake = FakeTransport().add(ok(portal_config()), ok(DISCOVERED_ROWS),
                               ok([]))
    io = make_io(tmp_path, fake)
    # NOTE: the manifest key is deployment_lane — "lane" would silently
    # default back to preconfig_ztp and run the gate
    result = ecv_register.run(make_ctx(deployment_lane="wizard"), io)

    assert result.ok, result.summary
    assert not any(c["url"].endswith("/appliance/preconfiguration")
                   for c in fake.seen)
    assert "preconfig_convergence" not in execute_detail(tmp_path)


def test_staged_row_ne_pk_reads_the_apply_result_when_top_level_is_null():
    """TST1 2026-12-13: a FINISHED row carried nePk=None at the top level.

    Its result[] entries each named the appliance (57.NE).  Reading only
    the top-level field made the convergence gate treat a converged,
    upgraded, grouped appliance as lagging and burn the whole 30-minute
    budget, failing a build that had actually succeeded.
    """
    row = {
        "id": 66, "tag": "TST1-EC01", "taskstatus": 2,
        "completionstatus": True, "nePk": None,
        "result": [{"name": "Add Appliance", "nePk": "57.NE"},
                   {"name": "Appliance Upgrade", "nePk": "57.NE",
                    "data": "9.7.2.1_110353"}],
    }
    assert ecv_register._staged_row_ne_pk(row) == "57.NE"


def test_staged_row_ne_pk_stays_empty_without_evidence():
    assert ecv_register._staged_row_ne_pk(
        {"id": 67, "taskstatus": 1, "completionstatus": False,
         "result": []}) == ""
    # a non-nePk string in result must never be mistaken for an appliance key
    assert ecv_register._staged_row_ne_pk(
        {"result": [{"nePk": "garbage"}]}) == ""


def test_version_verdict_accepts_a_pin_on_the_active_partition() -> None:
    """FRM1 2026-12-13: p2 carried the pin and was ACTIVE, tree said old.

    The old readback searched only for a STANDBY partition holding the pin,
    so a box that had already bank-switched read as "NO partition carries
    that build" — while printing the table that disproved it — and the
    build died.  The partition table is authoritative; the tree lags.
    """
    from pipeline.stages.ecv_register import (VERSION_ACTIVE_PARTITION,
                                              VERSION_MISSING,
                                              VERSION_STANDBY,
                                              version_verdict)

    banks = [
        {"partition": 1, "build_version": "9.6.4.1_107377", "active": False},
        {"partition": 2, "build_version": "9.7.2.1_110353", "active": True},
    ]
    verdict, row = version_verdict("9.6.4.1_107377", "9.7.2.1_110353", banks)
    assert verdict == VERSION_ACTIVE_PARTITION
    assert row["partition"] == 2


def test_version_verdict_still_asks_for_a_switch_when_the_pin_is_standby() -> None:
    from pipeline.stages.ecv_register import (VERSION_STANDBY,
                                              version_verdict)

    banks = [
        {"partition": 1, "build_version": "9.6.4.1_107377", "active": True},
        {"partition": 2, "build_version": "9.7.2.1_110353", "active": False},
    ]
    verdict, row = version_verdict("9.6.4.1_107377", "9.7.2.1_110353", banks)
    assert verdict == VERSION_STANDBY
    assert row["partition"] == 2


def test_version_verdict_reports_missing_only_when_no_partition_has_the_pin() -> None:
    from pipeline.stages.ecv_register import VERSION_MISSING, version_verdict

    banks = [
        {"partition": 1, "build_version": "9.6.4.1_107377", "active": True},
        {"partition": 2, "build_version": "9.6.4.1_107377", "active": False},
    ]
    verdict, row = version_verdict("9.6.4.1_107377", "9.7.2.1_110353", banks)
    assert verdict == VERSION_MISSING and row is None


def test_version_verdict_short_circuits_when_the_tree_is_current() -> None:
    from pipeline.stages.ecv_register import VERSION_CONVERGED, version_verdict

    verdict, row = version_verdict("9.7.2.1_110353", "9.7.2.1_110353", [])
    assert verdict == VERSION_CONVERGED and row is None
