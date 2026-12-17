"""Issue #33 real-world follow-up — eve_start execute: scripted lab boot
via the EVE web API (spec ``ecv-activation-spec.md`` §1.1, calls E1-E8;
test plan §7.2 items 1-2, 4-5).

Mocked seams ONLY: the module-level ``api_call`` (EVE web API), ``ssh_exec``
(ps evidence) and ``open_console`` (telnet probe) are monkeypatched, so NO
test ever opens a socket and the autouse conftest fence stays untouched and
untripped.

Covers the stage acceptance criteria:

1. happy path — env gate -> login -> node map (ids resolved by
   template/name, NEVER hardcoded; ORO1 carries ecv01=1, ecv02=6) ->
   ONE tolerant full-ps read -> three staggered mutating start GETs in
   role order -> per-node console-port discovery -> telnet console-ready
   probe -> logout; EXACT call sequence asserted, per-role stagger
   recorded, artifact fields verified;
2. idempotency — every node carries its OWN qemu_wrapper line in the
   full-ps read -> ZERO start calls, zero stagger sleeps, console
   readiness still verified, ``already_running`` reported per node;
3. dry-run parity — byte-identical plan artifacts across runs, zero
   calls, zero connection attempts (even with a live-looking seam
   installed and the env unset);
4. failure at call N — login 401 maps to AuthError, a start 504 maps
   to ServerError; calls 1..N-1 landed ok, N marked failed, the session
   still released (logout), no execute artifact; at build level later
   stages land in ``stages_skipped``;
5. missing env — legible ConfigMissingError naming the vars BEFORE any
   transport call (the fakes are never reached);
6. cookie-absence guard — fixture cookie VALUES (and the API password)
   never appear in any ledger record, summary, artifact, or report;
   cookie NAMES are recorded by design;
7. probe resilience — the console port and the login landmark are
   polled, not assumed: a first-empty ps answer and a refused telnet
   connect both retry within budget, and budget expiry fails LOUDLY
   (silence is never read as success or as "hung" without the qemu-CPU
   caveat, pitfalls #25);
8. [2026-12-11 ORO1 incident, run ce0cfd999ebe] per-node phantom
   recovery — api status 2 with no process line for THAT node (the
   live EC-Vs must not mask a dead vEX) issues the host wrapper stop
   (exact string asserted, ``-m`` mandatory) before the start GET, a
   foreign bare ``vEX`` line never satisfies this site's vEX, and a
   REAL ssh failure (exit 2, not grep's exit 1) still refuses loudly.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pipeline import build_site
from pipeline.ctx import BuildContext
from pipeline.http import AuthError, ServerError
from pipeline.stages import StageIO
from pipeline.stages import eve_start

#: Obviously-fake credentials — never real values, never printed.
EVE_ENV: dict[str, str] = {
    "EVE_HOST": "eve-host-fake-ecv1",
    "EVE_API_USER": "fake-eve-api-user-ecv1",
    "EVE_API_PASS": "fake-eve-api-pass-ecv1",
    "EVE_SSH_USER": "root",
    "EVE_SSH_KEY": "/keys/fake-ed25519-ecv1",  # a PATH, never a value
}

#: The session cookies a real EVE login sets (probe 12) — fixture
#: VALUES only; the guard tests prove they never reach a record.
COOKIE_NAMES: tuple[str, ...] = (
    "PHPSESSID", "unetlab_session", "unetlab_user",
)
COOKIE_FIXTURES: dict[str, str] = {
    "PHPSESSID": "fake-phpsessid-value-ecv1",
    "unetlab_session": "fake-unetlab-session-ecv1",
    "unetlab_user": "fake-unetlab-user-ecv1",
}

#: Per-start console ports (probe 16 shape — they change every boot,
#: which is exactly why the stage re-reads them from ps every run).
NODE_PORTS: dict[str, int] = {
    "Spring-Taylor-ecv01": 51701,
    "Spring-Taylor-ecv02": 51702,
    "Spring-Taylor-vEX": 51703,
}

#: The ONE tolerant full-ps liveness read (2026-12-11 ORO1 fix): the
#: ``|| true`` keeps grep's no-match at exit 0 so a live-but-quiet host
#: is readable, while a real ssh failure still propagates nonzero.
FULL_PS_COMMAND = "ps -eo args | grep qemu_wrapper | grep -v grep || true"
LAB_FILENAME = "Spring-Taylor.unl"
LAB_API_PATH = f"/api/labs/Lab/{LAB_FILENAME}"
LAB_REMOTE_PATH = f"/opt/unetlab/labs/Lab/{LAB_FILENAME}"

#: The host-level phantom reset (live-proven ORO1 2026-12-11, run
#: ce0cfd999ebe): ``-m`` is mandatory for stop, the lab path comes from
#: eve_lab.LABS_DIR, the node id from the node map (id 5 = the vEX in
#: the ORO1 roster; SPR1's map is asserted per-test, never hardcoded).
def wrapper_stop(node_id: int | str) -> str:
    return (f"/opt/unetlab/wrappers/unl_wrapper -a stop -T 2 "
            f"-F {LAB_REMOTE_PATH} -D {node_id} -m 1")


def ps_world(*names: str) -> str:
    """A full qemu_wrapper ps answer — one line per LIVE node name."""
    return "".join(
        f"/opt/unetlab/wrappers/qemu_wrapper -d -s 250 -t {name} "
        f"-F /opt/unetlab/qemu/{name}.xml -C {NODE_PORTS.get(name, 45800)}\n"
        for name in names)


#: The "every node is really running" world — one process line per node.
ALL_LIVE_PS = ps_world(*NODE_PORTS)


#: Execute-mode env for the HTTP providers (run_build builds the
#: registry before any stage runs; no HTTP call is ever dispatched here).
PROVIDER_ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-ecv1",
    "MIST_TOKEN": "fake-mist-token-ecv1",
    "MIST_ORG_ID": "org-uuid-ecv1",
}

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_LAB = REPO_ROOT / "tests" / "fixtures" / "spr1" / "Yoder-Taylor.unl"


def _readable(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _readable(SOURCE_LAB), reason="source lab fixture missing",
)


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("site_name,filename", [
    ("Spring-Taylor", "Spring-Taylor.unl"),
    ("Spring Taylor é", "Spring%20Taylor%20%C3%A9.unl"),
])
def test_live_lab_node_map_authenticates_and_logs_out(
        monkeypatch: pytest.MonkeyPatch, nested: bool,
        site_name: str, filename: str) -> None:
    for key, value in EVE_ENV.items():
        monkeypatch.setenv(key, value)
    calls: list[tuple[str, str, dict[str, str] | None]] = []
    nodes = {"1": {"id": 1, "name": "node", "template": "silveredge"}}

    def api(method: str, path: str, body: Any = None, *,
            host: str | None = None, cookies: dict[str, str] | None = None
            ) -> tuple[int, Any, tuple[str, ...], dict[str, str]]:
        calls.append((method, path, cookies))
        if path == "/api/auth/login":
            return 200, {"code": 200, "status": "success"}, COOKIE_NAMES, COOKIE_FIXTURES
        if path.endswith("/nodes"):
            return 200, {"data": {"nodes": nodes} if nested else nodes}, (), {}
        return 200, {}, (), {}

    monkeypatch.setattr(eve_start, "api_call", api)
    manifest = spring_manifest()
    manifest["site"]["name"] = site_name
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    assert eve_start.live_lab_node_map(ctx) == nodes
    assert [(method, path) for method, path, _ in calls] == [
        ("POST", "/api/auth/login"),
        ("GET", f"/api/labs/Lab/{filename}/nodes"),
        ("GET", "/api/auth/logout"),
    ]
    assert calls[1][2] == calls[2][2] == COOKIE_FIXTURES


@pytest.mark.parametrize("status,payload", [
    (500, {}), (200, {}), (200, {"data": {"1": None}}),
    (200, {"code": 500, "status": "error", "data": {"1": {}}}),
])
def test_live_lab_node_map_rejects_bad_response_and_logs_out(
        monkeypatch: pytest.MonkeyPatch, status: int, payload: dict[str, Any]) -> None:
    for key, value in EVE_ENV.items():
        monkeypatch.setenv(key, value)
    paths: list[str] = []

    def api(method: str, path: str, body: Any = None, *,
            host: str | None = None, cookies: dict[str, str] | None = None
            ) -> tuple[int, Any, tuple[str, ...], dict[str, str]]:
        paths.append(path)
        if path == "/api/auth/login":
            return 200, {"code": 200, "status": "success"}, COOKIE_NAMES, COOKIE_FIXTURES
        if path.endswith("/nodes"):
            return status, payload, (), {}
        return 200, {}, (), {}

    monkeypatch.setattr(eve_start, "api_call", api)
    ctx = BuildContext.from_manifest(spring_manifest(), source_lab=SOURCE_LAB)
    with pytest.raises(ValueError):
        eve_start.live_lab_node_map(ctx)
    assert paths[-1] == "/api/auth/logout"


# ------------------------------------------------------------- fixtures
def spring_manifest() -> dict[str, Any]:
    """Spring-Taylor shaped manifest (the proven SPR1 build spec)."""
    return {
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


def make_ctx() -> BuildContext:
    return BuildContext.from_manifest(spring_manifest(), source_lab=SOURCE_LAB)


def lab_nodes(*, status: int = 0) -> dict[str, Any]:
    """The ORO1 roster shape (probe 15): ecv01 = id 1, ecv02 = id 6 —
    ids are PER-FILE and the stage must never hardcode them."""
    return {
        "1": {"id": 1, "name": "Spring-Taylor-ecv01", "type": "qemu",
              "template": "silveredge", "console": "telnet", "status": status},
        "6": {"id": 6, "name": "Spring-Taylor-ecv02", "type": "qemu",
              "template": "silveredge", "console": "telnet", "status": status},
        "5": {"id": 5, "name": "Spring-Taylor-vEX", "type": "qemu",
              "template": "vjunosswitch", "console": "telnet", "status": status},
    }


def set_eve_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in EVE_ENV.items():
        monkeypatch.setenv(name, value)


def clear_eve_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*eve_start.API_ENV_VARS, "EVE_SSH_USER", "EVE_SSH_KEY"):
        monkeypatch.delenv(name, raising=False)


def patch_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Neutralize every poll/stagger sleep and record its duration."""
    sleeps: list[float] = []
    monkeypatch.setattr(eve_start.time, "sleep",
                        lambda seconds: sleeps.append(seconds))
    return sleeps


def execute_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads(
        (tmp_path / "out" / "eve-start-execute.json").read_text(
            encoding="utf-8"))


# ---------------------------------------------------------------- fakes
class FakeApi:
    """The web-API seam fake: records every call, scripts the world."""

    def __init__(self, *, nodes: dict[str, Any] | None = None,
                 fail: dict[str, Exception] | None = None) -> None:
        self.nodes = nodes if nodes is not None else lab_nodes()
        self.fail = fail or {}
        self.calls: list[tuple[str, str, Any, dict[str, str]]] = []
        self.starts: list[str] = []

    def __call__(self, method: str, path: str, body: Any = None, *,
                 host: str | None = None,
                 cookies: dict[str, str] | None = None
                 ) -> tuple[int, Any, tuple[str, ...], dict[str, str]]:
        for prefix, error in self.fail.items():
            if path.startswith(prefix):
                raise error
        self.calls.append((method, path, body, dict(cookies or {})))
        if path == "/api/auth/login":
            return (200, {"code": 200, "status": "success",
                          "message": "User logged in (fake)."},
                    COOKIE_NAMES, dict(COOKIE_FIXTURES))
        if path == f"{LAB_API_PATH}/nodes":
            # LIVE-VERIFIED shape (2026-12-08): the node map rides
            # directly under "data", NOT "data.nodes"
            return (200, {"code": 200, "status": "success",
                          "data": self.nodes}, (),
                    dict(cookies or {}))
        if path.endswith("/start"):
            self.starts.append(path)
            # the real api_call merges input cookies into the returned
            # jar — mirror that so the session persists across calls
            return (200, {"code": 200, "status": "success"}, (),
                    dict(cookies or {}))
        if path == "/api/auth/logout":
            return (200, {"code": 200, "status": "success"}, (),
                    dict(cookies or {}))
        raise AssertionError(f"unexpected EVE api path {path!r}")


class FakeSsh:
    """The ssh seam fake: the full-ps liveness read, the phantom-node
    wrapper stop, and the per-node console-port greps."""

    def __init__(self, *, ps: str = "",
                 ports: dict[str, int] | None = None,
                 port_empty_polls: int = 0,
                 fail: dict[str, tuple[int, str, str]] | None = None) -> None:
        self.ps = ps
        self.ports = ports if ports is not None else dict(NODE_PORTS)
        self.port_empty_polls = port_empty_polls
        self.fail = fail or {}
        self.calls: list[str] = []
        self._empty_counts: dict[str, int] = {}

    def __call__(self, command: str, *, timeout: float = 90.0
                 ) -> tuple[int, str, str]:
        self.calls.append(command)
        for prefix, outcome in self.fail.items():
            if command.startswith(prefix):
                return outcome
        if command == FULL_PS_COMMAND:
            # the FULL multi-line ps text (never a wc count): the stage
            # derives both the site-wide summary and the per-node
            # liveness verdict from this text client-side
            return 0, self.ps, ""
        if command.startswith("/opt/unetlab/wrappers/unl_wrapper -a stop "):
            return 0, "stopping node (fake)\n", ""   # reset landed
        if "qemu_wrapper" in command:
            for name, port in self.ports.items():
                if name in command:
                    if self._empty_counts.get(name, 0) < self.port_empty_polls:
                        self._empty_counts[name] = \
                            self._empty_counts.get(name, 0) + 1
                        return 0, "", ""  # wrapper not up yet
                    return (0, f"/opt/unetlab/wrappers/qemu_wrapper "
                               f"-d -s 250 -t {name} -F ... -C {port}\n", "")
            return 0, "", ""  # no line for this node (yet)
        raise AssertionError(f"unexpected ssh command {command!r}")


class _FakeSession:
    def __init__(self, line: str) -> None:
        self._line = line
        self.closed = False
        self.sent: list[str] = []      # [2026-12-08] the console nudge

    def send_line(self, text: str) -> None:
        self.sent.append(text)

    def read_until(self, pattern: str, timeout: float) -> str:
        return self.read_until_any([pattern], timeout)

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        assert any(p in self._line for p in patterns), \
            f"no ready prompt {patterns!r} in {self._line!r}"
        return self._line

    def close(self) -> None:
        self.closed = True


class FakeConsole:
    """The telnet seam fake: scripted refusals then a login prompt."""

    def __init__(self, *, refuse_first: int = 0) -> None:
        self.refuse_first = refuse_first
        self.opens: list[tuple[str, int]] = []
        self._refused = 0

    def __call__(self, host: str, port: int, *,
                 connect_timeout: float = 10.0) -> _FakeSession:
        self.opens.append((host, port))
        if self._refused < self.refuse_first:
            self._refused += 1
            raise ConnectionRefusedError(
                f"console {port} not ready (fake refusal)")
        name = next((node for node, node_port in NODE_PORTS.items()
                     if node_port == port), "silverpeak-a1acd3")
        return _FakeSession(f"{name.replace('-ecv', '-ec')} login:")


def install_seams(monkeypatch: pytest.MonkeyPatch, *,
                  api: FakeApi | None = None,
                  ssh: FakeSsh | None = None,
                  console: FakeConsole | None = None,
                  ) -> tuple[FakeApi, FakeSsh, FakeConsole]:
    api = api or FakeApi()
    ssh = ssh or FakeSsh()
    console = console or FakeConsole()
    monkeypatch.setattr(eve_start, "api_call", api)
    monkeypatch.setattr(eve_start, "ssh_exec", ssh)
    monkeypatch.setattr(eve_start, "open_console", console)
    return api, ssh, console


def no_secrets_anywhere(*texts: str) -> None:
    """The guard: no fixture cookie VALUE, no API password, no host value
    ever reaches a record, summary, or artifact (names are fine)."""
    for text in texts:
        for value in COOKIE_FIXTURES.values():
            assert value not in text
        assert EVE_ENV["EVE_API_PASS"] not in text
        assert EVE_ENV["EVE_API_USER"] not in text
        assert EVE_ENV["EVE_HOST"] not in text


# ------------------------------------------------------------ happy path
@pytest.mark.parametrize("site_name,filename", [
    ("Spring Taylor", "Spring%20Taylor.unl"),
    ("Spring Taylor é", "Spring%20Taylor%20%C3%A9.unl"),
])
def test_spaced_site_uses_encoded_runtime_api_paths(tmp_path, monkeypatch, site_name, filename):
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setitem(globals(), "LAB_API_PATH", f"/api/labs/Lab/{filename}")
    manifest = spring_manifest()
    manifest["site"]["name"] = site_name
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    nodes = lab_nodes()
    for node in nodes.values():
        node["name"] = node["name"].replace("Spring-Taylor", site_name)
    ports = {name.replace("Spring-Taylor", site_name): port
             for name, port in NODE_PORTS.items()}
    api, _, _ = install_seams(monkeypatch, api=FakeApi(nodes=nodes),
                              ssh=FakeSsh(ports=ports))
    result = eve_start.run(ctx, StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert result.ok, result.summary
    paths = [path for _, path, _, _ in api.calls]
    assert f"/api/labs/Lab/{filename}/nodes" in paths
    assert f"/api/labs/Lab/{filename}/nodes/1/start" in paths


def test_execute_happy_path_exact_sequence(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC1: login -> node map -> full-ps evidence -> three staggered start
    GETs in role order -> port discovery -> console probes -> logout;
    EXACT sequence, ids resolved from the node map (never hardcoded)."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api, ssh, console = install_seams(monkeypatch)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == ["eve-start-plan.json",
                                "eve-start-execute.json"]

    # ---- EXACT web-API sequence (method, path, body, cookies) --------
    assert [(m, p) for m, p, _b, _c in api.calls] == [
        ("POST", "/api/auth/login"),
        ("GET", f"{LAB_API_PATH}/nodes"),
        ("GET", f"{LAB_API_PATH}/nodes/1/start"),    # ec01 -> id 1
        ("GET", f"{LAB_API_PATH}/nodes/6/start"),    # ec02 -> id 6
        ("GET", f"{LAB_API_PATH}/nodes/5/start"),    # vex  -> id 5
        ("GET", "/api/auth/logout"),
    ]
    # the login body is the only one carrying credentials, in-process
    method, path, body, cookies = api.calls[0]
    assert body == {"username": EVE_ENV["EVE_API_USER"],
                    "password": EVE_ENV["EVE_API_PASS"], "html5": "0"}
    assert cookies == {}
    # every later call rides the session cookies
    for _m, _p, _b, call_cookies in api.calls[1:]:
        assert call_cookies == COOKIE_FIXTURES

    # ---- stagger: 15 s before ec02's start, 30 s before vEX's ---------
    assert sleeps == [15.0, 30.0]

    # ---- ssh evidence: one full-ps read, one port grep per node ---------
    # (shlex.quote leaves these names unquoted — no shell metacharacters)
    assert ssh.calls == [
        FULL_PS_COMMAND,
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-ecv01 | grep -v grep || true",
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-ecv02 | grep -v grep || true",
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-vEX | grep -v grep || true",
    ]

    # ---- console probes: one per node, in role order ------------------
    assert console.opens == [
        (EVE_ENV["EVE_HOST"], 51701),
        (EVE_ENV["EVE_HOST"], 51702),
        (EVE_ENV["EVE_HOST"], 51703),
    ]

    # ---- ledger: shared record shape, one logout, all ok ----------------
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 14))
    assert [call["method"] for call in calls] == [
        "POST", "GET", "SSH-EXEC", "GET", "GET", "GET",
        "SSH-EXEC", "TELNET", "SSH-EXEC", "TELNET",
        "SSH-EXEC", "TELNET", "GET",
    ]
    assert [call["status"] for call in calls] == [
        "200", "200", "exit 0", "200", "200", "200",
        "exit 0", "login prompt", "exit 0", "login prompt",
        "exit 0", "login prompt", "200",
    ]
    assert all(call["ok"] is True for call in calls)
    assert all(call["stage"] == "eve_start" for call in calls)
    assert all(call["provider"] == "eve" for call in calls)
    # the login record carries the path ONLY — never the body/password
    assert calls[0]["path"] == "/api/auth/login"
    # the telnet record carries the host SCRUBBED (env value blanked)
    assert calls[7]["path"] == f"<EVE_HOST>:51701"

    # ---- execute-only artifact -----------------------------------------
    detail = execute_detail(tmp_path)
    assert detail["code"] == "SPR1"
    assert detail["lab"] == LAB_FILENAME
    assert detail["login"] == {"ok": True,
                               "cookie_names": list(COOKIE_NAMES)}
    assert detail["running_check"] == {"live_process_lines": 0}
    assert detail["started"] == ["ec01", "ec02", "vex"]
    assert detail["already_running"] == []
    assert detail["logout"] == {"ok": True}
    ec01, ec02, vex = detail["nodes"]
    assert ec01 == {
        "role": "ec01", "node_id": 1, "name": "Spring-Taylor-ecv01",
        "template": "silveredge", "api_status_before": 0,
        "already_running": False, "console_port": 51701,
        "port_poll_attempts": 1, "console_ready": True,
        "console_evidence": "Spring-Taylor-ec01 login:",
        "console_poll_attempts": 1,
    }
    assert ec02["node_id"] == 6 and ec02["start_delay_s"] == 15.0
    assert vex["node_id"] == 5 and vex["start_delay_s"] == 30.0
    assert vex["template"] == "vjunosswitch"

    # ---- summary ---------------------------------------------------------
    assert result.summary.startswith(f"lab boot plan for {LAB_FILENAME}: ec01")
    assert "started ec01, ec02, vex" in result.summary
    assert "Spring-Taylor-ecv01:51701" in result.summary
    assert "every console ready at a login prompt" in result.summary

    # ---- AC6: cookie-absence guard — VALUES never recorded --------------
    no_secrets_anywhere(json.dumps(io.calls), result.summary,
                        json.dumps(detail))
    for artifact in (tmp_path / "out").glob("*.json"):
        no_secrets_anywhere(artifact.read_text(encoding="utf-8"))
    # cookie NAMES are recorded by design (they are not secrets)
    assert "PHPSESSID" in json.dumps(detail)


# ------------------------------------------------- idempotent re-run
def test_execute_nodes_already_up_zero_start_calls(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC2: every node carries ITS OWN process line in the full-ps read
    -> ZERO start calls and zero stagger sleeps — but console readiness
    is STILL verified and reported ``already_running`` per node."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))
    ssh = FakeSsh(ps=ALL_LIVE_PS)
    api, ssh, console = install_seams(
        monkeypatch, api=api, ssh=ssh, console=FakeConsole())
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    # zero writes: login -> node map -> logout only
    assert [(m, p) for m, p, _b, _c in api.calls] == [
        ("POST", "/api/auth/login"),
        ("GET", f"{LAB_API_PATH}/nodes"),
        ("GET", "/api/auth/logout"),
    ]
    assert api.starts == []
    assert sleeps == []          # no start -> no stagger
    # console readiness still verified for every node
    assert len(console.opens) == 3
    assert ssh.calls[0] == FULL_PS_COMMAND
    assert len(ssh.calls) == 4   # full-ps + one port grep per node
    # no phantom reset was needed: every node really is running
    assert not any("unl_wrapper" in c for c in ssh.calls)
    detail = execute_detail(tmp_path)
    assert detail["started"] == []
    assert detail["already_running"] == ["ec01", "ec02", "vex"]
    assert detail["running_check"] == {"live_process_lines": 3}
    assert all(node["console_ready"] for node in detail["nodes"])
    assert "already running, start skipped: ec01, ec02, vex" \
        in result.summary
    no_secrets_anywhere(json.dumps(io.calls), result.summary,
                        json.dumps(detail))


def test_process_line_alone_decides_liveness(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Process evidence is ground truth in BOTH directions: a node
    whose OWN line is present is already_running even when the API
    still reports status 0 (the API lags), so a live box is never
    re-started — and the site-wide line count never decides alone."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=0))   # API behind the host
    api, ssh, _console = install_seams(
        monkeypatch, api=api, ssh=FakeSsh(ps=ALL_LIVE_PS))
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    assert api.starts == []
    assert not any("unl_wrapper" in c for c in ssh.calls)
    assert sleeps == []
    detail = execute_detail(tmp_path)
    assert detail["started"] == []
    assert detail["already_running"] == ["ec01", "ec02", "vex"]
    assert detail["phantom_resets"] == []
    assert all(node["api_status_before"] == 0 for node in detail["nodes"])
    assert all(node["already_running"] is True for node in detail["nodes"])


def test_execute_status_two_without_process_line_resets_then_starts(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """API status 2 alone is NEVER authoritative: with no process line
    for a node the start GET is still issued — after the ONE
    deterministic phantom reset (host wrapper stop over ssh), because
    the web start GET is a silent no-op on that state (live ORO1
    2026-12-11: HTTP 200 "Node started (80049)", zero effect) and the
    web stop GET answers 400/60027."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))
    api, ssh, _console = install_seams(monkeypatch, api=api, ssh=FakeSsh())
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    assert len(api.starts) == 3
    # exact ssh strings: the full-ps read, then one wrapper stop per
    # phantom node (id from the node map), then one port grep per node
    assert ssh.calls == [
        FULL_PS_COMMAND,
        wrapper_stop(1), wrapper_stop(6), wrapper_stop(5),
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-ecv01 | grep -v grep || true",
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-ecv02 | grep -v grep || true",
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-vEX | grep -v grep || true",
    ]
    # the stagger still spaces only the START calls
    assert sleeps == [15.0, 30.0]
    detail = execute_detail(tmp_path)
    assert detail["started"] == ["ec01", "ec02", "vex"]
    assert detail["already_running"] == []
    assert detail["phantom_resets"] == ["ec01", "ec02", "vex"]
    assert all(node["phantom_reset"] is True for node in detail["nodes"])
    assert all(node["api_status_before"] == 2 for node in detail["nodes"])
    assert "phantom status 2 reset via wrapper stop before start" \
        in result.summary


# ------------------------------------------------ phantom-status recovery
def test_vex_phantom_with_ecs_running_recovers_and_goes_green(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-11 ORO1 incident, run ce0cfd999ebe] REGRESSION: the vEX
    reported api status 2 while carrying NO qemu process and the two
    EC-Vs really were running.  The old site-wide stem count let the
    live EC-Vs mask the dead vEX (classified already_running, no start
    GET) and the run then died in port discovery on grep's exit 1.
    Per-node liveness now sends the phantom through wrapper stop ->
    start GET -> port poll -> console probe, and the build goes green."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))
    ssh = FakeSsh(ps=ps_world("Spring-Taylor-ecv01",
                              "Spring-Taylor-ecv02"))   # no vEX line
    api, ssh, console = install_seams(monkeypatch, api=api, ssh=ssh)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    # ONLY the phantom node was started — the live EC-Vs were skipped
    assert api.starts == [f"{LAB_API_PATH}/nodes/5/start"]
    # exact ssh strings: full-ps, the wrapper stop for node 5 (id from
    # the node map), then one port grep per node
    assert ssh.calls == [
        FULL_PS_COMMAND,
        wrapper_stop(5),
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-ecv01 | grep -v grep || true",
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-ecv02 | grep -v grep || true",
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-vEX | grep -v grep || true",
    ]
    # the only stagger sleep is the vEX's 30 s — the EC-Vs never started
    assert sleeps == [30.0]
    # ledger order: login, map, ps, wrapper stop, start, ports/telnet,
    # logout
    assert [c["method"] for c in io.calls] == [
        "POST", "GET", "SSH-EXEC", "SSH-EXEC", "GET",
        "SSH-EXEC", "TELNET", "SSH-EXEC", "TELNET",
        "SSH-EXEC", "TELNET", "GET",
    ]
    detail = execute_detail(tmp_path)
    assert detail["started"] == ["vex"]
    assert detail["already_running"] == ["ec01", "ec02"]
    assert detail["phantom_resets"] == ["vex"]
    assert detail["running_check"] == {"live_process_lines": 2}
    ec01, ec02, vex = detail["nodes"]
    assert ec01["already_running"] is True and "phantom_reset" not in ec01
    assert ec02["already_running"] is True and "phantom_reset" not in ec02
    assert vex["node_id"] == 5 and vex["api_status_before"] == 2
    assert vex["phantom_reset"] is True and vex["already_running"] is False
    assert vex["console_ready"] is True and vex["console_port"] == 51703
    # the run really reached every console before declaring success
    assert len(console.opens) == 3
    assert "phantom status 2 reset via wrapper stop before start: vex" \
        in result.summary
    no_secrets_anywhere(json.dumps(io.calls), result.summary,
                        json.dumps(detail))


def test_foreign_bare_vex_line_does_not_satisfy_liveness(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Liveness is substring membership of the EXACT node name: a
    foreign bare ``vEX`` process line (another lab's node) never
    satisfies this site's ``Spring-Taylor-vEX``, so the phantom reset
    still fires instead of reading the box as up."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))
    foreign = (ps_world("Spring-Taylor-ecv01", "Spring-Taylor-ecv02")
               + "/opt/unetlab/wrappers/qemu_wrapper -d -s 250 -t vEX "
                 "-F /opt/unetlab/qemu/vEX.xml -C 45800\n")
    api, ssh, _console = install_seams(
        monkeypatch, api=api, ssh=FakeSsh(ps=foreign))
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    assert api.starts == [f"{LAB_API_PATH}/nodes/5/start"]
    assert ssh.calls[0] == FULL_PS_COMMAND
    assert ssh.calls[1] == wrapper_stop(5)
    assert sleeps == [30.0]
    detail = execute_detail(tmp_path)
    assert detail["already_running"] == ["ec01", "ec02"]
    assert detail["phantom_resets"] == ["vex"]
    # the foreign line is not this site's evidence either
    assert detail["running_check"] == {"live_process_lines": 2}
    no_secrets_anywhere(json.dumps(io.calls), result.summary,
                        json.dumps(detail))


# -------------------------------------------------------- dry-run parity
def test_dry_run_byte_identical_zero_calls(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC3: dry run writes the plan artifact unconditionally, makes
    ZERO calls (env unset, seams installed — never reached), and two
    runs produce byte-identical artifacts."""
    clear_eve_env(monkeypatch)
    api, ssh, console = install_seams(monkeypatch)
    outs = []
    for run in ("a", "b"):
        out = tmp_path / run
        io = StageIO(dry_run=True, out_dir=out)
        result = eve_start.run(make_ctx(), io)
        assert result.ok, result.summary
        assert result.artifacts == ["eve-start-plan.json"]
        assert io.calls == []
        outs.append((out / "eve-start-plan.json").read_bytes())
    assert outs[0] == outs[1]   # byte-identical dry-run output
    assert api.calls == [] and ssh.calls == [] and console.opens == []
    assert not (tmp_path / "a" / "eve-start-execute.json").exists()


def test_dry_run_with_env_set_still_never_connects(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dry run never reads EVE env — a fully-set execute env changes
    nothing on the dry-run path (env access is execute-block only)."""
    set_eve_env(monkeypatch)
    api, ssh, console = install_seams(monkeypatch)
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    assert io.calls == []
    assert api.calls == [] and ssh.calls == [] and console.opens == []


def test_plan_artifact_shape(tmp_path: Path) -> None:
    """The plan is ctx-derived and names the resolution rules, stagger,
    and budgets — the reviewer's dry-run contract."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    eve_start.run(make_ctx(), io)
    plan = json.loads(
        (tmp_path / "out" / "eve-start-plan.json").read_text(
            encoding="utf-8"))
    assert plan["site"] == "SPR1"
    assert plan["lab"] == LAB_FILENAME
    assert plan["roles"] == ["ec01", "ec02", "vex"]
    assert plan["node_resolution"]["ec01"] == {
        "template": "silveredge", "name_pattern": "ec[v]?01"}
    assert plan["node_resolution"]["vex"]["template"] == "vjunosswitch"
    assert plan["start_stagger_s"] == {"ec02": 15.0, "vex": 30.0}
    assert plan["port_discovery"]["budget_s"] == 180.0
    assert plan["console_ready"]["wait_for"] == "login:"
    assert plan["env_required"] == ["EVE_HOST", "EVE_API_USER",
                                    "EVE_API_PASS", "EVE_SSH_USER",
                                    "EVE_SSH_KEY"]
    assert "never hardcoded" in plan["node_ids"]


# ------------------------------------------------------ failure at call N
def test_execute_login_401_maps_auth_error(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC4: a 401 login maps to AuthError; the failed call is marked,
    nothing else dispatched (no session to release — zero logout)."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    api = FakeApi(fail={"/api/auth/login": AuthError(
        401, "POST", f"https://{EVE_ENV['EVE_HOST']}/api/auth/login",
        "invalid credentials")})
    api, _ssh, _console = install_seams(monkeypatch, api=api)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("AuthError:")
    assert "HTTP 401" in result.summary
    assert api.calls == []          # the fake raises before recording;
    calls = io.calls                # the LEDGER is the evidence
    assert calls[0]["status"] == "failed" and calls[0]["ok"] is False
    assert "HTTP 401" in calls[0]["error"]
    assert not (tmp_path / "out" / "eve-start-execute.json").exists()
    assert (tmp_path / "out" / "eve-start-plan.json").exists()  # kept
    no_secrets_anywhere(result.summary, json.dumps(calls))


def test_execute_start_504_maps_server_error_and_releases_session(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC4: a 504 on the FIRST start maps to ServerError; prior calls
    landed ok, the failed call is marked, and the session is STILL
    released (logout lands in the ledger after the failure)."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    api = FakeApi(fail={f"{LAB_API_PATH}/nodes/1/start": ServerError(
        504, "GET", f"https://{EVE_ENV['EVE_HOST']}/nodes/1/start",
        "gateway timeout")})
    api, ssh, _console = install_seams(monkeypatch, api=api)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ServerError:")
    assert "HTTP 504" in result.summary
    # calls: login, node map, full-ps evidence, failed start, logout
    assert [(c["method"], c["path"]) for c in io.calls] == [
        ("POST", "/api/auth/login"),
        ("GET", f"{LAB_API_PATH}/nodes"),
        ("SSH-EXEC", FULL_PS_COMMAND),
        ("GET", f"{LAB_API_PATH}/nodes/1/start"),
        ("GET", "/api/auth/logout"),
    ]
    assert [c["ok"] for c in io.calls] == [True, True, True, False, True]
    assert io.calls[3]["status"] == "failed"
    assert "HTTP 504" in io.calls[3]["error"]
    # only the first start was attempted (never retried, never batched)
    # — the fake raises before recording, so the ledger is the evidence;
    # the fake's own log: login, node map, and the finally-logout
    assert api.starts == [] and len(api.calls) == 3
    assert not (tmp_path / "out" / "eve-start-execute.json").exists()
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


def test_execute_build_failure_skips_later_stages(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC4 (build level): a failed eve_start stops the run — later
    stages land in stages_skipped, the ledger rides report.json, and
    no secret reaches the report."""
    set_eve_env(monkeypatch)
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    patch_sleep(monkeypatch)
    install_seams(monkeypatch, api=FakeApi(fail={
        f"{LAB_API_PATH}/nodes/1/start": ServerError(
            504, "GET", f"https://{EVE_ENV['EVE_HOST']}/nodes/1/start",
            "gateway timeout")}))

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(spring_manifest()),
                             encoding="utf-8")
    exit_code, report = build_site.run_build(
        manifest_path, tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB,
        stages="eve_start,console_plan",
    )

    assert exit_code == 1 and report["ok"] is False
    assert report["stages_run"] == ["eve_start"]
    assert report["stages_skipped"] == ["console_plan"]
    assert report["landed_calls"] == 4     # login, nodes, full-ps, logout
    assert report["failed_calls"] == 1
    assert all(call["stage"] == "eve_start" for call in report["calls"])
    stage = report["stages"][0]
    assert stage["ok"] is False
    assert stage["summary"].startswith("ServerError:")
    no_secrets_anywhere(json.dumps(report))


# --------------------------------------------------------- missing env
def test_execute_missing_env_before_any_transport(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC5: no EVE_API_PASS -> legible ConfigMissingError naming the
    var BEFORE any transport call (the seams are never reached)."""
    set_eve_env(monkeypatch)
    monkeypatch.delenv("EVE_API_PASS")
    api, ssh, console = install_seams(monkeypatch)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ConfigMissingError:")
    assert "config-missing" in result.summary
    assert "'eve_api'" in result.summary
    assert "EVE_API_PASS" in result.summary
    assert "EVE_API_USER" not in result.summary   # names ONLY the missing
    assert api.calls == [] and ssh.calls == [] and console.opens == []
    assert io.calls == []
    assert not (tmp_path / "out" / "eve-start-execute.json").exists()
    assert (tmp_path / "out" / "eve-start-plan.json").exists()


def test_api_env_gate_shapes() -> None:
    """The env gate names every missing var; a full env passes through."""
    from pipeline.http import ConfigMissingError

    with pytest.raises(ConfigMissingError) as excinfo:
        eve_start._api_env({})
    assert excinfo.value.provider == "eve_api"
    assert excinfo.value.missing == ("EVE_HOST", "EVE_API_USER",
                                     "EVE_API_PASS")
    with pytest.raises(ConfigMissingError) as excinfo:
        eve_start._api_env({"EVE_HOST": "eve", "EVE_API_PASS": "pw"})
    assert excinfo.value.missing == ("EVE_API_USER",)
    assert eve_start._api_env({
        "EVE_HOST": " eve ", "EVE_API_USER": "user",
        "EVE_API_PASS": "pw",
    }) == ("eve", "user", "pw")


# ---------------------------------------------- probe resilience (polls)
def test_console_port_polls_until_found(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """E6 polling: the first ps answer is empty (wrapper still booting)
    -> the port is re-read after the interval, never cached or guessed."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))   # up: no stagger sleeps
    install_seams(monkeypatch, api=api,
                  ssh=FakeSsh(ps=ALL_LIVE_PS, port_empty_polls=1))
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    assert sleeps == [10.0, 10.0, 10.0]   # one port retry per node
    detail = execute_detail(tmp_path)
    assert [node["port_poll_attempts"] for node in detail["nodes"]] \
        == [2, 2, 2]
    assert [node["console_port"] for node in detail["nodes"]] \
        == [51701, 51702, 51703]


def test_port_poll_retries_within_budget_until_line_appears(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """E6 regression (the ORIGINAL crash): the port grep's no-match
    answer is exit 0 + empty (``|| true``) instead of grep's exit 1,
    so the budget loop actually polls — two empty readings per node,
    then the line appears, and the run stays green."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))
    api, ssh, _console = install_seams(
        monkeypatch, api=api,
        ssh=FakeSsh(ps=ALL_LIVE_PS, port_empty_polls=2))
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    assert sleeps == [10.0] * 6        # two port retries per node
    detail = execute_detail(tmp_path)
    assert [node["port_poll_attempts"] for node in detail["nodes"]] \
        == [3, 3, 3]
    assert [node["console_port"] for node in detail["nodes"]] \
        == [51701, 51702, 51703]
    # every port grep carries `|| true` — the empty reading is a poll,
    # never an ssh refusal
    port_calls = [c for c in ssh.calls if "grep -F --" in c]
    assert len(port_calls) == 9   # three polls per node
    assert all(c.endswith("| grep -v grep || true") for c in port_calls)


def test_console_probe_retries_after_refused_connect(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """E7 polling: refused telnet connects (node still booting) retry
    within budget until the login landmark appears."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))
    console = FakeConsole(refuse_first=2)
    install_seams(monkeypatch, api=api, ssh=FakeSsh(ps=ALL_LIVE_PS),
                  console=console)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    # 2 refused opens for ec01, then one successful open per node
    assert len(console.opens) == 5
    assert console.opens[:3] == [(EVE_ENV["EVE_HOST"], 51701)] * 3
    assert sleeps == [15.0, 15.0]          # two refused -> two waits
    detail = execute_detail(tmp_path)
    assert detail["nodes"][0]["console_poll_attempts"] == 3
    assert detail["nodes"][0]["console_ready"] is True
    assert detail["nodes"][0]["console_evidence"] \
        == "Spring-Taylor-ec01 login:"
    # one ledger record per node, marked ok on the successful retry
    telnet_records = [c for c in io.calls if c["method"] == "TELNET"]
    assert [r["ok"] for r in telnet_records] == [True, True, True]


def test_console_probe_accepts_authenticated_prompt(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-08 live evidence, runs c73aab43/32be3e7b] A console
    left AUTHENTICATED by an earlier run's session (operator '> ',
    privileged '# ', or configure '(config)#') is MORE ready than a
    fresh getty: the probe accepts it on poll 1 instead of burning
    the whole 1800s budget demanding a login prompt the box will
    never print again."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))
    # every console answers the nudge with a PRIVILEGED prompt: a
    # FakeConsole subclass whose sessions carry the '# ' line
    class _PrivConsole(FakeConsole):
        def __call__(self, host: str, port: int, *,
                     connect_timeout: float = 10.0) -> _FakeSession:
            self.opens.append((host, port))
            return _FakeSession("silverpeak-9dff98 # ")
    priv = _PrivConsole()
    install_seams(monkeypatch, api=api, ssh=FakeSsh(ps=ALL_LIVE_PS),
                  console=priv)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    assert all(n["console_ready"] is True for n in detail["nodes"])
    assert all(n["console_poll_attempts"] == 1 for n in detail["nodes"])
    telnet_records = [c for c in io.calls if c["method"] == "TELNET"]
    assert [r["status"] for r in telnet_records] \
        == ["authenticated prompt"] * 3


def test_port_budget_expiry_fails_loudly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Budget expiry on port discovery is a LOUD failure with the
    diagnostics the spec demands — never a silent 'not ready'."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(eve_start, "PORT_POLL_BUDGET_S", 0.0)
    api = FakeApi()
    console = FakeConsole()
    _api, _ssh, console = install_seams(
        monkeypatch, api=api, ssh=FakeSsh(ports={}), console=console)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "never appeared in qemu_wrapper ps" in result.summary
    assert "the start likely failed" in result.summary
    assert "Spring-Taylor-ecv01" in result.summary   # names the node
    # the poll loop really RAN on exit-0 empty readings (budget 0 -> one
    # poll per node attempt) — an ssh refusal would read very differently
    assert _ssh.calls == [
        FULL_PS_COMMAND,
        "ps -eo args | grep qemu_wrapper | grep -F -- "
        "Spring-Taylor-ecv01 | grep -v grep || true",
    ]
    assert "ssh command failed" not in result.summary
    # the console probe never ran for the unresolved node
    assert console.opens == []
    assert not (tmp_path / "out" / "eve-start-execute.json").exists()


def test_console_budget_expiry_names_the_cpu_check(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A silent console is never concluded 'hung' from silence alone:
    the failure text names the qemu-CPU spin check (pitfalls #25)."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(eve_start, "CONSOLE_POLL_BUDGET_S", 0.0)

    class _DeadConsole:
        opens: list[tuple[str, int]] = []

        def __call__(self, host: str, port: int, *,
                     connect_timeout: float = 10.0) -> None:
            self.opens.append((host, port))
            raise TimeoutError("console silent (fake)")

    console = _DeadConsole()
    install_seams(monkeypatch, api=FakeApi(nodes=lab_nodes(status=2)),
                  ssh=FakeSsh(ps=ALL_LIVE_PS), console=console)  # type: ignore[arg-type]
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert "never reached a login prompt" in result.summary
    assert "silence alone is NOT" in result.summary
    assert "150-180% = spin" in result.summary
    telnet_records = [c for c in io.calls if c["method"] == "TELNET"]
    assert telnet_records[0]["status"] == "console-timeout"
    assert telnet_records[0]["ok"] is False


# ------------------------------------------------- node resolution rules
@pytest.mark.parametrize("node_prefix", ["Straße-Taylor", "STRASSE-TAYLOR"])
def test_unicode_site_name_resolves_both_ha_roles(node_prefix: str) -> None:
    nodes = {
        "1": {"id": 1, "name": f"{node_prefix}-ec01", "template": "silveredge"},
        "6": {"id": 6, "name": f"{node_prefix}-ec02", "template": "silveredge"},
    }
    resolved = eve_start._resolve_targets(nodes, ["ec01", "ec02"], "Straße-Taylor")
    assert resolved["ec01"]["id"] == 1
    assert resolved["ec02"]["id"] == 6


def test_site_name_containing_role_boots_both_ecs(tmp_path, monkeypatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setitem(globals(), "LAB_API_PATH", "/api/labs/Lab/EC02-West.unl")
    manifest = spring_manifest()
    manifest["site"]["name"] = "EC02-West"
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    nodes = lab_nodes()
    names = {"1": "EC02-West-ec01", "6": "EC02-West-ec02",
             "5": "EC02-West-vEX"}
    for node_id, name in names.items():
        nodes[node_id]["name"] = name
    ports = {names["1"]: 51701, names["6"]: 51702, names["5"]: 51703}
    api, _, _ = install_seams(monkeypatch, api=FakeApi(nodes=nodes),
                              ssh=FakeSsh(ports=ports))
    result = eve_start.run(ctx, StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert result.ok, result.summary
    assert api.starts == [f"{LAB_API_PATH}/nodes/{node_id}/start"
                          for node_id in (1, 6, 5)]


def test_resolve_targets_never_hardcodes_ids() -> None:
    """ORO1 shape (ecv01=1, ecv02=6) AND a different per-file id layout
    both resolve by template + name — ids are per-file, never baked in."""
    oro1 = eve_start._resolve_targets(lab_nodes(), ["ec01", "ec02", "vex"])
    assert (oro1["ec01"]["id"], oro1["ec02"]["id"], oro1["vex"]["id"]) \
        == (1, 6, 5)
    other = {
        "9": {"id": 9, "name": "Spring-Taylor-ecv01",
              "template": "silveredge", "status": 0},
        "2": {"id": 2, "name": "Spring-Taylor-ecv02",
              "template": "silveredge", "status": 0},
        "4": {"id": 4, "name": "Spring-Taylor-vEX",
              "template": "vjunosswitch", "status": 0},
    }
    resolved = eve_start._resolve_targets(other, ["ec01", "ec02", "vex"])
    assert (resolved["ec01"]["id"], resolved["ec02"]["id"],
            resolved["vex"]["id"]) == (9, 2, 4)


def test_resolve_targets_refuses_ambiguity() -> None:
    """Two silveredge nodes the name patterns cannot tell apart -> a
    LOUD refusal, never a guess (guessing would boot the wrong node)."""
    nodes = {
        "1": {"id": 1, "name": "Spring-Taylor-edgeA",
              "template": "silveredge"},
        "2": {"id": 2, "name": "Spring-Taylor-edgeB",
              "template": "silveredge"},
        "3": {"id": 3, "name": "Spring-Taylor-vEX",
              "template": "vjunosswitch"},
    }
    with pytest.raises(ValueError, match="refusing to guess"):
        eve_start._resolve_targets(nodes, ["ec01", "ec02", "vex"])
    both = {
        "1": {"id": 1, "name": "x-ecv01", "template": "silveredge"},
        "2": {"id": 2, "name": "y-ecv01", "template": "silveredge"},
        "3": {"id": 3, "name": "vEX", "template": "vjunosswitch"},
    }
    with pytest.raises(ValueError, match="refusing to guess"):
        eve_start._resolve_targets(both, ["ec01", "ec02", "vex"])


def test_resolve_targets_missing_role_refuses() -> None:
    """No vjunosswitch in the lab map -> a loud, informative refusal."""
    nodes = {
        "1": {"id": 1, "name": "Spring-Taylor-ecv01",
              "template": "silveredge"},
    }
    with pytest.raises(ValueError, match="no 'vjunosswitch' node"):
        eve_start._resolve_targets(nodes, ["ec01", "vex"])


def test_resolve_targets_standalone_single_ec() -> None:
    """A standalone lab carries ONE silveredge node: role ec01 resolves
    without any name ambiguity (vEX still resolves by template)."""
    nodes = {
        "7": {"id": 7, "name": "Weird-Edge-Name", "template": "silveredge"},
        "8": {"id": 8, "name": "Spring-Taylor-vEX",
              "template": "vjunosswitch"},
    }
    resolved = eve_start._resolve_targets(nodes, ["ec01", "vex"])
    assert resolved["ec01"]["id"] == 7
    assert resolved["vex"]["id"] == 8


# ------------------------------------------------------------- helpers
def test_ps_evidence_ssh_failure_fails_loudly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A REAL ssh failure on the full-ps read (exit 2 — a transport
    error, not grep's exit 1 which ``|| true`` absorbs) refuses loudly:
    _ssh keeps its nonzero-refusal semantics, nothing is classified
    'down', and no start GET is issued against an unreadable host."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    api = FakeApi(nodes=lab_nodes(status=2))
    api, ssh, _console = install_seams(monkeypatch, api=api, ssh=FakeSsh(
        fail={FULL_PS_COMMAND: (2, "", "ps: connection reset by peer")}))
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "ssh command failed (exit 2)" in result.summary
    assert FULL_PS_COMMAND in result.summary
    assert "connection reset" in result.summary
    # refused on the very first probe: no stop, no start, no ports
    assert ssh.calls == [FULL_PS_COMMAND]
    assert api.starts == []
    assert io.calls[2]["method"] == "SSH-EXEC"
    assert io.calls[2]["status"] == "exit 2" and io.calls[2]["ok"] is False
    assert not (tmp_path / "out" / "eve-start-execute.json").exists()
    no_secrets_anywhere(result.summary, json.dumps(io.calls))


def test_login_success_without_cookies_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A login that sets no session cookies cannot drive the node-map
    call — refuse legibly instead of proceeding cookie-less."""

    class _NoCookieApi(FakeApi):
        def __call__(self, method: str, path: str, body: Any = None, *,
                     host: str | None = None,
                     cookies: dict[str, str] | None = None
                     ) -> tuple[int, Any, tuple[str, ...], dict[str, str]]:
            for prefix, error in self.fail.items():
                if path.startswith(prefix):
                    raise error
            self.calls.append((method, path, body, dict(cookies or {})))
            if path == "/api/auth/login":
                return (200, {"code": 200, "status": "success"}, (), {})
            return super().__call__(method, path, body, host=host,
                                    cookies=cookies)

    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    api = _NoCookieApi()
    install_seams(monkeypatch, api=api)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert "set no session cookies" in result.summary
    assert "PHPSESSID" in result.summary
    assert len(api.calls) == 1          # login only — nothing continued


def test_nested_node_map_shape_still_resolves(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-08 live post-mortem] The LIVE-verified shape is the node
    map DIRECTLY under ``data``; an edition that nests it under
    ``data.nodes`` must still resolve (tolerant fallback), never read as
    an empty map."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)

    class _NestedMapApi(FakeApi):
        def __call__(self, method: str, path: str, body: Any = None, *,
                     host: str | None = None,
                     cookies: dict[str, str] | None = None
                     ) -> tuple[int, Any, tuple[str, ...], dict[str, str]]:
            status, payload, names, jar = super().__call__(
                method, path, body, host=host, cookies=cookies)
            if path.endswith("/nodes"):
                payload = {**payload, "data": {"nodes": payload["data"]}}
            return status, payload, names, jar

    api, ssh, console = install_seams(monkeypatch, api=_NestedMapApi())
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    assert [node["role"] for node in detail["nodes"]] == \
        ["ec01", "ec02", "vex"]
    assert [node["node_id"] for node in detail["nodes"]] == [1, 6, 5]


@pytest.mark.parametrize(
    "bad_id",
    [
        "3; id", "3 ", " 3", "3\n", "-1", "+3", "0", "03", "../3",
        "3&&whoami", True, False, 0, -2, 3.0, None, "", "three",
    ],
)
def test_wrapper_stop_command_rejects_noncanonical_node_ids(
        bad_id: Any) -> None:
    with pytest.raises(ValueError, match="invalid EVE node id"):
        eve_start.wrapper_stop_command(
            LAB_REMOTE_PATH, bad_id)


def test_wrapper_stop_command_accepts_canonical_ids() -> None:
    for good in (3, "3"):
        command = eve_start.wrapper_stop_command(
            LAB_REMOTE_PATH, good)
        assert " -D 3 " in command
        assert command.endswith(" -m 1")


@pytest.mark.parametrize("bad_key,bad_value", [("6", "6; id"), ("5", "5; id")])
def test_hostile_later_node_id_is_rejected_before_any_mutation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        bad_key: str, bad_value: str) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    nodes = lab_nodes(status=2)
    nodes[bad_key]["id"] = bad_value
    api, ssh, _console = install_seams(
        monkeypatch, api=FakeApi(nodes=nodes), ssh=FakeSsh())
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert "invalid EVE node id" in result.summary
    assert not any("unl_wrapper" in c for c in ssh.calls)
    assert not any(path.endswith("/start") for _m, path, _b, _c in api.calls)
    assert api.calls[-1][1] == "/api/auth/logout"


def test_hostile_node_map_id_is_rejected_before_ssh_or_start(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    nodes = lab_nodes(status=2)
    nodes["1"]["id"] = "1; id"
    api, ssh, _console = install_seams(
        monkeypatch, api=FakeApi(nodes=nodes), ssh=FakeSsh())
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert "invalid EVE node id" in result.summary
    assert not any("unl_wrapper" in c for c in ssh.calls)
    assert not any("/nodes/" in path and path.endswith("/start")
                   for _m, path, _b, _c in api.calls)
    assert api.calls[-1][1] == "/api/auth/logout"


def test_empty_node_map_refuses_with_eve_lab_hint(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty node map means the lab is not on the EVE host (the
    ORO1 out-of-band delete, spec probe 14) — say so, pointing at
    eve_lab's re-upload as the idempotent path."""

    class _EmptyMapApi(FakeApi):
        def __call__(self, method: str, path: str, body: Any = None, *,
                     host: str | None = None,
                     cookies: dict[str, str] | None = None
                     ) -> tuple[int, Any, tuple[str, ...], dict[str, str]]:
            if path.endswith("/nodes"):
                self.calls.append((method, path, body, dict(cookies or {})))
                return (200, {"code": 200, "status": "success",
                              "data": {}}, (), {})
            return super().__call__(method, path, body, host=host,
                                    cookies=cookies)

    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    api = _EmptyMapApi()
    install_seams(monkeypatch, api=api)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_start.run(make_ctx(), io)

    assert result.ok is False
    assert f"node map for {LAB_FILENAME} came back empty" in result.summary
    assert "run eve_lab first" in result.summary
    # the session was still released
    assert api.calls[-1][1] == "/api/auth/logout"
