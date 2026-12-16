"""mac_assign execute — ECOS interface-MAC assignment as a CONSOLE flow
on the BARE appliance (Greg's live-calibrated recipe, 2026-12-11).

Mocked seams ONLY: the console machinery is ecv_register's own (the
stage imports ``_console_login`` / ``READ_PROMPTS`` and calls
``ecv_register.ssh_exec`` + ``ecv_register.open_console``),
so the seams are patched ONCE on ``ecv_register`` — one login ladder,
one set of fakes, no duplicated ladder.  The only Orchestrator call is
the appliance-tree credential read; its fake returns no credential by
default so the cold-box factory path remains the baseline.

The ``show interfaces`` fixture text is the LIVE captured format (a
fresh ec02, ``Interface <name> state`` headers with indented fields) —
the imagined ``Interface: <name>`` header the parser was first
calibrated against is gone.

Covered here:

1. dry-run parity — ``mac-assign.json`` plan, ZERO calls;
2. the full flow — every target Unassigned -> login -> ONE
   ``show interfaces`` -> configure -> one ``interface <if> mac address
   <pool-mac>`` write per target -> ``write memory`` -> ``reboot
   noconfirm`` -> the reboot banner -> the SAME port back at ``login:``
   -> re-login -> ``show interfaces`` verify (EXACT line sequence +
   ledger);
3. partial state — mgmt0 already set (live ec01 shape) -> only the
   missing three are written and the FIXED positional map does NOT
   shift (lan0=eth1, wan0=eth2, wan1=eth3);
4. fast path — every target already carries a valid MAC -> zero writes,
   no save, no reboot, zero sleeps;
5. loud failures naming the box AND the phase — a pool that cannot
   positionally cover the missing targets refuses BEFORE configure; a
   console that never returns to ``login:`` fails in the ``reboot``
   phase; a readback that still shows ``Unassigned`` fails in the
   ``verify`` phase;
6. standalone — enrollment gate and console flow assign the three
   deployment targets, save, reboot and verify;
7. the two LIVE read fixes (run 4ab5556e): every login's
   stale-prompt drain read (nudge + read, so a console already at
   ``#`` cannot hand its residual prompt to ``show interfaces``), and
   the 180 s streaming cap carried by BOTH ``show interfaces`` reads
   while every other read keeps the shared 20 s budget;
8. the drain's off-by-one (runs 196a7580 / d390059d): the drain's
   nudge manufactures a prompt P2 that SURVIVES the drain, so the
   show read is a LOOP that re-reads a prompt-only chunk (extra read,
   no re-send) until a real block header arrives — happy-path scripts
   are unchanged, only the timeout assertions became ranges (the loop
   passes the REMAINING 180 s budget, not the full 180.0).
"""
from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ConfigMissingError, ExecuteHttp, Provider
from pipeline.stages import StageIO, ecv_register, mac_assign

ORCH_BASE = "https://orch.example/gms/rest"

#: Obviously-fake EVE ssh transport env — a PATH, never a value; the
#: ledger record scrubs the host into ``<EVE_HOST>``.
EVE_ENV: dict[str, str] = {
    "EVE_HOST": "eve-host-fake-macassign",
    "EVE_SSH_USER": "root",
    "EVE_SSH_KEY": "/keys/fake-ed25519-macassign",
}

NODE_PORTS: dict[str, int] = {
    "Spring-Taylor-ec01": 51701,
    "Spring-Taylor-ec02": 51702,
}
LAB_NODE_PORTS: dict[str, int] = {
    "Spring-Taylor-ecv01": 51701,
    "Spring-Taylor-ecv02": 51702,
}
WRAPPER_PATH = "/opt/unetlab/wrappers/qemu_wrapper"


def wrapper_record(*argv: str, pid: str = "1234") -> str:
    return "\x1f".join((pid, WRAPPER_PATH, *argv)) + "\n"

#: The bare-box pool read off eth0..eth3 (live ec01 shape).
POOL: list[str] = [
    "52:01:00:01:16:00",
    "52:01:00:01:16:01",
    "52:01:00:01:16:02",
    "52:01:00:01:16:03",
]

#: The deployment's distinct ifNames, in the FIXED positional order.
TARGETS: list[str] = ["mgmt0", "lan0", "wan0", "wan1"]

#: Production budgets captured at import (a test still pins them after
#: the timeout test monkeypatches the module value).
PRODUCTION_REBOOT_BUDGET_S = mac_assign.REBOOT_WAIT_BUDGET_S
PRODUCTION_BOOT_BUDGET_S = mac_assign.BOOT_WAIT_BUDGET_S


@pytest.fixture(autouse=True)
def _short_console_budgets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mac_assign, "BOOT_WAIT_BUDGET_S", 0.01)
    monkeypatch.setattr(mac_assign, "BOOT_POLL_READ_TIMEOUT_S", 0.01)
    monkeypatch.setattr(mac_assign, "CONSOLE_PACE_S", 0.0)
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        planned_live_nodes)


# ------------------------------------------------------------- fixtures
def spring_manifest() -> dict[str, Any]:
    """Spring-Taylor shaped edge_ha manifest (the proven SPR1 spec)."""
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
        "deployment_lane": "preconfig_ztp",
        "appliance_tags": {"ec01": "SPR1-EC01", "ec02": "SPR1-EC02"},
    }


def standalone_manifest() -> dict[str, Any]:
    """Standalone shape: ec01 only, not edge_ha."""
    manifest = spring_manifest()
    manifest["deployment_type"] = "standalone"
    manifest["edge_ha"] = False
    manifest.pop("vrrp")
    manifest["lan"].pop("ec02_ip")
    return manifest


def named_edge_manifest() -> dict[str, Any]:
    """Named edge_ha rows whose target slots include the reserved HA wan1."""
    manifest = spring_manifest()
    manifest["interfaces"] = [
        {"role": "lan", "name": "lan0", "vlan": 248,
         "cidr": "192.168.248.0/24"},
        {"role": "wan", "name": "wan0", "vlan": 92,
         "cidr": "192.168.92.0/24", "label": "LOCAL_INET"},
    ]
    return manifest


def make_ctx() -> BuildContext:
    return BuildContext.from_manifest(spring_manifest())


def planned_live_nodes(ctx: BuildContext) -> dict[str, Any]:
    templates = {node.get("id"): node.get("template")
                 for node in mac_assign.parse_lab(ctx.source_lab).iter("node")}
    ports = {name.casefold(): port for name, port in LAB_NODE_PORTS.items()}
    return {
        str(row["id"]): {"id": row["id"], "name": row["new_name"],
                         "template": templates[row["id"]],
                         "url": f"telnet://{EVE_ENV['EVE_HOST']}:{ports.get(row['new_name'].casefold(), 51703)}"}
        for row in ctx.identity_plan()["nodes"]
    }


def set_eve_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """The E1-style env gate needs these BEFORE any connection."""
    for name, value in EVE_ENV.items():
        monkeypatch.setenv(name, value)


def patch_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Neutralize every pace/poll sleep and record its duration."""
    sleeps: list[float] = []
    monkeypatch.setattr(mac_assign.time, "sleep",
                        lambda seconds: sleeps.append(seconds))
    return sleeps


class FakeTransport:
    """One appliance-tree read; credential values never enter call logs."""

    def __init__(self, tree: list[dict[str, Any]] | None = None, *,
                 discovered: list[dict[str, Any]] | None = None,
                 approved: list[dict[str, Any]] | None = None) -> None:
        self.tree = tree or []
        self.discovered = discovered or []
        self.approved = approved or []
        self.seen: list[str] = []

    def __call__(self, request: Any, timeout: float) -> tuple[int, bytes]:
        self.seen.append(request.full_url)
        payload = self.tree
        if request.full_url.endswith("/appliance/discovered"):
            payload = self.discovered
        elif request.full_url.endswith("/appliance/approved"):
            payload = self.approved
        return 200, json.dumps(payload).encode("utf-8")


def make_io(tmp_path: Path, *, tree: list[dict[str, Any]] | None = None,
            discovered: list[dict[str, Any]] | None = None,
            approved: list[dict[str, Any]] | None = None
            ) -> StageIO:
    """Execute-mode StageIO with the appliance-tree transport injected."""
    ledger = CallLedger()
    provider = Provider(name="orch", base=ORCH_BASE,
                        headers={"X-Auth-Token": "fake-orch-key-macassign"})
    return StageIO(
        dry_run=False, out_dir=tmp_path / "out",
        http=ExecuteHttp({"orch": provider}, ledger,
                         transport=FakeTransport(tree, discovered=discovered,
                                                 approved=approved)),
    )


# ---------------------------------------------------------------- fakes
class FakeSsh:
    """The ssh seam fake: full argv-preserving wrapper process records."""

    def __init__(self, *, ports: dict[str, int] | None = None,
                 empty: bool = False,
                 lines: list[tuple[str, str, int]] | None = None) -> None:
        self.ports = dict(ports) if ports is not None \
            else dict(LAB_NODE_PORTS)
        self.empty = empty
        self.lines = list(lines) if lines is not None else None
        self.calls: list[str] = []

    def __call__(self, command: str, *,
                 timeout: float = 90.0) -> tuple[int, str, str]:
        self.calls.append(command)
        if self.empty:
            return 0, "", ""
        if self.lines is not None:
            entries = self.lines
        else:
            plan = make_ctx().identity_plan()
            uuids = {
                str(row["new_name"]).casefold(): str(row["new_uuid"])
                for row in plan.get("nodes", [])
                if row.get("new_name") and row.get("new_uuid")
            }
            entries = [
                (name, uuids[name.casefold()], port)
                for name, port in self.ports.items()
            ]
        lines = "".join(
            wrapper_record(
                "-d", "-s", "250", "-t", name,
                "-F", "/opt/unetlab/qemu/silveredge.qcow2",
                "-uuid", node_uuid, "-C", str(port),
                pid=str(1234 + index))
            for index, (name, node_uuid, port) in enumerate(entries))
        return 0, lines, ""


class FakeSession:
    """One scripted console session: reads pop a fixed script, sends are
    recorded.  Reads assert the landmark so a wrong sequence fails
    loudly, and every read's TIMEOUT CAP is recorded so a test can pin
    which reads carry the 180 s ``show interfaces`` budget."""

    def __init__(self, script: list[Any]) -> None:
        self.script = list(script)
        self.sent: list[str] = []
        self.read_timeouts: list[float] = []
        self.closed = False

    def read_until(self, pattern: str, timeout: float) -> str:
        self.read_timeouts.append(timeout)
        return self._pop([pattern])

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        self.read_timeouts.append(timeout)
        return self._pop(patterns)

    def _pop(self, patterns: list[str]) -> str:
        assert self.script, "unexpected extra console read"
        text = self.script.pop(0)
        if isinstance(text, BaseException):
            raise text
        assert any(p in text for p in patterns), \
            f"no console landmark {patterns!r} scripted in {text!r}"
        return text

    def send_line(self, text: str) -> None:
        self.sent.append(text)

    def close(self) -> None:
        self.closed = True


class FakeConsole:
    """The open_console seam fake: scripted SESSIONS per port.

    mac_assign opens a port up to THREE times per appliance (login, the
    post-reboot ``login:`` probe, the re-login), so each open pops the
    NEXT session script instead of replaying one.
    """

    def __init__(self, scripts: dict[int, list[list[str]]] | None = None
                 ) -> None:
        self.scripts: dict[int, list[list[str]]] = {
            port: [list(s) for s in sessions]
            for port, sessions in (scripts or {}).items()
        }
        self.opens: list[tuple[str, int]] = []
        self.sessions: list[FakeSession] = []

    def __call__(self, host: str, port: int, *,
                 connect_timeout: float = 10.0) -> FakeSession:
        self.opens.append((host, int(port)))
        queue = self.scripts.get(int(port), [])
        assert queue, f"unexpected extra console open for port {port}"
        session = FakeSession(queue.pop(0))
        self.sessions.append(session)
        return session

    def consumed(self) -> bool:
        return not any(self.scripts.values())


def install_seams(monkeypatch: pytest.MonkeyPatch, *,
                  ssh: FakeSsh | None = None,
                  console: FakeConsole | None = None
                  ) -> tuple[FakeSsh, FakeConsole]:
    """Patch the ONE seam pair the console machinery resolves: both
    ``_console_login`` (inside ecv_register) and the stage's own port
    discovery / reboot poll read these module attributes."""
    ssh = ssh or FakeSsh()
    console = console or FakeConsole()
    monkeypatch.setattr(ecv_register, "ssh_exec", ssh)
    monkeypatch.setattr(ecv_register, "open_console", console)
    return ssh, console


# ---------------------------------------------------------- console text
def login_script(node: str) -> list[str]:
    """The live login ladder: ``login:`` -> admin -> ``Password:`` ->
    admin -> operator ``>`` -> enable -> privileged ``#``."""
    return [f"{node} login:", "Password:", f"{node} > ", f"{node} # "]


def drain_prompt(node: str) -> str:
    """The stale-prompt drain read mac_assign runs AFTER each login:
    the bare-newline nudge reprints the guest tty's prompt and this
    read consumes it (a fresh login just reprints the prompt already
    consumed — one harmless roundtrip; a console already at ``#``
    surfaces its leftover 19-byte prompt here instead of handing it to
    the ``show interfaces`` read)."""
    return f"{node} # "


#: The REAL ``show interfaces`` block text — verbatim from the live
#: fresh-ec02 capture (``/root/.hermes/cache/scratch/si_ec02_live.txt``),
#: trimmed to the blocks this stage reads: the eth0..eth3 pool plus the
#: four targets (mgmt0, lan0, wan0, wan1).  Exact spacing, exact field
#: lines: each block is an ``Interface <name> state`` header at column
#: zero with INDENTED fields, and the ``HW address:`` value is the
#: ``__MAC__`` sentinel substituted per call (``Unassigned`` on a fresh
#: box, a pool MAC once assigned).
_BLOCKS: dict[str, str] = {
    "eth0": (
        """
Interface eth0 state
   Admin up:           yes
   Link up:            yes
   IPv4 address:       192.168.254.35
   Netmask:            255.255.255.0
   IPv6 address:       fe80::5001:ff:fe02:1600/64
   Speed:              N/A
   Duplex:             N/A
   Interface type:     ethernet
   MTU:                1500
   HW address:         __MAC__
   RX bytes:           1752154
   RX packets:         15354
   RX mcast packets:   0
   RX discards:        2
   RX errors:          0
   RX overruns:        0
   RX frame:           0
   TX bytes:           124720
   TX packets:         930
   TX discards:        0
   TX errors:          0
   TX overruns:        0
   TX carrier:         0
   TX collisions:      0
        """
    ),
    "eth1": (
        """
Interface eth1 state
   Admin up:           yes
   Link up:            yes
   IPv6 address:       fe80::5001:ff:fe02:1601/64
   Speed:              N/A
   Duplex:             N/A
   Interface type:     ethernet
   MTU:                1500
   HW address:         __MAC__
   RX bytes:           313
   RX packets:         1
   RX mcast packets:   0
   RX discards:        1
   RX errors:          0
   RX overruns:        0
   RX frame:           0
   TX bytes:           92140
   TX packets:         274
   TX discards:        0
   TX errors:          0
   TX overruns:        0
   TX carrier:         0
   TX collisions:      0
        """
    ),
    "eth2": (
        """
Interface eth2 state
   Admin up:           yes
   Link up:            yes
   IPv4 address:       192.168.254.34
   Netmask:            255.255.255.0
   IPv6 address:       fe80::5001:ff:fe02:1602/64
   Speed:              N/A
   Duplex:             N/A
   Interface type:     ethernet
   MTU:                1500
   HW address:         __MAC__
   RX bytes:           1529661
   RX packets:         14654
   RX mcast packets:   0
   RX discards:        2
   RX errors:          0
   RX overruns:        0
   RX frame:           0
   TX bytes:           1552
   TX packets:         10
   TX discards:        0
   TX errors:          0
   TX overruns:        0
   TX carrier:         0
   TX collisions:      0
        """
    ),
    "eth3": (
        """
Interface eth3 state
   Admin up:           yes
   Link up:            yes
   IPv6 address:       fe80::5001:ff:fe02:1603/64
   Speed:              N/A
   Duplex:             N/A
   Interface type:     ethernet
   MTU:                1500
   HW address:         __MAC__
   RX bytes:           39672
   RX packets:         116
   RX mcast packets:   0
   RX discards:        0
   RX errors:          0
   RX overruns:        0
   RX frame:           0
   TX bytes:           92482
   TX packets:         275
   TX discards:        0
   TX errors:          0
   TX overruns:        0
   TX carrier:         0
   TX collisions:      0
        """
    ),
    "mgmt0": (
        """
Interface mgmt0 state
   Admin up:           yes
   Link up:            yes
   IPv6 address:       fe80::7cfe:e3ff:feff:5746/64
   Speed:              1000Mb/s
   Duplex:             full
   Interface type:     ethernet
   MTU:                1500
   HW address:         __MAC__
   RX bytes:           0
   RX packets:         0
   RX mcast packets:   0
   RX discards:        0
   RX errors:          0
   RX overruns:        0
   RX frame:           0
   TX bytes:           0
   TX packets:         0
   TX discards:        0
   TX errors:          0
   TX overruns:        0
   TX carrier:         0
   TX collisions:      0
        """
    ),
    "lan0": (
        """
Interface lan0 state
   Admin up:           yes
   Link up:            yes
   IPv6 address:       fe80::4bb:1dff:fe44:401/64
   Speed:              1000Mb/s
   Duplex:             full
   Interface type:     ethernet
   MTU:                1500
   HW address:         __MAC__
   RX bytes:           0
   RX packets:         0
   RX mcast packets:   0
   RX discards:        0
   RX errors:          0
   RX overruns:        0
   RX frame:           0
   TX bytes:           0
   TX packets:         0
   TX discards:        0
   TX errors:          0
   TX overruns:        0
   TX carrier:         0
   TX collisions:      0
        """
    ),
    "wan0": (
        """
Interface wan0 state
   Admin up:           yes
   Link up:            yes
   IPv6 address:       fe80::1c44:69ff:fe11:b9fd/64
   Speed:              1000Mb/s
   Duplex:             full
   Interface type:     ethernet
   MTU:                1500
   HW address:         __MAC__
   RX bytes:           0
   RX packets:         0
   RX mcast packets:   0
   RX discards:        0
   RX errors:          0
   RX overruns:        0
   RX frame:           0
   TX bytes:           0
   TX packets:         0
   TX discards:        0
   TX errors:          0
   TX overruns:        0
   TX carrier:         0
   TX collisions:      0
        """
    ),
    "wan1": (
        """
Interface wan1 state
   Admin up:           yes
   Link up:            yes
   IPv6 address:       fe80::c02c:e1ff:fe71:e703/64
   Speed:              1000Mb/s
   Duplex:             full
   Interface type:     ethernet
   MTU:                1500
   HW address:         __MAC__
   RX bytes:           0
   RX packets:         0
   RX mcast packets:   0
   RX discards:        0
   RX errors:          0
   RX overruns:        0
   RX frame:           0
   TX bytes:           0
   TX packets:         0
   TX discards:        0
   TX errors:          0
   TX overruns:        0
   TX carrier:         0
   TX collisions:      0
        """
    ),
}


def show_interfaces(node: str, macs: dict[str, str], *,
                    target_names: tuple[str, ...] = tuple(TARGETS)) -> str:
    """A REAL-format ``show interfaces`` dump (live ec02 capture shape):
    eth0..eth3 (THE POOL) plus every target block, each carrying its
    indented ``HW address:`` line, closed by the privileged prompt
    landmark the console read waits on."""
    parts = [f"{node} # show interfaces"]
    for name in ("eth0", "eth1", "eth2", "eth3", *target_names):
        block_name = name if name in _BLOCKS else "lan0"
        block = _BLOCKS[block_name].replace(
            f"Interface {block_name} state", f"Interface {name} state")
        parts.append(block.strip("\n").replace("__MAC__", macs[name]))
    parts.append(f"{node} # ")
    return "\n".join(parts) + "\n"


def macs_for(*, targets: str,
             target_names: tuple[str, ...] = tuple(TARGETS)
             ) -> dict[str, str]:
    """The eth pool + the four targets' current HW addresses.

    ``targets``: ``"unassigned"`` (bare box), ``"partial"`` (mgmt0 set —
    the live ec01 shape) or ``"assigned"`` (fast path / post-reboot).
    """
    macs = {eth: POOL[i] for i, eth in enumerate(("eth0", "eth1",
                                                  "eth2", "eth3"))}
    if targets == "unassigned":
        current = ["Unassigned"] * 4
    elif targets == "partial":
        current = [POOL[0], "Unassigned", "Unassigned", "Unassigned"]
    elif targets == "assigned":
        current = list(POOL)
    else:  # pragma: no cover - fixture misuse
        raise AssertionError(f"unknown target state {targets!r}")
    macs.update({name: value for name, value in zip(target_names, current)})
    return macs


def reboot_banner(node: str) -> str:
    """ECOS's own reply to ``reboot noconfirm`` (live wording)."""
    return ("Rebooting - This may take some time...\n"
            "System shutdown initiated -- logging off.")


def mac_write_reply(node: str) -> str:
    """ECOS's own confirmation that a MAC write landed."""
    return ("** REBOOT required when interface MAC assignment changes. **\n"
            "** Please REBOOT appliance NOW. **\n"
            f"{node}(config)#")


def set_sessions(node: str, *, before: str,
                 after: str, stale_first_chunk: bool = False,
                 target_names: tuple[str, ...] = tuple(TARGETS)
                 ) -> list[list[str]]:
    """Three sessions for one appliance that needs MAC writes: the
    login+set flow, the post-reboot ``login:`` probe, the re-login +
    verify read.  Each login is followed by the stale-prompt drain
    read (bare-newline nudge + read) before ``show interfaces``.

    ``stale_first_chunk`` scripts the drain's off-by-one (runs
    196a7580 / d390059d): the FIRST ``show interfaces`` read answers
    a prompt-only chunk (the P2 the drain's nudge manufactured and
    did not consume) BEFORE the real dump — the read loop has to
    skip it.

    The scripted writes mirror the TARGETS that are Unassigned in the
    ``before`` state — a pre-set target (mgmt0 on the live box) never
    gets a write line, so the script and the flow read-for-read."""
    current = macs_for(targets=before, target_names=target_names)
    writes = [
        f"interface {name} mac address {POOL[i]}"
        for i, name in enumerate(target_names) if current[name] == "Unassigned"
    ]
    return [
        login_script(node) + [
            drain_prompt(node),                             # the drain
            *([f"{node} # "] if stale_first_chunk else []),  # stale P2
            show_interfaces(node, macs_for(
                targets=before, target_names=target_names),
                target_names=target_names),  # one read
            f"{node}(config)#",                               # configure
            *[mac_write_reply(node) for _ in writes],         # the writes
            f"{node}(config)#",                               # write memory
            reboot_banner(node),                              # reboot
        ],
        [f"{node} login:"],                                  # the probe
        login_script(node) + [
            drain_prompt(node),                             # the drain
            show_interfaces(node, macs_for(
                targets=after, target_names=target_names),
                target_names=target_names),   # verify
        ],
    ]


def fast_sessions(node: str) -> list[list[str]]:
    """One session: login + the drain + the single read that proves the
    fast path."""
    return [login_script(node) + [
        drain_prompt(node),
        show_interfaces(node, macs_for(targets="assigned")),
    ]]


def rejected_login_sessions(count: int = 4) -> list[list[str]]:
    """A visible credential verdict: password accepted as input, then
    ECOS prints ``Login incorrect`` and returns to ``login:``."""
    return [["box login:", "Password:", "Login incorrect\nbox login:"]
            for _ in range(count)]


def make_console(scripts: dict[str, list[list[str]]]) -> FakeConsole:
    """Node-name keyed session scripts -> the port-keyed fake."""
    return FakeConsole({NODE_PORTS[node]: sessions
                        for node, sessions in scripts.items()})


def mac_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "out" / "mac-assign.json")
                      .read_text(encoding="utf-8"))


# ------------------------------------------------------------- dry-run
def test_dry_run_writes_plan_and_never_calls(tmp_path: Path) -> None:
    """Dry-run: the plan artifact, ZERO calls (no transport, no console,
    no ssh — StageIO's dry-run shim would raise first)."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == ["mac-assign.json"]
    assert result.calls == []
    plan = io.read_json("mac-assign.json")
    assert plan["stage"] == "mac_assign"
    assert plan["edge_ha"] is True
    assert "show interfaces" in plan["mode"]
    assert "reboot noconfirm" in plan["mode"]
    assert "write memory" in plan["mode"]
    assert "mgmt0=eth0" in plan["targets"]
    assert "never guesses a MAC" in plan["never"]
    assert "approval" in plan["never"]      # PR #156's wait is gone
    assert "approval_wait" not in plan
    assert "build_time_nePks" not in plan
    # production budgets are pinned even after the timeout test patches them
    assert PRODUCTION_REBOOT_BUDGET_S == 300.0
    assert PRODUCTION_BOOT_BUDGET_S == 600.0
    assert mac_assign.REBOOT_WAIT_INTERVAL_S == 10.0


def test_boot_wait_survives_silence_then_stage_completes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A cold EC-V may be silent for multiple short polls before getty."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    delayed = [
        TimeoutError("last output: 'booting one'"),
        TimeoutError("last output: 'booting two'"),
        *login_script("Spring-Taylor-ec01"),
        drain_prompt("Spring-Taylor-ec01"),
        show_interfaces("Spring-Taylor-ec01", macs_for(targets="assigned")),
    ]
    console = make_console({
        "Spring-Taylor-ec01": [delayed],
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert result.ok, result.summary
    assert console.sessions[0].sent[:5] == ["", "", "", "admin", "admin"]


def test_boot_wait_expiry_names_appliance_port_elapsed_and_last_bytes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    monkeypatch.setattr(mac_assign, "BOOT_WAIT_BUDGET_S", 0.0)
    console = FakeConsole({51701: [[]]})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "mac_assign boot phase failed for ec01" in result.summary
    assert "port 51701" in result.summary
    assert "never reached a prompt" in result.summary
    assert "after 0.0s" in result.summary
    assert "last observed bytes" in result.summary


def test_boot_prompt_on_first_read_needs_no_extra_nudge(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    console = make_console({
        "Spring-Taylor-ec01": fast_sessions("Spring-Taylor-ec01"),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert result.ok, result.summary
    assert all(session.sent.count("") == 2 for session in console.sessions)


# ------------------------------------------------------- the full flow
def test_execute_full_set_save_reboot_verify(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every target Unassigned -> ONE read, four positional writes,
    save, reboot, the SAME port back at ``login:``, re-login, verify.
    EXACT console line sequence, ledger and artifact asserted."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    console = make_console({
        "Spring-Taylor-ec01": set_sessions("Spring-Taylor-ec01",
                                           before="unassigned",
                                           after="assigned"),
        "Spring-Taylor-ec02": set_sessions("Spring-Taylor-ec02",
                                           before="unassigned",
                                           after="assigned"),
    })
    ssh, console = install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert console.consumed()

    # Initial discovery, assignment selection, and every console connection.
    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND] * 9

    # ---- EXACT console line sequence per appliance ------------------
    for session in console.sessions[::3]:
        assert session.sent == [
            "",                                # the connect nudge
            "admin", "admin",                  # factory login
            "enable",                          # -> privileged
            "",                                # the stale-prompt drain
            "show interfaces",                 # the ONE pool+state read
            "configure terminal",              # -> (config)#
            *[f"interface {name} mac address {POOL[i]}"
              for i, name in enumerate(TARGETS)],
            "write memory",                    # save (silent at config)
            "reboot noconfirm",                # internal reboot
        ]
    for session in console.sessions[1::3]:
        assert session.sent == [""]            # the login: probe
    for session in console.sessions[2::3]:
        assert session.sent == [
            "", "admin", "admin", "enable",    # re-login ladder
            "",                                # the stale-prompt drain
            "show interfaces",                 # the verify read
        ]

    # ---- read budgets: ONLY the two show interfaces reads carry the
    # 180 s streaming cap (live: ~37 KB at ~400 B/s = 90-100 s); the
    # login ladder, the drain, the config replies and the reboot
    # banner keep ecv_register's shared 20 s per-read budget.  The
    # show reads get `remaining` of that budget (deadline minus now),
    # i.e. 180.0 minus the elapsed microseconds — asserted as a range.
    for session in console.sessions[::3]:
        # 4 login reads + the drain, then the show read, then
        # configure, 4 writes, write memory and the reboot banner
        # all at 20 s (13 reads total)
        assert len(session.read_timeouts) == 13
        assert 170.0 <= session.read_timeouts[5] <= 180.0
        assert 0.0 <= session.read_timeouts[0] <= 0.01
        assert [t for i, t in enumerate(session.read_timeouts)
                if i not in (0, 5)] == [20.0] * 11
    for session in console.sessions[1::3]:
        assert session.read_timeouts == [20.0]      # the login: probe
    for session in console.sessions[2::3]:
        # 4 login reads + the drain, then the verify show read
        assert len(session.read_timeouts) == 6
        assert 170.0 <= session.read_timeouts[5] <= 180.0
        assert [t for i, t in enumerate(session.read_timeouts)
                if i != 5] == [20.0] * 5
    assert all(session.closed for session in console.sessions)
    # three opens per appliance: login, the login: probe, the re-login
    assert [port for _host, port in console.opens] == \
        [51701] * 3 + [51702] * 3

    # ---- ledger: initial discovery plus fresh check before each console
    calls = io.calls
    assert [call["method"] for call in calls] == \
        ["GET", "SSH-EXEC", "SSH-EXEC", "TELNET",
         "SSH-EXEC", "SSH-EXEC", "SSH-EXEC",
         "SSH-EXEC", "TELNET", "SSH-EXEC", "SSH-EXEC", "SSH-EXEC"]
    assert all(call["ok"] is True for call in calls)
    assert all(call["stage"] == "mac_assign" for call in calls)
    assert calls[0]["provider"] == "orch"
    assert all(call["provider"] == "eve" for call in calls[1:])
    assert calls[1]["status"] == "exit 0"
    assert all(call["status"] == "exit 0" for call in calls
               if call["method"] == "SSH-EXEC")
    assert calls[3]["path"] == "<EVE_HOST>:51701"   # host scrubbed
    assert calls[3]["status"] == "macs-set"
    assert calls[8]["path"] == "<EVE_HOST>:51702"

    # ---- artifact ---------------------------------------------------
    detail = mac_detail(tmp_path)
    assert detail["console"]["post_join"].startswith("GET /appliance")
    entry = detail["interface_macs"][0]
    assert entry["appliance"] == "ec01"
    assert entry["console_port"] == 51701
    assert entry["targets"] == TARGETS
    assert entry["pool"] == POOL
    assert [w["ifname"] for w in entry["writes"]] == TARGETS
    assert [w["mac"] for w in entry["writes"]] == POOL
    assert entry["reboot_required"] is True      # ECOS's own confirmation
    assert entry["rebooted"] is True and entry["verified"] is True
    assert entry["macs"] == {name: POOL[i]
                             for i, name in enumerate(TARGETS)}

    # ---- pacing: configure + 4 writes + save + reboot = 7 per box ---
    assert sleeps == [0.0] * 14

    # ---- summary ----------------------------------------------------
    assert result.summary == (
        "console mac_assign: ec01: 4 set + reboot + verified; "
        "ec02: 4 set + reboot + verified"
    )


# ------------------------------------------------------- partial state
def test_execute_partial_state_writes_only_the_missing_three(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Live ec01 shape: mgmt0 already carries a MAC, lan0/wan0/wan1 are
    Unassigned.  Only the missing three are written, and the FIXED
    positional map does NOT shift — lan0 still gets eth1, wan0 eth2,
    wan1 eth3 (mgmt0's set value keeps pool[0] out of their hands)."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    console = make_console({
        "Spring-Taylor-ec01": set_sessions("Spring-Taylor-ec01",
                                           before="partial",
                                           after="assigned"),
        "Spring-Taylor-ec02": set_sessions("Spring-Taylor-ec02",
                                           before="partial",
                                           after="assigned"),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert console.consumed()
    for session in console.sessions[::3]:
        assert session.sent == [
            "", "admin", "admin", "enable",
            "",                                # the stale-prompt drain
            "show interfaces",
            "configure terminal",
            "interface lan0 mac address 52:01:00:01:16:01",
            "interface wan0 mac address 52:01:00:01:16:02",
            "interface wan1 mac address 52:01:00:01:16:03",
            "write memory",
            "reboot noconfirm",
        ]
    # configure + 3 writes + save + reboot = 6 per box
    assert sleeps == [0.0] * 12

    detail = mac_detail(tmp_path)
    for entry in detail["interface_macs"]:
        assert entry["current_macs"]["mgmt0"] == POOL[0]
        assert entry["current_macs"]["lan0"] == "Unassigned"
        assert [w["ifname"] for w in entry["writes"]] == \
            ["lan0", "wan0", "wan1"]
        assert [w["mac"] for w in entry["writes"]] == POOL[1:]
        # the pre-set target keeps its value and is verified too
        assert entry["macs"]["mgmt0"] == POOL[0]
    assert result.summary == (
        "console mac_assign: ec01: 3 set + reboot + verified; "
        "ec02: 3 set + reboot + verified"
    )


# ----------------------------------------------------------- fast path
def test_execute_fast_path_is_zero_writes_and_zero_sleeps(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-run doctrine: every target already carries a valid MAC ->
    ONE read per box, ZERO writes, no ``write memory``, no reboot, ZERO
    sleeps, and the summary says so."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    console = make_console({
        "Spring-Taylor-ec01": fast_sessions("Spring-Taylor-ec01"),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert console.consumed()
    assert sleeps == []
    # one open per appliance — no probe, no re-login
    assert [port for _host, port in console.opens] == [51701, 51702]
    for session in console.sessions:
        assert session.sent == ["", "admin", "admin", "enable",
                                "",            # the stale-prompt drain
                                "show interfaces"]
        assert session.closed
    # the ledger still proves the work: ssh + one telnet per box
    assert [call["method"] for call in io.calls] == \
        ["GET", "SSH-EXEC", "SSH-EXEC", "TELNET", "SSH-EXEC",
         "SSH-EXEC", "TELNET", "SSH-EXEC"]
    assert [call["status"] for call in io.calls] == \
        ["200", "exit 0", "exit 0", "fast-path", "exit 0",
         "exit 0", "fast-path", "exit 0"]

    detail = mac_detail(tmp_path)
    for entry in detail["interface_macs"]:
        assert entry["assigned"] is True
        assert entry["writes"] == []
        assert entry["rebooted"] is False and entry["verified"] is False
        assert "skip_reason" in entry
    assert result.summary == (
        "console mac_assign: ec01: fast path — all targets assigned "
        "(zero writes); ec02: fast path — all targets assigned "
        "(zero writes)"
    )


def test_enrolled_boxes_verify_console_identity_before_fast_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tree presence needs a bounded prompt identity probe before skip."""
    set_eve_env(monkeypatch)
    console = FakeConsole({
        51701: [["Spring-Taylor-EC01 # "]],
        51702: [["Spring-Taylor-EC02 # "]],
    })
    ssh, console = install_seams(monkeypatch, console=console)
    tree = [
        {"nePk": "41.NE", "hostName": "Spring-Taylor-EC01"},
        {"nePk": "42.NE", "hostName": "Spring-Taylor-EC02"},
    ]
    io = make_io(tmp_path, tree=tree)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert len(ssh.calls) == 3
    assert [session.sent for session in console.sessions] == [[""], [""]]
    assert [call["method"] for call in io.calls] == \
        ["GET", "GET", "GET", "SSH-EXEC", "SSH-EXEC", "TELNET",
         "SSH-EXEC", "TELNET"]
    assert "fast path — enrolled" in result.summary
    assert "identity verified" in result.summary


def test_enrolled_factory_prompt_runs_console_assignment(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    scripts = {}
    for node in NODE_PORTS:
        scripts[node] = [["silverpeak-a1acd3 # "]] + set_sessions(
            node, before="unassigned", after="assigned")
    console = make_console(scripts)
    install_seams(monkeypatch, console=console)
    tree = [{"hostName": "Spring-Taylor-EC01"},
            {"hostName": "Spring-Taylor-EC02"}]
    ctx = make_ctx()
    result = mac_assign.run(ctx, make_io(tmp_path, tree=tree))
    assert result.ok, result.summary
    assert ctx.mac_assigned_tags == {"SPR1-EC01", "SPR1-EC02"}
    assert any("show interfaces" in session.sent
               for session in console.sessions)


def test_enrolled_unobservable_factory_row_runs_console_assignment(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    scripts = {}
    for node in NODE_PORTS:
        scripts[node] = [["silverpeak-a1acd3 login:"]] + set_sessions(
            node, before="unassigned", after="assigned")
    console = make_console(scripts)
    install_seams(monkeypatch, console=console)
    tree = [{"hostName": "Spring-Taylor-EC01"},
            {"hostName": "Spring-Taylor-EC02"}]
    discovered = [
        {"applianceInfo": {"site": f"SPR1-EC0{i}"},
         "hostname": "silverpeak-a1acd3"}
        for i in (1, 2)]
    result = mac_assign.run(
        make_ctx(), make_io(tmp_path, tree=tree, discovered=discovered))
    assert result.ok, result.summary
    assert any("show interfaces" in session.sent
               for session in console.sessions)


def test_enrolled_unobservable_planned_row_uses_fast_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    console = make_console({node: [[TimeoutError()]]
                            for node in NODE_PORTS})
    install_seams(monkeypatch, console=console)
    tree = [{"hostName": "Spring-Taylor-EC01"},
            {"hostName": "Spring-Taylor-EC02"}]
    discovered = [
        {"applianceInfo": {"site": f"SPR1-EC0{i}"},
         "hostname": f"Spring-Taylor-EC0{i}"}
        for i in (1, 2)]
    result = mac_assign.run(
        make_ctx(), make_io(tmp_path, tree=tree, discovered=discovered))
    assert result.ok, result.summary
    assert all(session.sent == [""] for session in console.sessions)
    assert "registration row hostname" in result.summary


def test_enrolled_planned_login_banner_overrides_factory_registration_row(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Live rerun shape: the configured console banner is positive identity
    even though registration retains the appliance's factory hostname."""
    set_eve_env(monkeypatch)
    console = make_console({
        "Spring-Taylor-ec01": [["Spring-Taylor-EC01 login: "]],
        "Spring-Taylor-ec02": [["Spring-Taylor-EC02 login: "]],
    })
    install_seams(monkeypatch, console=console)
    tree = [{"hostName": "Spring-Taylor-EC01"},
            {"hostName": "Spring-Taylor-EC02"}]
    approved = [
        {"applianceInfo": {
            "hostname": "silverpeak-f42c16",
            "site": f"SPR1-EC0{i}",
        }}
        for i in (1, 2)
    ]

    result = mac_assign.run(
        make_ctx(), make_io(tmp_path, tree=tree, approved=approved))

    assert result.ok, result.summary
    assert console.consumed()
    assert all(session.sent == [""] for session in console.sessions)
    assert all(call["method"] != "CONSOLE-WRITE" for call in result.calls)
    assert "fast path — enrolled" in result.summary
    assert "console hostname" in result.summary


def test_enrolled_factory_identity_login_rejection_names_both_identities(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[card t_1647b43d] A joined-but-unconfigured box cannot be driven over
    the console: the refusal names the OBSERVED factory identity against the
    PLANNED one instead of guessing a post-join credential."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "CONSOLE_SETTLE_INTERVAL_S", 0.0)
    rejected = rejected_login_sessions(1)[0]
    console = FakeConsole({
        51701: [["silverpeak-a1acd3 # "],   # bounded identity probe
                rejected,                   # factory login attempt 1
                rejected],                  # factory login attempt 2
    })
    install_seams(monkeypatch, console=console)
    tree = [{"hostName": "Spring-Taylor-EC01"}]
    result = mac_assign.run(make_ctx(), make_io(tmp_path, tree=tree))

    assert not result.ok
    assert "silverpeak-a1acd3" in result.summary
    assert "Spring-Taylor-EC01" in result.summary
    assert "reset" in result.summary
    assert "admin" not in result.summary


def test_tree_row_absent_keeps_factory_login_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A cold box absent from the appliance tree retains admin/admin."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    console = make_console({
        "Spring-Taylor-ec01": fast_sessions("Spring-Taylor-ec01"),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)
    result = mac_assign.run(make_ctx(), make_io(tmp_path, tree=[]))

    assert result.ok, result.summary
    assert all(session.sent[:3] == ["", "admin", "admin"]
               for session in console.sessions)


def test_cold_lockout_waits_without_burning_factory_attempt(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A stated account-lock window is waited out; the lock consumes no
    factory rejection, proven by a later rejection followed by success."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    locked = ["box login:", "Password:",
              "account is locked; 2 minute left to unlock\nbox login:"]
    rejected = rejected_login_sessions(1)[0]
    console = FakeConsole({
        51701: [locked, rejected,
                *fast_sessions("Spring-Taylor-ec01")],
        51702: fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, tree=[])
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert [port for _host, port in console.opens].count(51701) == 3
    assert sleeps == [120.0, 1.0]
    assert all(session.sent[:3] == ["", "admin", "admin"]
               for session in console.sessions[:3])


# ----------------------------------------------------------- refusals
def test_stale_prompt_console_is_drained_before_show_interfaces(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[LIVE repro, run 4ab5556e] a console ALREADY at ``#`` when the
    stage attaches: ``_console_login`` short-circuits (0.0 s — the
    ladder adopts the privileged prompt without consuming the nudge's
    reprint) and the FIRST ``show interfaces`` read would otherwise
    match that RESIDUAL prompt instantly (19 bytes, ``{}`` parsed ->
    the pool refusal on every warm re-run).  The post-login drain
    consumes it, so the dump read still lands — and the fast path
    completes on an already-assigned box."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)

    def stale_sessions(node: str) -> list[list[str]]:
        # login's first read adopts the already-privileged prompt, the
        # drain consumes the pending reprint, then the real dump.
        return [[f"{node} # ", drain_prompt(node),
                 show_interfaces(node, macs_for(targets="assigned"))]]

    console = make_console({
        "Spring-Taylor-ec01": stale_sessions("Spring-Taylor-ec01"),
        "Spring-Taylor-ec02": stale_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert console.consumed()
    assert sleeps == []
    # nudge (login) + nudge (drain) + the command; the residual prompt
    # is consumed by the DRAIN read, never by the dump read.
    for session in console.sessions:
        assert session.sent == ["", "", "show interfaces"]
        # 20 s on the login + drain reads, the show read carrying the
        # REMAINING 180 s budget (deadline minus now)
        assert 0.0 <= session.read_timeouts[0] <= 0.01
        assert session.read_timeouts[1] == 20.0
        assert len(session.read_timeouts) == 3
        assert 170.0 <= session.read_timeouts[2] <= 180.0
    assert [call["status"] for call in io.calls] == \
        ["200", "exit 0", "exit 0", "fast-path", "exit 0",
         "exit 0", "fast-path", "exit 0"]


def test_show_read_skips_a_stale_prompt_chunk(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[LIVE — runs 196a7580 / d390059d] the drain's off-by-one: its
    nudge manufactures a SECOND prompt P2 while its read consumes only
    P1 (FIFO), so P2 SURVIVES the drain and the FIRST ``show
    interfaces`` read matches it INSTANTLY — a prompt-only chunk,
    parsed to ``{}`` -> the deterministic pool refusal, run after run.

    ``_read_show`` loops instead: a chunk with no ``Interface <name>
    state`` header is re-read (never re-sent) from the same stream
    within the SAME 180 s budget, so the real dump that follows is
    parsed, the pool guard is passed and the four writes land."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    console = make_console({
        "Spring-Taylor-ec01": set_sessions("Spring-Taylor-ec01",
                                           before="unassigned",
                                           after="assigned",
                                           stale_first_chunk=True),
        "Spring-Taylor-ec02": set_sessions("Spring-Taylor-ec02",
                                           before="unassigned",
                                           after="assigned",
                                           stale_first_chunk=True),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert console.consumed()
    # The stale chunk costs an EXTRA READ and never an extra SEND: the
    # loop re-reads the same stream instead of re-sending the command.
    for session in console.sessions[::3]:
        assert session.sent == [
            "", "admin", "admin", "enable",
            "",                                # the stale-prompt drain
            "show interfaces",                 # sent ONCE
            "configure terminal",
            *[f"interface {name} mac address {POOL[i]}"
              for i, name in enumerate(TARGETS)],
            "write memory",
            "reboot noconfirm",
        ]
        # 4 login + drain + STALE chunk + real dump + configure + 4
        # writes + write memory + banner = 14 reads.  Both show reads
        # carry the REMAINING 180 s budget (deadline minus now); every
        # other read keeps the shared 20 s budget.
        assert len(session.read_timeouts) == 14
        assert all(170.0 <= t <= 180.0
                   for t in session.read_timeouts[5:7])
        assert 0.0 <= session.read_timeouts[0] <= 0.01
        assert [t for i, t in enumerate(session.read_timeouts)
                if i not in (0, 5, 6)] == [20.0] * 11
    for session in console.sessions[2::3]:
        assert len(session.read_timeouts) == 6
        assert 170.0 <= session.read_timeouts[5] <= 180.0
        assert [t for i, t in enumerate(session.read_timeouts)
                if i != 5] == [20.0] * 5

    # past the pool guard: 4 writes per box, then save + reboot
    assert sleeps == [0.0] * 14
    detail = mac_detail(tmp_path)
    for entry in detail["interface_macs"]:
        assert [w["ifname"] for w in entry["writes"]] == TARGETS
        assert entry["rebooted"] is True and entry["verified"] is True
    assert result.summary == (
        "console mac_assign: ec01: 4 set + reboot + verified; "
        "ec02: 4 set + reboot + verified"
    )


def test_pool_short_refuses_before_configure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """eth1..eth3 carry no usable HW address while three targets are
    Unassigned -> loud refusal NAMING the box and the phase, and the
    console never reaches ``configure terminal`` (the stage never
    guesses a MAC)."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    broken = macs_for(targets="unassigned")
    broken.update({"eth1": "Unassigned", "eth2": "Unassigned",
                   "eth3": "Unassigned"})
    script = [
        login_script("Spring-Taylor-ec01")
        + [drain_prompt("Spring-Taylor-ec01"),
           show_interfaces("Spring-Taylor-ec01", broken)],
    ]
    console = FakeConsole({51701: script})
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok is False
    assert "mac_assign set phase failed for ec01" in result.summary
    assert "port 51701" in result.summary
    assert "never guesses a MAC" in result.summary
    # one session, stopped at the read — no configure, no writes
    assert console.opens == [(EVE_ENV["EVE_HOST"], 51701)]
    assert console.sessions[0].sent == ["", "admin", "admin", "enable",
                                        "",    # the stale-prompt drain
                                        "show interfaces"]
    assert sleeps == []
    # the failed telnet is recorded, redacted, alongside the ssh read
    assert [call["method"] for call in io.calls] == \
        ["GET", "SSH-EXEC", "SSH-EXEC", "TELNET", "SSH-EXEC"]
    assert io.calls[3]["ok"] is False
    assert io.calls[3]["status"] == "console-failed"
    assert "set phase" in (io.calls[3]["error"] or "")


def test_reboot_timeout_names_the_box_and_phase(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A console that never returns to ``login:`` after
    ``reboot noconfirm`` fails LOUDLY in the ``reboot`` phase, naming
    the box and the port (budget 0 -> iteration 1, no spinning)."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    monkeypatch.setattr(mac_assign, "REBOOT_WAIT_BUDGET_S", 0.0)
    console = FakeConsole({
        51701: [
            set_sessions("Spring-Taylor-ec01", before="unassigned",
                         after="assigned")[0],   # login + set + reboot
            [],                                  # the probe: dead silent
        ],
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok is False
    assert "mac_assign reboot phase failed for ec01" in result.summary
    assert "port 51701" in result.summary
    assert "reboot noconfirm" in result.summary
    assert "INTERNAL" in result.summary
    # the set/save/reboot console writes all landed before the wait
    assert console.sessions[0].sent[-1] == "reboot noconfirm"
    assert sleeps == [0.0] * 7     # configure + 4 writes + save + reboot
    assert [call["method"] for call in io.calls] == \
        ["GET", "SSH-EXEC", "SSH-EXEC", "TELNET",
         "SSH-EXEC", "SSH-EXEC"]
    assert io.calls[3]["ok"] is False
    assert io.calls[3]["status"] == "console-failed"


def test_verify_failure_names_the_box_and_phase(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The readback after the reboot still shows an Unassigned target ->
    refusal in the ``verify`` phase, naming the box, the port and the
    offending interface."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    broken_after = macs_for(targets="assigned")
    broken_after["lan0"] = "Unassigned"
    sessions = set_sessions("Spring-Taylor-ec01", before="unassigned",
                            after="assigned")
    sessions[2] = login_script("Spring-Taylor-ec01") + [
        drain_prompt("Spring-Taylor-ec01"),
        show_interfaces("Spring-Taylor-ec01", broken_after),
    ]
    console = FakeConsole({51701: sessions})
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok is False
    assert "mac_assign verify phase failed for ec01" in result.summary
    assert "port 51701" in result.summary
    assert "lan0: Unassigned" in result.summary
    assert sleeps == [0.0] * 7
    assert [call["method"] for call in io.calls] == \
        ["GET", "SSH-EXEC", "SSH-EXEC", "TELNET",
         "SSH-EXEC", "SSH-EXEC", "SSH-EXEC"]
    assert io.calls[3]["status"] == "console-failed"
    assert "verify phase" in (io.calls[3]["error"] or "")


def test_standalone_runs_console_flow(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Standalone assigns only its three targets using the positional pool."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    ctx = BuildContext.from_manifest(standalone_manifest())
    assert ctx.appliances == ["ec01"]
    plan = mac_assign.build_plan(ctx)
    assert plan["deployment_type"] == "standalone"
    assert plan["edge_ha"] is False
    assert "GET /appliance enrollment gate per appliance" in plan["mode"]
    assert "skip — not edge_ha" not in plan["mode"]

    node = "Spring-Taylor-ec01"
    targets = ["mgmt0", "lan0", "wan0"]
    sessions = [
        login_script(node) + [
            drain_prompt(node),
            show_interfaces(node, macs_for(targets="unassigned")),
            f"{node}(config)#",
            *[mac_write_reply(node) for _ in targets],
            f"{node}(config)#",
            reboot_banner(node),
        ],
        [f"{node} login:"],
        login_script(node) + [
            drain_prompt(node),
            show_interfaces(node, macs_for(targets="assigned")),
        ],
    ]
    console = make_console({node: sessions})
    ssh, console = install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert result.summary == "console mac_assign: ec01: 3 set + reboot + verified"
    assert [call["method"] for call in io.calls] == \
        ["GET", "SSH-EXEC", "SSH-EXEC", "TELNET",
         "SSH-EXEC", "SSH-EXEC", "SSH-EXEC"]
    assert io.calls[0]["path"] == "/appliance"
    assert all(call["ok"] is True for call in io.calls)
    assert io.calls[3]["status"] == "macs-set"
    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND] * 5
    assert console.consumed()
    assert [port for _host, port in console.opens] == [51701] * 3
    assert all(session.closed for session in console.sessions)
    assert console.sessions[0].sent == [
        "", "admin", "admin", "enable", "", "show interfaces",
        "configure terminal",
        *[f"interface {name} mac address {POOL[i]}"
          for i, name in enumerate(targets)],
        "write memory", "reboot noconfirm",
    ]
    assert console.sessions[1].sent == [""]
    assert console.sessions[2].sent == [
        "", "admin", "admin", "enable", "", "show interfaces",
    ]
    assert sleeps == [0.0] * 6
    detail = mac_detail(tmp_path)
    assert "skipped" not in detail
    assert len(detail["interface_macs"]) == 1
    entry = detail["interface_macs"][0]
    assert entry["appliance"] == "ec01"
    assert entry["targets"] == targets
    assert entry["pool"] == POOL
    assert [w["ifname"] for w in entry["writes"]] == targets
    assert [w["mac"] for w in entry["writes"]] == POOL[:3]
    assert entry["reboot_required"] is True
    assert entry["rebooted"] is True and entry["verified"] is True
    assert entry["macs"] == dict(zip(targets, POOL[:3]))
    assert "skip_reason" not in entry


def test_traditional_ha_runs_both_console_flows(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Traditional HA assigns, saves, reboots, and verifies both appliances."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    manifest = spring_manifest()
    manifest["deployment_type"] = "traditional_ha"
    manifest["edge_ha"] = False
    ctx = BuildContext.from_manifest(manifest)
    targets = ["mgmt0", "lan0", "wan0"]
    scripts: dict[str, list[list[str]]] = {}
    for node in ("Spring-Taylor-ec01", "Spring-Taylor-ec02"):
        scripts[node] = [
            login_script(node) + [
                drain_prompt(node),
                show_interfaces(node, macs_for(targets="unassigned")),
                f"{node}(config)#",
                *[mac_write_reply(node) for _ in targets],
                f"{node}(config)#",
                reboot_banner(node),
            ],
            [f"{node} login:"],
            login_script(node) + [
                drain_prompt(node),
                show_interfaces(node, macs_for(targets="assigned")),
            ],
        ]
    console = make_console(scripts)
    ssh, console = install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert result.summary == (
        "console mac_assign: ec01: 3 set + reboot + verified; "
        "ec02: 3 set + reboot + verified"
    )
    assert console.consumed()
    assert [port for _host, port in console.opens] == [
        51701, 51701, 51701, 51702, 51702, 51702,
    ]
    assert all(session.closed for session in console.sessions)
    for i, node in enumerate(("Spring-Taylor-ec01", "Spring-Taylor-ec02")):
        set_session = console.sessions[i * 3]
        assert set_session.sent == [
            "", "admin", "admin", "enable", "", "show interfaces",
            "configure terminal",
            *[f"interface {name} mac address {POOL[index]}"
              for index, name in enumerate(targets)],
            "write memory", "reboot noconfirm",
        ]
        assert console.sessions[i * 3 + 1].sent == [""]
        assert console.sessions[i * 3 + 2].sent == [
            "", "admin", "admin", "enable", "", "show interfaces",
        ]
    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND] * 9
    assert sleeps == [0.0] * 12
    entries = mac_detail(tmp_path)["interface_macs"]
    assert [entry["appliance"] for entry in entries] == ["ec01", "ec02"]
    for entry in entries:
        assert entry["targets"] == targets
        assert entry["pool_slots"] == ["eth0", "eth1", "eth2", "eth3"]
        assert [write["ifname"] for write in entry["writes"]] == targets
        assert [write["mac"] for write in entry["writes"]] == POOL[:3]
        assert entry["rebooted"] is True and entry["verified"] is True
        assert entry["macs"] == dict(zip(targets, POOL[:3]))


def test_named_edge_ha_uses_fixed_slots_through_console_flow(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Named interfaces preserve their physical slot MACs end to end."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    ctx = BuildContext.from_manifest(named_edge_manifest())
    targets = ("mgmt0", "lan0", "wan0", "wan1")
    scripts = {
        node: set_sessions(node, before="unassigned", after="assigned",
                           target_names=targets)
        for node in NODE_PORTS
    }
    console = make_console(scripts)
    ssh, console = install_seams(monkeypatch, console=console)

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert result.ok, result.summary
    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND] * 9
    assert console.consumed()
    assert [port for _host, port in console.opens] == [
        51701, 51701, 51701, 51702, 51702, 51702,
    ]
    expected_set_sends = [
        "", "admin", "admin", "enable", "", "show interfaces",
        "configure terminal",
        "interface mgmt0 mac address 52:01:00:01:16:00",
        "interface lan0 mac address 52:01:00:01:16:01",
        "interface wan0 mac address 52:01:00:01:16:02",
        "interface wan1 mac address 52:01:00:01:16:03",
        "write memory", "reboot noconfirm",
    ]
    for index in (0, 3):
        assert console.sessions[index].sent == expected_set_sends
        assert console.sessions[index + 1].sent == [""]
        assert console.sessions[index + 2].sent == [
            "", "admin", "admin", "enable", "", "show interfaces",
        ]
    entries = mac_detail(tmp_path)["interface_macs"]
    assert len(entries) == 2
    for entry in entries:
        assert entry["targets"] == list(targets)
        assert [(write["ifname"], write["mac"])
                for write in entry["writes"]] == [
                    (name, POOL[index])
                    for index, name in enumerate(targets)
                ]
        assert entry["rebooted"] is True and entry["verified"] is True
        assert entry["macs"] == dict(zip(targets, POOL))


def test_named_targets_preserve_missing_canonical_slot() -> None:
    """Named standalone lan0 + wan1 keeps the eth2 slot unused."""
    manifest = standalone_manifest()
    manifest["interfaces"] = [
        {"role": "lan", "name": "lan0", "vlan": 248,
         "cidr": "192.168.248.0/24"},
        {"role": "wan", "name": "wan1", "vlan": 92,
         "cidr": "192.168.92.0/24", "label": "LOCAL_INET"},
    ]
    ctx = BuildContext.from_manifest(manifest)
    targets = mac_assign._targets(ctx, "ec01")

    assert targets == ["mgmt0", "lan0", "wan1"]
    assert mac_assign._target_pool_slots(ctx, targets) == {
        "mgmt0": 0, "lan0": 1, "wan1": 3,
    }


def test_named_target_with_gap_refuses_unavailable_pool_slot(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    manifest = standalone_manifest()
    manifest["interfaces"] = [
        {"role": "lan", "name": "lan0", "vlan": 248,
         "cidr": "192.168.248.0/24"},
        {"role": "wan", "name": "wan1", "vlan": 92,
         "cidr": "192.168.92.0/24", "label": "LOCAL_INET"},
    ]
    targets = ("mgmt0", "lan0", "wan1")
    broken = macs_for(targets="unassigned", target_names=targets)
    broken["eth3"] = "Unassigned"
    node = "Spring-Taylor-ec01"
    console = FakeConsole({51701: [
        login_script(node) + [
            drain_prompt(node),
            show_interfaces(node, broken, target_names=targets),
        ],
    ]})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(BuildContext.from_manifest(manifest), make_io(tmp_path))

    assert not result.ok
    assert "positionally usable at wan1=Unassigned" in result.summary
    assert "configure terminal" not in console.sessions[0].sent


def test_discovery_uses_exact_site_node_name(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A longer foreign site name must never satisfy this site's role."""
    ctx = make_ctx()
    node_name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    ssh = FakeSsh(lines=[
        (f"North-{node_name}", node_uuid, 51000),
        (node_name, node_uuid, 51701),
    ])
    install_seams(monkeypatch, ssh=ssh)
    ledger = CallLedger()

    ports = mac_assign._discover_ports(
        ctx, ledger, lambda _before: None, ["ec01"],
        live_ports={"ec01": 51701}, required=["ec01"])

    assert ports == {"ec01": 51701}
    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND]
    assert ledger.records[-1]["ok"] is True


@pytest.mark.parametrize("suffix", [
    ("--other-C", "45123junk"),
    ("-C", "51701junk"),
    ("-C", "0"),
    ("-C", "65536"),
    ("-C",),
    ("-t", "Duplicate-node"),
    ("-uuid", "00000000-0000-0000-0000-000000000000"),
])
@pytest.mark.parametrize("executable", [
    WRAPPER_PATH,
    "/tmp/qemu_wrapper",
    "prefix/opt/unetlab/wrappers/qemu_wrapper",
])
def test_discovery_ignores_malformed_wrapper_lines(
        monkeypatch: pytest.MonkeyPatch,
        suffix: tuple[str, ...], executable: str) -> None:
    ctx = make_ctx()
    name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    invalid = wrapper_record("-t", name, "-uuid", node_uuid, *suffix)
    if executable != WRAPPER_PATH:
        invalid = "\x1f".join(
            ("1234", executable, "-t", name, "-uuid", node_uuid, *suffix)
        ) + "\n"
    valid = wrapper_record("-t", name, "-uuid", node_uuid, "-C", "51701")
    output = invalid
    monkeypatch.setattr(ecv_register, "ssh_exec",
                        lambda _command: (0, output, ""))
    ledger = CallLedger()

    with pytest.raises(ValueError, match="no running qemu_wrapper console line"):
        mac_assign._discover_ports(
            ctx, ledger, lambda _before: None, ["ec01"],
            live_ports={"ec01": 51701})

    output = valid + invalid.replace(name, "Foreign-node")
    assert mac_assign._discover_ports(
        ctx, ledger, lambda _before: None, ["ec01"],
        live_ports={"ec01": 51701}) == {"ec01": 51701}


def test_discovery_ignores_valid_options_on_non_wrapper(
        monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = make_ctx()
    name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    args = ("-t", name, "-uuid", node_uuid, "-C", "51701")
    monkeypatch.setattr(ecv_register, "ssh_exec",
                        lambda _command: (
                            0, "\x1f".join(("1234", "/tmp/qemu_wrapper",
                                            *args)) + "\n", ""))
    with pytest.raises(ValueError, match="no running qemu_wrapper console line"):
        mac_assign._discover_ports(
            ctx, CallLedger(), lambda _before: None, ["ec01"],
            live_ports={"ec01": 51701})

    monkeypatch.setattr(
        ecv_register, "ssh_exec",
        lambda _command: (
            0, wrapper_record(*args)
            + "\x1f".join(("1235", "/tmp/qemu_wrapper", "-t",
                           "Foreign-node", "-C", "51701")) + "\n", ""))
    assert mac_assign._discover_ports(
        ctx, CallLedger(), lambda _before: None, ["ec01"],
        live_ports={"ec01": 51701}) == {"ec01": 51701}


def test_discovery_preserves_wrapper_argv_boundaries(
        monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = make_ctx()
    name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    spoofed = wrapper_record(
        "-d", "-t Fake -C 51701", "-uuid", node_uuid)
    proper = wrapper_record(
        "-d", "-t", name, "-uuid", node_uuid, "-C", "51701")
    monkeypatch.setattr(ecv_register, "ssh_exec",
                        lambda _command: (0, spoofed + proper, ""))

    assert mac_assign._discover_ports(
        ctx, CallLedger(), lambda _before: None, ["ec01"],
        live_ports={"ec01": 51701}) == {"ec01": 51701}
    assert "/proc/[0-9]*/cmdline" in mac_assign._WRAPPER_SCAN_COMMAND
    assert r"\x1f" in mac_assign._WRAPPER_SCAN_COMMAND


@pytest.mark.parametrize(("port", "foreign_option"), [
    (45123, ("--other-C", "45123junk")),
    (51701, ("-C", "51701junk")),
])
def test_malformed_wrapper_does_not_claim_selected_port(
        monkeypatch: pytest.MonkeyPatch, port: int,
        foreign_option: tuple[str, ...]) -> None:
    ctx = make_ctx()
    name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    output = (wrapper_record("-t", name, "-uuid", node_uuid,
                             "-C", str(port))
              + wrapper_record("-t", "Foreign-node", *foreign_option))
    monkeypatch.setattr(ecv_register, "ssh_exec",
                        lambda _command: (0, output, ""))

    assert mac_assign._discover_ports(
        ctx, CallLedger(), lambda _before: None, ["ec01"],
        live_ports={"ec01": port}) == {"ec01": port}


@pytest.mark.parametrize("malformed", [
    ("-uuid", "foreign", "-C", "51701"),
    ("-t", "one", "-t", "two", "-C", "51701"),
    ("-t", "one", "-uuid", "a", "-uuid", "b", "-C", "51701"),
    ("-t", "one", "-C", "51702", "-C", "51701"),
    ("-t", "-C", "51701"),
])
def test_malformed_identity_with_valid_port_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        malformed: tuple[str, ...]) -> None:
    set_eve_env(monkeypatch)
    ssh = FakeSsh()

    def scan(command: str, *, timeout: float = 90.0) -> tuple[int, str, str]:
        status, out, err = ssh(command, timeout=timeout)
        return status, out + wrapper_record(*malformed, pid="9999"), err

    console = FakeConsole()
    monkeypatch.setattr(ecv_register, "ssh_exec", scan)
    monkeypatch.setattr(ecv_register, "open_console", console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert not result.ok
    assert "ambiguous console" in result.summary
    assert "unidentified (PID 9999)" in result.summary
    assert console.opens == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


@pytest.mark.parametrize("url", [
    None, "", "http://eve-host:51702", "telnet://eve-host",
    "telnet://eve-host:51702junk", "telnet://eve-host:0",
    "telnet://eve-host:65536", "telnet://eve-host:51702/path",
    "telnet://[::::]:51702",
])
def test_invalid_live_console_url_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str | None) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    ec02 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec02"])["ec02"]
    if url is None:
        del nodes[ec02["id"]]["url"]
    else:
        nodes[ec02["id"]]["url"] = url
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "mac_assign set phase failed for ec02" in result.summary
    assert "missing or invalid console URL" in result.summary
    assert ssh.calls == [] and console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_live_console_host_mismatch_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    ec02 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec02"])["ec02"]
    nodes[ec02["id"]]["url"] = "telnet://other-host:51702"
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)
    result = mac_assign.run(ctx, make_io(tmp_path))

    assert not result.ok
    assert "missing or invalid console URL" in result.summary
    assert ssh.calls == [] and console.opens == []


@pytest.mark.parametrize(("host", "url"), [
    ("EVE-Host.", "telnet://eve-host:51701"),
    ("[::1]", "telnet://[0:0:0:0:0:0:0:1]:51701"),
    ("127.0.0.1", "telnet://127.0.0.1:51701"),
])
def test_console_host_normalization(host: str, url: str) -> None:
    assert mac_assign._live_console_port(url, host) == 51701
    assert mac_assign._live_console_port(url, "") == 0
    assert mac_assign._live_console_port("telnet://.:51701", ".") == 0


@pytest.mark.parametrize("state", ["mismatch", "match", "unavailable"])
def test_enrolled_probe_revalidates_after_first_appliance(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        state: str) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    ctx = make_ctx()
    ec02 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec02"])["ec02"]
    reads = 0

    def live_nodes(_ctx: BuildContext) -> dict[str, Any]:
        nonlocal reads
        reads += 1
        if reads >= 4 and state == "unavailable":
            raise ConnectionError("EVE unavailable")
        nodes = planned_live_nodes(ctx)
        if reads >= 4:
            nodes[ec02["id"]]["url"] = f"telnet://{EVE_ENV['EVE_HOST']}:51802"
        return nodes

    def scan(command: str, *, timeout: float = 90.0) -> tuple[int, str, str]:
        ports = dict(LAB_NODE_PORTS)
        if reads >= 4 and state == "match":
            ports["Spring-Taylor-ecv02"] = 51802
        return FakeSsh(ports=ports)(command, timeout=timeout)

    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map", live_nodes)
    monkeypatch.setattr(ecv_register, "ssh_exec", scan)
    console = FakeConsole({
        51701: fast_sessions("Spring-Taylor-ecv01"),
        51802: [["Spring-Taylor-EC02 # "]],
    })
    monkeypatch.setattr(ecv_register, "open_console", console)
    io = make_io(
        tmp_path, tree=[{"hostName": "Spring-Taylor-EC02"}],
        discovered=[{"applianceInfo": {"site": "SPR1-EC02"},
                     "hostname": "Spring-Taylor-EC02"}])
    result = mac_assign.run(ctx, io)

    assert reads == 4
    if state == "match":
        assert result.ok, result.summary
        assert [port for _host, port in console.opens] == [51701, 51802]
        assert mac_detail(tmp_path)["interface_macs"][1]["console_port"] == 51802
    else:
        assert not result.ok
        if state == "mismatch":
            assert "live advertised console port 51802" in result.summary
        else:
            assert "live lab" in result.summary and "unavailable" in result.summary
        assert [port for _host, port in console.opens] == [51701]


def test_live_console_port_mismatch_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    ec02 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec02"])["ec02"]
    nodes[ec02["id"]]["url"] = f"telnet://{EVE_ENV['EVE_HOST']}:51999"
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "mac_assign set phase failed for ec02" in result.summary
    assert "live advertised console port 51999" in result.summary
    assert "ps discovered port 51702" in result.summary
    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND]
    assert console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_assignment_revalidates_later_live_console_port(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    ctx = make_ctx()
    ec02 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec02"])["ec02"]
    live_reads: list[int] = []

    def live_nodes(_ctx: BuildContext) -> dict[str, Any]:
        live_reads.append(1)
        nodes = planned_live_nodes(ctx)
        if len(live_reads) >= 6:
            nodes[ec02["id"]]["url"] = f"telnet://{EVE_ENV['EVE_HOST']}:51802"
        return nodes

    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map", live_nodes)
    ssh_calls: list[str] = []

    def ssh_exec(command: str, *,
                 timeout: float = 90.0) -> tuple[int, str, str]:
        ssh_calls.append(command)
        ports = dict(LAB_NODE_PORTS)
        if len(ssh_calls) >= 6:
            ports["Spring-Taylor-ecv02"] = 51802
        return FakeSsh(ports=ports)(command, timeout=timeout)

    monkeypatch.setattr(ecv_register, "ssh_exec", ssh_exec)
    console = FakeConsole({
        51701: set_sessions("Spring-Taylor-ecv01", before="unassigned",
                            after="assigned"),
        51802: set_sessions("Spring-Taylor-ecv02", before="unassigned",
                            after="assigned"),
    })
    monkeypatch.setattr(ecv_register, "open_console", console)

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert result.ok, result.summary
    assert len(live_reads) == 9
    assert ssh_calls == [mac_assign._WRAPPER_SCAN_COMMAND] * 9
    assert [port for _host, port in console.opens] == [
        51701, 51701, 51701, 51802, 51802, 51802,
    ]


def test_assignment_revalidation_disagreement_refuses_second_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    ctx = make_ctx()
    ec02 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec02"])["ec02"]
    live_reads: list[int] = []

    def live_nodes(_ctx: BuildContext) -> dict[str, Any]:
        live_reads.append(1)
        nodes = planned_live_nodes(ctx)
        if len(live_reads) >= 6:
            nodes[ec02["id"]]["url"] = f"telnet://{EVE_ENV['EVE_HOST']}:51802"
        return nodes

    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map", live_nodes)
    ssh, _ = install_seams(monkeypatch)
    console = FakeConsole({
        51701: set_sessions("Spring-Taylor-ecv01", before="unassigned",
                            after="assigned"),
    })
    monkeypatch.setattr(ecv_register, "open_console", console)

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert not result.ok
    assert "live advertised console port 51802" in result.summary
    assert "ps discovered port 51702" in result.summary
    assert len(live_reads) == 6
    assert len(ssh.calls) == 6
    assert [port for _host, port in console.opens] == [51701] * 3
    assert console.consumed()


@pytest.mark.parametrize("retry_phase", ["boot", "login"])
@pytest.mark.parametrize("change", ["port", "replacement", "none"])
def test_every_connection_retry_revalidates(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        retry_phase: str, change: str) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    monkeypatch.setattr(mac_assign, "BOOT_WAIT_BUDGET_S", 10.0)
    ctx = BuildContext.from_manifest(standalone_manifest())
    identity = mac_assign._resolve_planned_lab_nodes(ctx, ["ec01"])["ec01"]
    reads = 0

    def live_nodes(_ctx: BuildContext) -> dict[str, Any]:
        nonlocal reads
        reads += 1
        nodes = planned_live_nodes(ctx)
        if reads >= 4 and change == "port":
            nodes[identity["id"]]["url"] = f"telnet://{EVE_ENV['EVE_HOST']}:51801"
        return nodes

    def ssh_exec(command: str, *,
                 timeout: float = 90.0) -> tuple[int, str, str]:
        if reads >= 4 and change == "replacement":
            entries = [("Foreign-node", "foreign-uuid", 51701)]
        else:
            port = 51801 if reads >= 4 and change == "port" else 51701
            entries = [(identity["name"], identity["uuid"], port)]
        return FakeSsh(lines=entries)(command, timeout=timeout)

    node = "Spring-Taylor-ec01"
    scripts = set_sessions(node, before="unassigned", after="assigned",
                           target_names=("mgmt0", "lan0", "wan0"))
    if retry_phase == "login":
        scripts = [[f"{node} login:", TimeoutError("booting")], *scripts]
    console = FakeConsole({51701: scripts})
    attempts: list[int] = []

    def open_console(host: str, port: int) -> FakeSession:
        attempts.append(port)
        if retry_phase == "boot" and len(attempts) == 1:
            raise OSError("connection refused")
        return console(host, port)

    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map", live_nodes)
    monkeypatch.setattr(ecv_register, "ssh_exec", ssh_exec)
    monkeypatch.setattr(ecv_register, "open_console", open_console)
    result = mac_assign.run(ctx, make_io(tmp_path))

    if change == "none":
        assert result.ok, result.summary
        assert attempts == [51701] * 4
        assert console.consumed()
        assert "reboot noconfirm" in console.sessions[-3].sent
    else:
        assert not result.ok
        assert "refusing to open" in result.summary
        assert attempts == [51701]
        assert reads == 4
        assert all(not any("mac address" in line or line in
                           ("write memory", "reboot noconfirm")
                           for line in session.sent)
                   for session in console.sessions)


@pytest.mark.parametrize("connection", [2, 3])
def test_reboot_reconnections_revalidate(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        connection: int) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    ctx = BuildContext.from_manifest(standalone_manifest())
    identity = mac_assign._resolve_planned_lab_nodes(ctx, ["ec01"])["ec01"]
    reads = 0

    def live_nodes(_ctx: BuildContext) -> dict[str, Any]:
        nonlocal reads
        reads += 1
        nodes = planned_live_nodes(ctx)
        if reads >= connection + 2:
            nodes[identity["id"]]["name"] = "Replacement-ecv01"
        return nodes

    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map", live_nodes)
    console = FakeConsole({51701: set_sessions(
        "Spring-Taylor-ec01", before="unassigned", after="assigned",
        target_names=("mgmt0", "lan0", "wan0"))})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert not result.ok
    assert "live identity" in result.summary
    assert len(console.opens) == connection - 1
    assert console.sessions[0].sent[-1] == "reboot noconfirm"
    assert all(session.closed for session in console.sessions)


def test_non_target_roster_console_collision_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    targets = mac_assign._resolve_planned_lab_nodes(ctx, list(ctx.appliances))
    other = next(node for node in nodes.values()
                 if str(node["id"]) not in {item["id"] for item in targets.values()})
    other["url"] = f"telnet://{EVE_ENV['EVE_HOST']}:51701"
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert not result.ok
    assert "roster node" in result.summary and "51701" in result.summary
    assert ssh.calls == [] and console.opens == []


@pytest.mark.parametrize("url", [None, "", "telnet://eve-host:51701junk"])
def test_non_target_roster_console_url_handling(
        monkeypatch: pytest.MonkeyPatch, url: str | None) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    targets = mac_assign._resolve_planned_lab_nodes(ctx, list(ctx.appliances))
    target_ids = {item["id"] for item in targets.values()}
    other = next(node for node in nodes.values()
                 if str(node["id"]) not in target_ids)
    other["url"] = url
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)

    if url:
        with pytest.raises(ValueError, match="invalid console URL"):
            mac_assign._verify_live_lab_nodes(ctx, list(ctx.appliances))
    else:
        assert mac_assign._verify_live_lab_nodes(
            ctx, list(ctx.appliances)) == {"ec01": 51701, "ec02": 51702}


def test_enrolled_without_proven_process_never_opens_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = BuildContext.from_manifest(standalone_manifest())
    ssh, console = install_seams(monkeypatch, ssh=FakeSsh(empty=True))
    io = make_io(tmp_path, tree=[{"hostName": "Spring-Taylor-EC01"}],
                 discovered=[{"applianceInfo": {"site": "SPR1-EC01"},
                              "hostname": "silverpeak-factory"}])

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "console port is unavailable" in result.summary
    assert len(ssh.calls) == 1 and console.opens == []


@pytest.mark.parametrize("delimiter", ["\r", "\n", "\x1f"])
def test_wrapper_producer_refuses_unframed_argv(delimiter: str) -> None:
    command = shlex.split(mac_assign._WRAPPER_SCAN_COMMAND)
    raw = (WRAPPER_PATH.encode() + b"\0-t\0Foreign" + delimiter.encode()
           + b"node\0-C\0" + b"51701\0")
    setup = (
        "import builtins, glob, io\n"
        "glob.glob = lambda pattern: ['/proc/123/cmdline']\n"
        f"builtins.open = lambda *args: io.BytesIO({raw!r})\n"
    )
    result = subprocess.run([command[0], command[1], setup + command[2]],
                            capture_output=True, check=False)
    assert result.returncode != 0
    assert b"invalid qemu_wrapper argv framing" in result.stderr
    assert result.stdout == b""


def test_process_claims_preserve_cr_and_distinct_pids(
        monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = make_ctx()
    name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    exact = wrapper_record("-t", name, "-uuid", node_uuid, "-C", "51701")
    foreign = wrapper_record("-extra", "text\rforeign", "-t", "Foreign-node",
                             "-uuid", "other", "-C", "51701", pid="1235")
    duplicate = wrapper_record("-t", name, "-uuid", node_uuid, "-C", "51701",
                               pid="1235")
    assert mac_assign._wrapper_claims(foreign.rstrip("\n")) == [
        ("1235", "foreign-node", "other", 51701)]
    for extra in (foreign, duplicate):
        monkeypatch.setattr(ecv_register, "ssh_exec",
                            lambda _command: (0, exact + extra, ""))
        with pytest.raises(ValueError, match="ambiguous console") as error:
            mac_assign._discover_ports(
                ctx, CallLedger(), lambda _before: None, ["ec01"],
                live_ports={"ec01": 51701})
        assert "PID 1234" in str(error.value)
        assert "PID 1235" in str(error.value)


@pytest.mark.parametrize("changed_field", ["id", "name", "template"])
def test_live_identity_mismatch_refuses_before_any_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        changed_field: str) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    planned = mac_assign._resolve_planned_lab_nodes(ctx, ["ec02"])["ec02"]
    node = nodes[planned["id"]]
    if changed_field == "id":
        node["id"] = "999"
    elif changed_field == "name":
        node["name"] = "Foreign-ecv02"
    else:
        node["template"] = "Silveredge"
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "mac_assign set phase failed" in result.summary
    assert "live identit" in result.summary
    assert "planned identity" in result.summary
    assert planned["name"] in result.summary
    assert {"id": "999", "name": "Foreign-ecv02",
            "template": "Silveredge"}[changed_field] in result.summary
    assert ssh.calls == []
    assert console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


@pytest.mark.parametrize("missing", ["empty", "ec02"])
def test_missing_live_role_refuses_before_any_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx) if missing == "ec02" else {}
    if nodes:
        ec02 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec02"])["ec02"]
        del nodes[ec02["id"]]
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "mac_assign set phase failed" in result.summary
    assert "live identities" in result.summary and "planned identity" in result.summary
    assert ssh.calls == [] and console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_ambiguous_live_role_refuses_before_any_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    nodes["999"] = {"id": 999, "name": "Other-ecv02",
                    "template": "silveredge"}
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "cannot resolve live lab identity" in result.summary
    assert "live identities" in result.summary and "planned identity" in result.summary
    assert "Other-ecv02" in result.summary
    assert ssh.calls == [] and console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_unavailable_live_lab_refuses_without_leaking_error(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)

    def unavailable(_ctx: BuildContext) -> dict[str, Any]:
        raise ConnectionError("sensitive-session-value")

    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map", unavailable)
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert not result.ok
    assert "mac_assign set phase failed" in result.summary
    assert "live lab" in result.summary and "planned identities" in result.summary
    assert "sensitive-session-value" not in result.summary
    assert ssh.calls == [] and console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


@pytest.mark.parametrize(("field", "value"), [
    ("id", "999"), ("name", "Foreign-ecv01"),
    ("template", "Silveredge"), ("url", "http://eve-host:51701"),
])
def test_enrolled_live_mismatch_never_opens_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        field: str, value: str) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    ec01 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec01"])["ec01"]
    nodes[ec01["id"]][field] = value
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)
    tree = [{"hostName": "Spring-Taylor-EC01"},
            {"hostName": "Spring-Taylor-EC02"}]
    discovered = [
        {"applianceInfo": {"site": f"SPR1-EC0{i}"},
         "hostname": f"Spring-Taylor-EC0{i}"}
        for i in (1, 2)]
    io = make_io(tmp_path, tree=tree, discovered=discovered)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "mac_assign set phase failed" in result.summary
    assert ssh.calls == [] and console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


@pytest.mark.parametrize("error", [
    ConfigMissingError("eve_api", ["EVE_API_USER"]),
    ConnectionError("sensitive-session-value"),
])
def test_enrolled_unavailable_live_lab_uses_registration_fast_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        error: Exception) -> None:
    set_eve_env(monkeypatch)

    def unavailable(_ctx: BuildContext) -> dict[str, Any]:
        raise error

    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map", unavailable)
    ssh, console = install_seams(monkeypatch)
    tree = [{"hostName": f"Spring-Taylor-EC0{i}"} for i in (1, 2)]
    discovered = [
        {"applianceInfo": {"site": f"SPR1-EC0{i}"},
         "hostname": f"Spring-Taylor-EC0{i}"}
        for i in (1, 2)]
    io = make_io(tmp_path, tree=tree, discovered=discovered)

    result = mac_assign.run(make_ctx(), io)

    assert result.ok, result.summary
    assert "fast path" in result.summary
    assert "sensitive-session-value" not in result.summary
    assert ssh.calls == [] and console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_enrolled_invalid_live_response_does_not_use_fast_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)

    def invalid(_ctx: BuildContext) -> dict[str, Any]:
        raise ValueError("invalid response")

    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map", invalid)
    ssh, console = install_seams(monkeypatch)
    tree = [{"hostName": f"Spring-Taylor-EC0{i}"} for i in (1, 2)]
    discovered = [
        {"applianceInfo": {"site": f"SPR1-EC0{i}"},
         "hostname": f"Spring-Taylor-EC0{i}"}
        for i in (1, 2)]
    io = make_io(tmp_path, tree=tree, discovered=discovered)

    result = mac_assign.run(make_ctx(), io)

    assert not result.ok
    assert "mac_assign set phase failed: invalid live lab response" in result.summary
    assert ssh.calls == [] and console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_mixed_enrollment_duplicate_live_ports_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    identities = mac_assign._resolve_planned_lab_nodes(ctx, ["ec01", "ec02"])
    nodes[identities["ec02"]["id"]]["url"] = f"telnet://{EVE_ENV['EVE_HOST']}:51701"
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    cold = identities["ec01"]
    ssh = FakeSsh(lines=[(cold["name"], cold["uuid"], 51701)])
    ssh, console = install_seams(monkeypatch, ssh=ssh)
    io = make_io(tmp_path, tree=[{"hostName": "Spring-Taylor-EC02"}])

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "mac_assign set phase failed" in result.summary
    assert "port 51701" in result.summary
    assert "ec01 and ec02" in result.summary
    assert console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)
    assert ssh.calls == []


def test_enrolled_live_port_disagreement_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    nodes = planned_live_nodes(ctx)
    ec01 = mac_assign._resolve_planned_lab_nodes(ctx, ["ec01"])["ec01"]
    nodes[ec01["id"]]["url"] = f"telnet://{EVE_ENV['EVE_HOST']}:51999"
    monkeypatch.setattr(mac_assign.eve_start, "live_lab_node_map",
                        lambda _ctx: nodes)
    ssh, console = install_seams(monkeypatch)
    tree = [{"hostName": f"Spring-Taylor-EC0{i}"} for i in (1, 2)]
    discovered = [
        {"applianceInfo": {"site": f"SPR1-EC0{i}"},
         "hostname": f"Spring-Taylor-EC0{i}"}
        for i in (1, 2)]
    io = make_io(tmp_path, tree=tree, discovered=discovered)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "live advertised console port 51999" in result.summary
    assert "ps discovered port 51701" in result.summary
    assert len(ssh.calls) == 1
    assert console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_discovery_rejects_multiple_exact_node_ports(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Ambiguous exact-node ports fail rather than selecting the first."""
    ctx = make_ctx()
    node_name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    ssh = FakeSsh(lines=[
        (node_name, node_uuid, 51701),
        (node_name, node_uuid, 51799),
    ])
    install_seams(monkeypatch, ssh=ssh)
    ledger = CallLedger()

    with pytest.raises(ValueError, match="multiple running.*51701.*51799"):
        mac_assign._discover_ports(
            ctx, ledger, lambda _before: None, ["ec01"],
            live_ports={"ec01": 51701}, required=["ec01"])

    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND]
    assert ledger.records[-1]["ok"] is True


def test_discovery_rejects_same_name_foreign_uuid_before_console_use(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A same-name process with another UUID cannot be used for writes."""
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    node_name, _node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    ssh = FakeSsh(lines=[
        (node_name, "00000000-0000-0000-0000-000000000000", 51701),
    ])
    console = FakeConsole()
    install_seams(monkeypatch, ssh=ssh, console=console)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "ambiguous console" in result.summary
    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND]
    assert console.opens == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_discovery_rejects_foreign_claim_on_exact_node_port(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A foreign wrapper cannot share the selected node's console port."""
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    node_name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    ssh = FakeSsh(lines=[
        (node_name, node_uuid, 51701),
        ("Foreign-node", "00000000-0000-0000-0000-000000000000", 51701),
    ])
    console = FakeConsole()
    install_seams(monkeypatch, ssh=ssh, console=console)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "51701" in result.summary
    assert "foreign-node" in result.summary
    assert "ambiguous console" in result.summary
    assert ssh.calls == [mac_assign._WRAPPER_SCAN_COMMAND]
    assert console.opens == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_mixed_enrollment_rejects_foreign_claim_without_exact_match(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A foreign-only claim on the enrolled peer's live port blocks all work."""
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    identities = mac_assign._resolve_planned_lab_nodes(
        ctx, ["ec01", "ec02"])
    ssh = FakeSsh(lines=[
        (identities["ec01"]["name"], identities["ec01"]["uuid"], 51701),
        ("Foreign-node", "00000000-0000-0000-0000-000000000000", 51702),
    ])
    console = FakeConsole()
    install_seams(monkeypatch, ssh=ssh, console=console)
    io = make_io(tmp_path, tree=[{"hostName": "Spring-Taylor-EC02"}])

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "51702" in result.summary and "foreign-node" in result.summary
    assert "ambiguous console" in result.summary
    assert console.opens == [] and console.sessions == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


def test_discovery_rejects_uuidless_claim_before_console_use(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    ctx = make_ctx()
    node_name, node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    ssh = FakeSsh(lines=[(node_name, node_uuid, 51701)])

    def ps_with_uuidless_claim(command: str, *,
                               timeout: float = 90.0) -> tuple[int, str, str]:
        status, out, err = ssh(command, timeout=timeout)
        return (status, out + wrapper_record(
            "-t", "Foreign-node", "-C", "51701"), err)

    console = FakeConsole()
    install_seams(monkeypatch, console=console)
    monkeypatch.setattr(ecv_register, "ssh_exec", ps_with_uuidless_claim)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert not result.ok
    assert "51701" in result.summary and "foreign-node" in result.summary
    assert "ambiguous console" in result.summary
    assert console.opens == []
    assert not any(call["method"] == "TELNET" for call in io.calls)


@pytest.mark.parametrize(
    ("nodes", "expected_id"),
    [
        ([("1", "custom-router", "silveredge")], "1"),
        ([("1", "custom-router", "silveredge"),
          ("2", "decoy-ec01", "vpcs")], "1"),
        ([("1", "actual-ec01", "silveredge"),
          ("2", "actual-ec02", "silveredge"),
          ("3", "decoy-ec01", "vpcs")], "1"),
        ([("1", "other-a", "silveredge"),
          ("2", "other-b", "silveredge"),
          ("3", "decoy-ec01", "vpcs")], None),
        ([("1", "first-ec01", "silveredge"),
          ("2", "second-ec01", "silveredge")], None),
        ([("1", "decoy-ec01", "vpcs")], None),
    ],
)
def test_lab_resolution_uses_boot_template_and_role_rules(
        tmp_path: Path, nodes: list[tuple[str, str, str]],
        expected_id: str | None) -> None:
    lab = tmp_path / "source.unl"
    lab.write_text(
        '<lab name="Source"><topology><nodes>'
        + "".join(
            f'<node id="{node_id}" name="{name}" template="{template}" '
            f'uuid="source-{node_id}"/>'
            for node_id, name, template in nodes
        )
        + "</nodes></topology></lab>", encoding="utf-8")
    ctx = BuildContext.from_manifest(standalone_manifest(), source_lab=lab)

    if expected_id is None:
        with pytest.raises(ValueError, match="exactly one node name/UUID"):
            mac_assign._resolve_lab_node_names(ctx, ["ec01"])
    else:
        name = next(name for node_id, name, _ in nodes if node_id == expected_id)
        assert mac_assign._resolve_lab_node_names(ctx, ["ec01"]) == {
            "ec01": (name, ctx.new_uuid(expected_id)),
        }


def test_lab_identity_resolution_rejects_duplicate_same_name_entries(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Duplicate node rows are ambiguous even when names/UUIDs coincide."""
    ctx = make_ctx()
    plan = ctx.identity_plan()
    node_name, _node_uuid = mac_assign._resolve_lab_node_names(
        ctx, ["ec01"])["ec01"]
    ec01 = next(row for row in plan["nodes"]
                if str(row.get("new_name", "")).casefold()
                == node_name.casefold())
    plan["nodes"].append(dict(ec01))
    monkeypatch.setattr(ctx, "identity_plan", lambda: plan)

    with pytest.raises(ValueError, match="exactly one node name/UUID"):
        mac_assign._resolve_lab_node_names(ctx, ["ec01"])


def test_lab_resolution_rejects_missing_ec02_with_sole_ec(
        tmp_path: Path) -> None:
    lab = tmp_path / "source.unl"
    lab.write_text(
        '<lab name="Source"><topology><nodes>'
        '<node id="1" name="custom-router" template="silveredge" uuid="u1"/>'
        '</nodes></topology></lab>', encoding="utf-8")
    ctx = BuildContext.from_manifest(spring_manifest(), source_lab=lab)

    with pytest.raises(ValueError, match="exactly one node name/UUID"):
        mac_assign._resolve_lab_node_names(ctx, ["ec02"])


def test_noncanonical_names_fail_before_transport(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unsupported names fail before enrollment or EVE interaction."""
    manifest = named_edge_manifest()
    manifest["interfaces"] = [
        {"role": "lan", "name": "lan0", "vlan": 248,
         "cidr": "192.168.248.0/24"},
        {"role": "lan", "name": "lan1", "vlan": 249,
         "cidr": "192.168.249.0/24"},
        {"role": "wan", "name": "wan0", "vlan": 92,
         "cidr": "192.168.92.0/24", "label": "LOCAL_INET"},
        {"role": "wan", "name": "wan2", "vlan": 93,
         "cidr": "192.168.93.0/24", "label": "LOCAL_INET2"},
    ]
    ctx = BuildContext.from_manifest(manifest)
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert result.ok is False
    assert "mac_assign set phase failed for ec01" in result.summary
    assert "Spring-Taylor" in result.summary
    assert "lan1" in result.summary and "wan2" in result.summary
    assert "supported set is {lan0, wan0, wan1}" in result.summary
    assert io.calls == []
    assert ssh.calls == []
    assert console.opens == []


@pytest.mark.parametrize(("name", "reported"), [
    ("lan9", "lan9"),
    ("", "<empty>"),
])
def test_legacy_noncanonical_rendered_name_fails_before_transport(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str,
        reported: str) -> None:
    ctx = BuildContext.from_manifest(standalone_manifest())
    source = json.loads(ctx.src_deployment_ec01.read_text(encoding="utf-8"))
    next(row for row in source["modeIfs"] if row["devNum"] == "rtr1")[
        "ifName"] = name
    ctx.src_deployment_ec01 = tmp_path / "deployment.json"
    ctx.src_deployment_ec01.write_text(json.dumps(source), encoding="utf-8")
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert result.ok is False
    assert f"unsupported interface name(s) [{reported}]" in result.summary
    assert io.calls == []
    assert ssh.calls == []
    assert console.opens == []


def test_legacy_rendered_names_preserve_canonical_slot_gaps(
        tmp_path: Path) -> None:
    ctx = BuildContext.from_manifest(standalone_manifest())
    source = json.loads(ctx.src_deployment_ec01.read_text(encoding="utf-8"))
    next(row for row in source["modeIfs"] if row["devNum"] == "rtr2")[
        "ifName"] = "wan1"
    ctx.src_deployment_ec01 = tmp_path / "deployment.json"
    ctx.src_deployment_ec01.write_text(json.dumps(source), encoding="utf-8")

    targets = mac_assign._targets(ctx, "ec01")

    assert targets == ["mgmt0", "lan0", "wan1"]
    assert mac_assign._target_pool_slots(ctx, targets) == {
        "mgmt0": 0, "lan0": 1, "wan1": 3,
    }


def test_more_than_four_targets_refuse_before_transport(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The four-target cap remains enforced independently of name validation."""
    ctx = BuildContext.from_manifest(named_edge_manifest())
    over_limit = ["mgmt0", "lan0", "wan0", "wan1", "wan1"]
    monkeypatch.setattr(mac_assign, "_target_candidates",
                        lambda _ctx, _appliance: list(over_limit))
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path)

    result = mac_assign.run(ctx, io)

    assert result.ok is False
    assert "four-slot HW-address pool (eth0..eth3)" in result.summary
    assert "mgmt0, lan0, wan0, wan1, wan1" in result.summary
    assert io.calls == []
    assert ssh.calls == []
    assert console.opens == []
    plan = io.read_json("mac-assign.json")
    assert plan["target_slot_policy"]["max_targets"] == 4
    assert plan["target_slot_policy"]["pool_interfaces"] == [
        "eth0", "eth1", "eth2", "eth3",
    ]
    assert plan["target_slot_policy"]["targets_by_appliance"]["ec01"] == (
        over_limit
    )
