"""mac_assign execute — ECOS interface-MAC assignment as a CONSOLE flow
on the BARE appliance (Greg's live-calibrated recipe, 2026-12-11).

Mocked seams ONLY: the console machinery is ecv_register's own (the
stage imports ``_console_login`` / ``READ_PROMPTS`` / the ps-port
regexes and calls ``ecv_register.ssh_exec`` + ``ecv_register.open_console``),
so the seams are patched ONCE on ``ecv_register`` — one login ladder,
one set of fakes, no duplicated ladder.  Orchestrator reads include the
appliance tree and pre-assignment discovery rows; the fake defaults to
empty rows so the cold-box factory path remains the baseline.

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
6. standalone and HA deployments use the live EVE identity;
7. the two LIVE read fixes (run 4ab5556e): every login's
   stale-prompt drain read (nudge + read, so a console already at
   ``#`` cannot hand its residual prompt to ``show interfaces``), and
   the 180 s streaming cap carried by BOTH ``show interfaces`` reads;
   login replies use the shared 60 s response budget, other short
   command replies keep the 20 s budget;
8. the drain's off-by-one (runs 196a7580 / d390059d): the drain's
   nudge manufactures a prompt P2 that SURVIVES the drain, so the
   show read is a LOOP that re-reads a prompt-only chunk (extra read,
   no re-send) until a real block header arrives — happy-path scripts
   are unchanged, only the timeout assertions became ranges (the loop
   passes the REMAINING 180 s budget, not the full 180.0).
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import subprocess
from time import sleep as real_sleep
from types import SimpleNamespace
from typing import Any

import pytest

from pipeline import telnet_console
from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO, ecv_register, eve_start, mac_assign
from pipeline.telnet_console import TelnetConsole

SOURCE_LAB = Path(__file__).resolve().parents[1] / "fixtures/spr1/Yoder-Taylor.unl"

ORCH_BASE = "https://orch.example/gms/rest"

#: Obviously-fake EVE ssh transport env — a PATH, never a value; the
#: ledger record scrubs the host into ``<EVE_HOST>``.
EVE_ENV: dict[str, str] = {
    "EVE_HOST": "192.0.2.10",
    "EVE_SSH_USER": "root",
    "EVE_SSH_KEY": "/keys/fake-ed25519-macassign",
}

NODE_PORTS: dict[str, int] = {
    "Spring-Taylor-ec01": 51701,
    "Spring-Taylor-ec02": 51702,
}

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
PRODUCTION_PROMPT_QUIET_WINDOW_S = telnet_console._PROMPT_QUIET_WINDOW_S


@pytest.fixture(autouse=True)
def _short_console_budgets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mac_assign, "BOOT_WAIT_BUDGET_S", 0.01)
    monkeypatch.setattr(mac_assign, "BOOT_POLL_READ_TIMEOUT_S", 0.01)
    monkeypatch.setattr(mac_assign, "CONSOLE_PACE_S", 0.0)
    monkeypatch.setattr(ecv_register, "CONSOLE_SETTLE_BUDGET_S", 0.01)
    monkeypatch.setattr(ecv_register, "CONSOLE_SETTLE_INTERVAL_S", 0.0)
    monkeypatch.setattr(telnet_console, "_PROMPT_QUIET_WINDOW_S", 0.002)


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
    """Standalone shape: ec01 only, NOT edge_ha (the beat's original gate)."""
    manifest = spring_manifest()
    manifest["deployment_type"] = "standalone"
    manifest["edge_ha"] = False
    manifest.pop("vrrp")
    manifest["lan"].pop("ec02_ip")
    return manifest


def make_ctx() -> BuildContext:
    return BuildContext.from_manifest(spring_manifest(), source_lab=SOURCE_LAB)


def set_eve_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """The E1-style env gate needs these BEFORE any connection."""
    for name, value in EVE_ENV.items():
        monkeypatch.setenv(name, value)


def patch_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Neutralize every pace/poll sleep and record its duration."""
    sleeps: list[float] = []
    monkeypatch.setattr(mac_assign.time, "sleep",
                        lambda seconds: sleeps.append(seconds)
                        if seconds != mac_assign.PRE_WRITE_DISCOVERY_INTERVAL_S
                        else None)
    return sleeps


class FakeTransport:
    """Enrollment and registration reads; credentials never enter call logs."""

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
def argv_bytes(*argv: str) -> bytes:
    return b"".join(a.encode() + b"\0" for a in argv)


def wrapper_cmdline(row: dict[str, Any], port: int) -> bytes:
    return argv_bytes(
        "/opt/unetlab/wrappers/qemu_wrapper", "-C", str(port), "-T", "1",
        "-t", row["new_name"], "-F", "/opt/unetlab/qemu", "-d", "0", "--",
        "-name", row["new_name"], "-uuid", row["new_uuid"])


def listener_record(pid: str, raw: bytes, executable: str | None = None
                    ) -> tuple[str, str, bytes]:
    argv0 = raw.split(b"\0", 1)[0].decode("utf-8", errors="replace")
    return pid, executable or argv0, raw


class FakeSsh:
    """The ssh seam fake: one full qemu_wrapper ps answer."""

    def __init__(self, *, ports: dict[str, int] | None = None,
                 empty: bool = False,
                 listeners: list[tuple[str, str, bytes]] | None = None,
                 listeners_after: list[tuple[str, str, bytes]] | None = None,
                 bind: str = "*", family: str = "4",
                 v6only: str = "-") -> None:
        self.ports = dict(ports) if ports is not None else dict(NODE_PORTS)
        self.empty = empty
        self.listeners = listeners  # None -> the intended wrapper listener
        self.listeners_after = listeners_after
        self.bind = bind
        self.family = family
        self.v6only = v6only
        self.calls: list[str] = []  # ps discovery only
        self.listener_calls: list[str] = []

    def _listener_answer(self, command: str) -> str:
        port = int(command.split("sport = :")[1].split("'")[0])
        listeners = self.listeners
        if len(self.listener_calls) > 1 and self.listeners_after is not None:
            listeners = self.listeners_after
        if listeners is not None:
            bind = self.bind
            if ":" in bind and not bind.startswith("["):
                bind = f"[{bind}]"
            return "".join(
                f"{self.family} {bind}:{port} {pid} {self.v6only} "
                f"{executable.encode().hex()} {raw.hex()}\n"
                for pid, executable, raw in listeners)
        rows = [row for row in make_ctx().identity_plan()["nodes"]
                if row.get("new_uuid")]
        match = [row for row in rows
                 if row["new_name"].lower().endswith(f"ecv0{port % 10}")]
        bind = self.bind
        if ":" in bind and not bind.startswith("["):
            bind = f"[{bind}]"
        return "".join(
            f"{self.family} {bind}:{port} 4242 {self.v6only} "
            f"{'/opt/unetlab/wrappers/qemu_wrapper'.encode().hex()} "
            f"{wrapper_cmdline(row, port).hex()}\n" for row in match)

    def __call__(self, command: str, *,
                 timeout: float = 90.0) -> tuple[int, str, str]:
        if "ss -H -ltnp" in command:
            self.listener_calls.append(command)
            return 0, self._listener_answer(command), ""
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

    def read_until_any(self, patterns: list[str], timeout: float, *,
                       preserve_leading: bool = False) -> str:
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

    Cold appliances use one session through reboot and readback;
    enrolled recovery reopens for reboot polling and login.
    """

    def __init__(self, scripts: dict[int, list[list[Any]]] | None = None
                 ) -> None:
        self.scripts: dict[int, list[list[Any]]] = {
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
    set_eve_env(monkeypatch)
    ssh = ssh or FakeSsh()
    console = console or FakeConsole()
    monkeypatch.setattr(ecv_register, "ssh_exec", ssh)
    monkeypatch.setattr(ecv_register, "open_console", console)
    def live_map(ctx: BuildContext) -> dict[str, Any]:
        rows = ctx.identity_plan()["nodes"]
        return {
            row["id"]: {"id": int(row["id"]), "name": row["new_name"],
                        "template": "silveredge",
                        "url": f"telnet://{EVE_ENV['EVE_HOST']}:{port}"}
            for row in rows
            for role, port in (("ecv01", 51701), ("ecv02", 51702))
            if role in row["new_name"].lower()
        }
    monkeypatch.setattr(eve_start, "live_lab_node_map", live_map)
    return ssh, console


# ---------------------------------------------------------- console text
BOOT_EULA_BANNER = (
    "Boot progress > loading ECOS\r\n"
    "License reference # 1\r\n"
    "The End User License Agreement can be viewed at\r\n"
    "http://www.silver-peak.com/download/latest/EULA.html\r\n\r\n"
)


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


def show_interfaces(node: str, macs: dict[str, str]) -> str:
    """A REAL-format ``show interfaces`` dump (live ec02 capture shape):
    eth0..eth3 (THE POOL) plus every target block, each carrying its
    indented ``HW address:`` line, closed by the privileged prompt
    landmark the console read waits on."""
    parts = [f"{node} # show interfaces"]
    for name in ("eth0", "eth1", "eth2", "eth3", *TARGETS):
        parts.append(_BLOCKS[name].strip("\n").replace("__MAC__",
                                                        macs[name]))
    parts.append(f"{node} # ")
    return "\n".join(parts)


def macs_for(*, targets: str) -> dict[str, str]:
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
    macs.update({name: value for name, value in zip(TARGETS, current)})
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
                 cold: bool = True, targets: list[str] = TARGETS
                 ) -> list[list[Any]]:
    """Cold login+set/reboot/verify uses one session; enrolled recovery
    uses separate set, reboot-poll and verify sessions.

    ``stale_first_chunk`` scripts the drain's off-by-one (runs
    196a7580 / d390059d): the FIRST ``show interfaces`` read answers
    a prompt-only chunk (the P2 the drain's nudge manufactured and
    did not consume) BEFORE the real dump — the read loop has to
    skip it.

    The scripted writes mirror the TARGETS that are Unassigned in the
    ``before`` state — a pre-set target (mgmt0 on the live box) never
    gets a write line, so the script and the flow read-for-read."""
    current = macs_for(targets=before)
    writes = [
        f"interface {name} mac address {POOL[i]}"
        for i, name in enumerate(targets) if current[name] == "Unassigned"
    ]
    set_script = login_script(node) + [
            drain_prompt(node),                             # the drain
            *([f"{node} # "] if stale_first_chunk else []),  # stale P2
            show_interfaces(node, macs_for(targets=before)),  # one read
            f"{node}(config)#",                               # configure
            *[mac_write_reply(node) for _ in writes],         # the writes
            f"{node}(config)#",                               # write memory
            reboot_banner(node),                              # reboot
        ]
    verify_script = login_script(node) + [
        drain_prompt(node),
        show_interfaces(node, macs_for(targets=after)),
    ]
    if cold:
        return [set_script + verify_script]
    return [set_script, [f"{node} login:"], verify_script]


def fast_sessions(node: str) -> list[list[Any]]:
    """One session: login + the drain + the single read that proves the
    fast path."""
    return [login_script(node) + [
        drain_prompt(node),
        show_interfaces(node, macs_for(targets="assigned")),
    ]]


def pending_sessions(node: str) -> list[list[Any]]:
    script = set_sessions(node, before="assigned", after="assigned")[0]
    del script[6]  # no configure command when there are no interface writes
    return [script]


def rejected_login_sessions(count: int = 4) -> list[list[Any]]:
    """A visible credential verdict: password accepted as input, then
    ECOS prints ``Login incorrect`` and returns to ``login:``."""
    return [["Spring-Taylor-ec01 login:", "Password:",
             "Login incorrect\nSpring-Taylor-ec01 login:"]
            for _ in range(count)]


def make_console(scripts: dict[str, list[list[Any]]]) -> FakeConsole:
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


def test_cold_boot_prompt_after_poll_timeout_uses_one_session(
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mac_assign, "BOOT_POLL_READ_TIMEOUT_S", 5.0)
    monkeypatch.setattr(mac_assign, "BOOT_WAIT_BUDGET_S", 10.0)
    node = "Spring-Taylor-ec01"

    class DelayedSession(FakeSession):
        def read_until_any(self, patterns: list[str], timeout: float, *,
                           preserve_leading: bool = False) -> str:
            if not self.read_timeouts and timeout < 6.0:
                raise TimeoutError("prompt not yet available")
            return super().read_until_any(
                patterns, timeout, preserve_leading=preserve_leading)

    session = DelayedSession(fast_sessions(node)[0])
    opens: list[tuple[str, int]] = []

    def open_console(host: str, port: int) -> FakeSession:
        opens.append((host, port))
        return session

    monkeypatch.setattr(ecv_register, "open_console", open_console)
    detail = mac_assign._console_flow(make_ctx(), "ec01", "host", 51701,
                                      cold=True)

    assert detail["assigned"]
    assert session.read_timeouts[0] == 10.0
    assert opens == [("host", 51701)]
    assert session.closed


@pytest.mark.parametrize("scenario", [
    "already-assigned", "write", "callback-error", "invalid-pool", "read-error",
])
def test_console_flow_mutation_callback_boundary(
        monkeypatch: pytest.MonkeyPatch, scenario: str) -> None:
    node = "Spring-Taylor-ec01"
    if scenario == "already-assigned":
        script = fast_sessions(node)[0]
    else:
        script = set_sessions(node, before="unassigned", after="assigned")[0]
    if scenario == "invalid-pool":
        macs = macs_for(targets="unassigned")
        macs["eth0"] = "Unassigned"
        script[5] = show_interfaces(node, macs)
    elif scenario == "read-error":
        script[5] = TimeoutError("show failed")
    console = FakeConsole({51701: [script]})
    install_seams(monkeypatch, console=console)
    seen: list[list[str]] = []
    callback_error = RuntimeError("journal failed")

    def before_mutation(_intended: dict[str, str]) -> None:
        seen.append(list(console.sessions[0].sent))
        if scenario == "callback-error":
            raise callback_error

    if scenario in {"callback-error", "invalid-pool", "read-error"}:
        with pytest.raises(Exception) as exc:
            mac_assign._console_flow(
                make_ctx(), "ec01", "host", 51701, cold=True,
                before_mac_mutation=before_mutation)
        if scenario == "callback-error":
            assert exc.value is callback_error
    else:
        detail = mac_assign._console_flow(
            make_ctx(), "ec01", "host", 51701, cold=True,
            before_mac_mutation=before_mutation)
        assert bool(detail["writes"]) == (scenario == "write")

    sent = console.sessions[0].sent
    writes = [line for line in sent if line.startswith("interface ")]
    if scenario in {"write", "callback-error"}:
        assert len(seen) == 1
        assert seen[0][-1] == "configure terminal"
        assert not any(line.startswith("interface ") for line in seen[0])
        assert bool(writes) == (scenario == "write")
        if writes:
            assert sent[len(seen[0])] == writes[0]
    else:
        assert seen == [] and writes == []


@pytest.mark.parametrize("scenario", [
    "assigned", "acknowledged", "send-error", "read-error", "rejected",
    "show-error",
])
def test_console_flow_confirmation_boundary(
        monkeypatch: pytest.MonkeyPatch, scenario: str) -> None:
    node = "Spring-Taylor-ec01"
    script = (fast_sessions(node)[0] if scenario == "assigned" else
              set_sessions(node, before="unassigned", after="assigned")[0])
    if scenario == "show-error":
        script[5] = TimeoutError("show failed")
    elif scenario == "read-error":
        script[7] = TimeoutError("reply lost")
    elif scenario == "rejected":
        script[7] = f"Unrecognized command\n{node}(config)#"
    console = FakeConsole({51701: [script]})
    install_seams(monkeypatch, console=console)
    original_send = FakeSession.send_line

    def send(session: FakeSession, text: str) -> None:
        if scenario == "send-error" and text.startswith("interface "):
            raise OSError("send failed")
        original_send(session, text)

    monkeypatch.setattr(FakeSession, "send_line", send)
    events: list[str] = []
    read_show = mac_assign._read_show

    def trace_show(*args: Any, **kwargs: Any) -> str:
        result = read_show(*args, **kwargs)
        events.append("show")
        return result

    monkeypatch.setattr(mac_assign, "_read_show", trace_show)
    traced_send = FakeSession.send_line

    def trace_send(session: FakeSession, text: str) -> None:
        traced_send(session, text)
        if text in ("write memory", "reboot noconfirm"):
            events.append(text)

    monkeypatch.setattr(FakeSession, "send_line", trace_send)
    kwargs = dict(cold=True,
                  before_mac_mutation=lambda _intended: events.append("before"),
                  on_mac_change_confirmed=lambda: events.append("confirmed"))
    if scenario in {"assigned", "acknowledged"}:
        mac_assign._console_flow(make_ctx(), "ec01", "host", 51701, **kwargs)
    else:
        with pytest.raises(ValueError):
            mac_assign._console_flow(make_ctx(), "ec01", "host", 51701, **kwargs)
    assert events == {
        "assigned": ["show"],
        "acknowledged": ["show", "before", "write memory", "reboot noconfirm",
                         "show", "confirmed"],
        "send-error": ["show", "before"],
        "read-error": ["show", "before"],
        "rejected": ["show", "before"],
        "show-error": [],
    }[scenario]


def test_boot_wait_expiry_names_appliance_port_elapsed_and_last_bytes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    console = FakeConsole({51701: [[TimeoutError("silent")]]})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "mac_assign boot phase failed for ec01" in result.summary
    assert "port 51701" in result.summary
    assert len(console.opens) == 1
    assert console.sessions[0].read_timeouts == [mac_assign.BOOT_WAIT_BUDGET_S]
    assert console.sessions[0].closed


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
@pytest.mark.parametrize("newline", ["\r\n", "\n"])
@pytest.mark.parametrize("node", ["silverpeak-0b18dc", "Spring-Taylor-ec01"])
def test_console_login_boot_banner_does_not_skip_auth(
        monkeypatch: pytest.MonkeyPatch, newline: str, node: str) -> None:
    patch_sleep(monkeypatch)
    banner = (BOOT_EULA_BANNER + f"{node} login: ").replace("\r\n", newline)
    session = FakeSession(login_script(node)[1:])

    result, _login_evidence, shell_prompt = ecv_register._console_login(
        "host", 54005, "ec01", ready_session=session, ready_prompt=banner)

    assert result is session
    assert session.sent == ["admin", "admin", "enable"]
    assert shell_prompt == f"{node} #"
    assert not session.script
    assert not session.closed


class TranscriptSocket:
    """In-memory socket for exercising the real telnet reader."""

    def __init__(self, chunks: list[str | None]) -> None:
        self.chunks = [chunk.encode() if chunk is not None else None
                       for chunk in chunks]
        self.sent: list[bytes] = []
        self.closed = False
        self.timeouts: list[float] = []
        self.timeout = 1.0

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)
        self.timeout = value

    def recv(self, size: int) -> bytes:
        if not self.chunks:
            real_sleep(self.timeout)
            raise TimeoutError("no data available")
        chunk = self.chunks.pop(0)
        if chunk is None:
            real_sleep(self.timeout)
            raise TimeoutError("no data available")
        return chunk

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize("fragmented", [False, True])
def test_real_reader_login_accumulates_banner_and_motd(
        monkeypatch: pytest.MonkeyPatch, fragmented: bool) -> None:
    patch_sleep(monkeypatch)
    node = "silverpeak-0b18dc"
    banner = (BOOT_EULA_BANNER
              + f"Documentation login: unavailable\r\n{node} login: ")
    continuation = f" unavailable\r\n{node} login: "
    banner_chunks = [
        "Boot progress > ",
        BOOT_EULA_BANNER.removeprefix("Boot progress > ")
        + "Documentation login:",
        continuation,
    ] if fragmented else [banner]
    reader_wire = TranscriptSocket([*banner_chunks, None])
    reader = TelnetConsole("host", 54005, _sock=reader_wire)
    ready = ecv_register.read_until_terminal_prompt(
        reader, [*ecv_register.READ_PROMPTS, ecv_register.LOGIN_PROMPT], 1.0,
        expected_hosts=[node])
    assert ready == banner.rstrip()
    assert reader._buf == " "
    assert reader_wire.sent == [b"\xff\xfb\x01\xff\xfb\x03"]
    assert not reader_wire.chunks
    reader.close()
    assert reader_wire.closed

    class CheckedSocket(TranscriptSocket):
        def recv(self, size: int) -> bytes:
            if self.chunks and self.chunks[0] in [
                    chunk.encode() for chunk in banner_chunks]:
                assert self.sent[1:] == [b"\r\n"]
            return super().recv(size)

    wire = CheckedSocket([
        *banner_chunks, None,
        "Password:",
        f"Welcome > loading profile\r\n{node} > ", None,
        f"License reference # 1\r\n{node} # ",
    ])
    session = TelnetConsole("host", 54005, _sock=wire)
    monkeypatch.setattr(ecv_register, "open_console",
                        lambda host, port: session)

    result, _login, prompt = ecv_register._console_login("host", 54005, "ec01")

    assert result is session
    assert " ".join(prompt.split()) == f"License reference # 1 {node} #"
    assert prompt.endswith(f"{node} #")
    assert wire.sent[1:] == [b"\r\n", b"admin\r\n", b"admin\r\n",
                             b"enable\r\n"]
    assert not wire.chunks
    session.close()
    assert wire.closed


def test_real_reader_reconnect_accumulates_fragmented_banner(
        monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps = patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "LOGIN_RESPONSE_TIMEOUT_S", 0.02)
    node = "silverpeak-0b18dc"
    continuation = f" unavailable\r\n{node} login: "
    banner_chunks = [
        "Boot progress > ",
        BOOT_EULA_BANNER.removeprefix("Boot progress > ")
        + "Documentation login:",
        continuation,
    ]

    class CheckedSocket(TranscriptSocket):
        def recv(self, size: int) -> bytes:
            if self.chunks and self.chunks[0] in [
                    chunk.encode() for chunk in banner_chunks]:
                assert self.sent[1:] == [b"\r\n"]
            return super().recv(size)

    first_wire = CheckedSocket([
        *banner_chunks, None, "Password:",
        "ECOS build still starting\r\n",
    ])
    second_wire = CheckedSocket([
        *banner_chunks, None, "Password:", f"{node} > ", None,
        f"{node} # ",
    ])
    wires = [first_wire, second_wire]
    sessions: list[TelnetConsole] = []
    opens: list[tuple[str, int]] = []

    def open_console(host: str, port: int) -> TelnetConsole:
        if sessions:
            assert first_wire.closed
            assert first_wire.sent[1:] == [
                b"\r\n", b"admin\r\n", b"admin\r\n"]
        wire = wires[len(opens)]
        opens.append((host, port))
        session = TelnetConsole(host, port, _sock=wire)
        sessions.append(session)
        return session

    monkeypatch.setattr(ecv_register, "open_console", open_console)

    result, _login, prompt = ecv_register._console_login("host", 54005, "ec01")

    assert opens == [("host", 54005), ("host", 54005)]
    assert sessions[0] is not sessions[1]
    assert result is sessions[1]
    assert first_wire.closed
    assert sessions[0]._buf == "ECOS build still starting\r\n"
    assert sleeps == [ecv_register.LOGIN_RETRY_INTERVAL_S]
    assert first_wire.sent[1:] == [b"\r\n", b"admin\r\n", b"admin\r\n"]
    assert second_wire.sent[1:] == [
        b"\r\n", b"admin\r\n", b"admin\r\n", b"enable\r\n"]
    assert prompt == f"{node} #"
    assert not first_wire.chunks
    assert not second_wire.chunks
    result.close()
    assert second_wire.closed


@pytest.mark.parametrize("chunks", [
    ["Documentation login:", " unavailable\r\nnode login: "],
    ["Documentation login:", " ", "unavailable\r\nnode login: "],
    ["Documentation login: unavailable\r\nnode login: "],
])
def test_real_reader_rejects_fragmented_prompt_line(
        chunks: list[str]) -> None:
    wire = TranscriptSocket(chunks)
    session = TelnetConsole("host", 54005, _sock=wire)

    text = ecv_register.read_until_terminal_prompt(
        session, ["login:"], 1.0, expected_hosts=["node"])

    assert text == "Documentation login: unavailable\r\nnode login:"
    assert session._buf == " "
    assert not wire.chunks
    assert wire.timeouts[-1] == 1.0
    assert any(value <= 0.05 for value in wire.timeouts)


def test_real_reader_timeout_keeps_rejected_candidate_and_continuation() -> None:
    wire = TranscriptSocket(["Documentation login:", " unavailable"])
    session = TelnetConsole("host", 54005, _sock=wire)

    with pytest.raises(TimeoutError, match="Documentation login: unavailable"):
        ecv_register.read_until_terminal_prompt(
            session, ["login:"], 0.01, expected_hosts=["node"])

    assert wire.timeouts[-1] == 1.0
    assert all(0 < value <= 0.01 for value in wire.timeouts[1:-1])


def test_prompt_reader_shares_deadline_and_preserves_timeout(
        monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter([100.0, 100.25])
    monkeypatch.setattr(ecv_register.time, "monotonic", lambda: next(clock))
    session = FakeSession(["Boot progress > ", "loading\r\nnode login:"])
    text = ecv_register.read_until_terminal_prompt(
        session, ["> ", "login:"], 1.0, expected_hosts=["node"])
    assert text.endswith("node login:")
    assert session.read_timeouts == [1.0, 0.75]

    clock = iter([100.0, 101.0])
    session = FakeSession(["Boot progress > "])
    with pytest.raises(TimeoutError, match="Boot progress"):
        ecv_register.read_until_terminal_prompt(
            session, ["> "], 1.0, expected_hosts=["node"])

    clock = iter([100.0])
    error = TimeoutError("real reader timeout")
    session = FakeSession([error])
    with pytest.raises(TimeoutError) as excinfo:
        ecv_register.read_until_terminal_prompt(
            session, ["> "], 1.0, expected_hosts=["node"])
    assert excinfo.value is error


def test_single_pattern_prompt_reader_accumulates_with_shared_deadline(
        monkeypatch: pytest.MonkeyPatch) -> None:
    class SinglePatternSession(FakeSession):
        def read_until_any(self, patterns: list[str], timeout: float) -> str:
            pytest.fail("single-pattern reads must use read_until")

    clock = iter([100.0, 100.25])
    monkeypatch.setattr(ecv_register.time, "monotonic", lambda: next(clock))
    session = SinglePatternSession(["Boot progress > ", "loading\r\nnode > "])

    text = ecv_register.read_until_terminal_prompt(
        session, ["> "], 1.0, expected_hosts=["node"])

    assert text == "Boot progress > loading\r\nnode > "
    assert session.read_timeouts == [1.0, 0.75]


@pytest.mark.parametrize("banner_fragment", [
    "Documentation login:", "Boot progress > ",
])
def test_real_reader_cold_flow_with_boot_and_reboot_banners(
        monkeypatch: pytest.MonkeyPatch, banner_fragment: str) -> None:
    sleeps = patch_sleep(monkeypatch)
    clock = SimpleNamespace(now=100.0)
    fake_time = SimpleNamespace(monotonic=lambda: clock.now,
                                sleep=sleeps.append)
    for module in (telnet_console, ecv_register, mac_assign):
        monkeypatch.setattr(module, "time", fake_time)
    monkeypatch.setattr(telnet_console, "_PROMPT_QUIET_WINDOW_S",
                        PRODUCTION_PROMPT_QUIET_WINDOW_S)
    monkeypatch.setattr(mac_assign, "BOOT_WAIT_BUDGET_S", 2.0)
    node = "silverpeak-0b18dc"
    script = set_sessions(node, before="unassigned", after="assigned")[0]
    script[0] = BOOT_EULA_BANNER + banner_fragment
    script[script.index(reboot_banner(node)) + 1] = (
        "\r\n" + BOOT_EULA_BANNER
        + f"Documentation login: unavailable\r\n{node} login: ")
    continuation = f" unavailable\r\n{node} login: "
    chunks: list[str | None] = [script[0], None, continuation, None]
    for text in script[1:-1]:
        chunks.extend(["\r\n" + text, None])
    chunks.append("\r\n" + script[-1])

    class CheckedSocket(TranscriptSocket):
        stalled = False

        def recv(self, size: int) -> bytes:
            if self.chunks and self.chunks[0] == continuation.encode():
                assert b"admin\r\n" not in self.sent
                assert b"enable\r\n" not in self.sent
            if not self.chunks or self.chunks[0] is None:
                assert self.chunks, "unexpected extra console read"
                self.chunks.pop(0)
                delay = self.timeout if self.stalled else 0.7
                clock.now += delay
                self.stalled = True
                raise TimeoutError("banner continuation outlived quiet window")
            return super().recv(size)

    wire = CheckedSocket(chunks)
    session = TelnetConsole("host", 51701, _sock=wire)
    opens: list[tuple[str, int]] = []

    def open_console(host: str, port: int) -> TelnetConsole:
        opens.append((host, port))
        return session

    monkeypatch.setattr(ecv_register, "open_console", open_console)
    detail = mac_assign._console_flow(make_ctx(), "ec01", "host", 51701,
                                      cold=True)

    assert detail["assigned"] and detail["rebooted"] and detail["verified"]
    assert detail["macs"] == dict(zip(TARGETS, POOL))
    assert wire.stalled
    assert 0.7 > PRODUCTION_PROMPT_QUIET_WINDOW_S
    assert clock.now >= 100.7
    commands = [data.decode().strip() for data in wire.sent[1:]]
    assert commands[:6] == ["", "admin", "admin", "enable", "",
                             "show interfaces"]
    assert commands[commands.index("reboot noconfirm") + 1:] == [
        "", "admin", "admin", "enable", "", "show interfaces"]
    assert opens == [("host", 51701)]
    assert wire.closed
    assert not wire.chunks


def test_real_reader_non_cold_flow_rejects_fragmented_boot_banner(
        monkeypatch: pytest.MonkeyPatch) -> None:
    patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    script = fast_sessions(node)[0]
    continuation = f" unavailable\r\n{node} login: "

    class CheckedSocket(TranscriptSocket):
        def recv(self, size: int) -> bytes:
            if self.chunks and self.chunks[0] == continuation.encode():
                assert self.sent[1:] == [b"\r\n"]
            return super().recv(size)

    wire = CheckedSocket([
        "Boot progress > ",
        BOOT_EULA_BANNER.removeprefix("Boot progress > ")
        + "Documentation login:",
        continuation, None,
        script[1], "\r\n" + script[2], None,
        "\r\n" + script[3], None,
        "\r\n" + script[4], None,
        "\r\n" + script[5],
    ])
    session = TelnetConsole("host", 51701, _sock=wire)
    opens: list[tuple[str, int]] = []

    def open_console(host: str, port: int) -> TelnetConsole:
        opens.append((host, port))
        return session

    monkeypatch.setattr(ecv_register, "open_console", open_console)
    detail = mac_assign._console_flow(make_ctx(), "ec01", "host", 51701,
                                      cold=False)

    assert detail["assigned"]
    assert detail["skip_reason"].startswith("fast path:")
    assert [data.decode().strip() for data in wire.sent[1:]] == [
        "", "admin", "admin", "enable", "", "show interfaces"]
    assert opens == [("host", 51701)]
    assert not wire.chunks
    assert wire.closed


@pytest.mark.parametrize(("prompt", "replies", "commands"), [
    ("Spring-Taylor-ec01 > ", ["Spring-Taylor-ec01 # "], ["enable"]),
    ("Spring-Taylor-ec01 # ", [], []),
    ("Spring-Taylor-ec01(config) #", ["Spring-Taylor-ec01 # "], ["exit"]),
    ("Spring-Taylor-ec01(config)#", ["Spring-Taylor-ec01 # "], ["exit"]),
])
def test_console_login_classifies_only_trailing_shell_prompt(
        monkeypatch: pytest.MonkeyPatch, prompt: str,
        replies: list[str], commands: list[str]) -> None:
    patch_sleep(monkeypatch)
    session = FakeSession(replies)
    banner = (BOOT_EULA_BANNER
              + "Example: Spring-Taylor-ec01(config) #\r\n" + prompt)

    result, _login_evidence, shell_prompt = ecv_register._console_login(
        "host", 54005, "ec01", ready_session=session, ready_prompt=banner)

    assert result is session
    assert session.sent == commands
    if commands:
        assert shell_prompt == "Spring-Taylor-ec01 #"
    assert not session.script


def test_cold_post_reboot_login_banner_does_not_skip_auth(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    patch_sleep(monkeypatch)
    node = "silverpeak-0b18dc"
    targets = TARGETS[:3]
    script = set_sessions(node, before="unassigned", after="assigned",
                          targets=targets)[0]
    script[script.index(reboot_banner(node)) + 1] = (
        BOOT_EULA_BANNER + f"{node} login: ")
    console = FakeConsole({51701: [script]})
    install_seams(monkeypatch, console=console)
    ctx = BuildContext.from_manifest(standalone_manifest(),
                                     source_lab=SOURCE_LAB)

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert result.ok, result.summary
    entry = mac_detail(tmp_path)["interface_macs"][0]
    assert entry["rebooted"] and entry["verified"]
    assert entry["targets"] == targets
    assert [write["ifname"] for write in entry["writes"]] == targets
    assert entry["macs"] == dict(zip(targets, POOL))
    session = console.sessions[0]
    assert session.sent[session.sent.index("reboot noconfirm") + 1:] == [
        "", "admin", "admin", "enable", "", "show interfaces"]
    assert not session.script
    assert session.closed
    assert len(console.opens) == 1
    assert console.consumed()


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
    ctx = make_ctx()
    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert console.consumed()
    assert not ctx.mac_assigned_identities and not ctx.mac_assigned_tags
    assert ctx.mac_assignment_unverified_tags == {
        "SPR1-EC01": "confirmed", "SPR1-EC02": "confirmed"}

    assert not ssh.calls
    assert len(ssh.listener_calls) == 4

    # ---- EXACT console line sequence per appliance ------------------
    for session in console.sessions:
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
            "",                                # same-session login wait
            "admin", "admin", "enable",
            "",                                # the stale-prompt drain
            "show interfaces",                 # the verify read
        ]

    # ---- read budgets: ONLY the two show interfaces reads carry the
    # 180 s streaming cap (live: ~37 KB at ~400 B/s = 90-100 s); the
    # login replies use the shared 60 s response budget, drain/config/
    # reboot-banner replies keep the 20 s cap, and the same-session
    # reboot wait uses the reboot budget.
    for session in console.sessions:
        assert len(session.read_timeouts) == 19
        assert 170.0 <= session.read_timeouts[5] <= 180.0
        assert session.read_timeouts[13] == mac_assign.REBOOT_WAIT_BUDGET_S
        assert 170.0 <= session.read_timeouts[18] <= 180.0
        assert 0.0 <= session.read_timeouts[0] <= 0.01
        assert session.read_timeouts[1:4] == [
            ecv_register.LOGIN_RESPONSE_TIMEOUT_S] * 3
        assert session.read_timeouts[14:17] == [
            ecv_register.LOGIN_RESPONSE_TIMEOUT_S] * 3
        assert [t for i, t in enumerate(session.read_timeouts)
                if i not in (0, 1, 2, 3, 5, 13, 14, 15, 16, 18)] \
            == [20.0] * 9
    assert all(session.closed for session in console.sessions)
    assert [port for _host, port in console.opens] == [51701, 51702]

    # ---- ledger: enrollment + discovery reads, listener checks and telnet
    calls = io.calls
    assert [call["method"] for call in calls] == \
        ["GET", "GET", "TELNET", "SSH-EXEC", "GET", "GET", "SSH-EXEC",
         "TELNET", "SSH-EXEC", "GET", "GET", "SSH-EXEC"]
    assert all(call["ok"] is True for call in calls)
    assert all(call["stage"] == "mac_assign" for call in calls)
    assert all(call["provider"] == "orch" for call in calls[:2])
    assert calls[1]["path"] == "/appliance/discovered"
    assert [call["path"] for call in calls if call["provider"] == "orch"] == [
        "/appliance", *(["/appliance/discovered"] * 5)]
    assert calls[2]["path"] == "<EVE_HOST>:51701"   # host scrubbed
    assert calls[2]["status"] == "macs-set"
    assert calls[7]["path"] == "<EVE_HOST>:51702"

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


def test_verified_cold_assignment_captures_pre_assignment_rows(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    console = make_console({
        node: set_sessions(node, before="unassigned", after="assigned")
        for node in NODE_PORTS
    })
    install_seams(monkeypatch, console=console)
    rows = [
        {"id": 91, "portalObjectId": 123,
         "applianceInfo": {"site": "spr1-ec01", "serial": " OLD-91 "}},
        {"id": "91", "portalObjectId": "123",
         "applianceInfo": {"site": "SPR1-EC01", "serial": "OLD-91"}},
        {"applianceInfo": {"site": "SPR1-EC01", "serial": "missing-id"}},
        {"id": 93, "applianceInfo": {"site": "SPR1-EC01", "serial": " "}},
        {"id": 94, "applianceInfo": {"site": "OTHER-EC02", "serial": "other"}},
    ]
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    registration._write_prior_success_build(tmp_path, [{
        "appliance": "ec01", "serial": "OLD-91", "portalObjectId": "123"}])
    io = make_io(tmp_path, discovered=rows)

    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert console.consumed()
    assert ctx.mac_assigned_tags == {"SPR1-EC01"}
    assert ctx.mac_assignment_unverified_tags == {"SPR1-EC02": "confirmed"}
    assert ctx.mac_assigned_identities == {
        "SPR1-EC01": [
            {"id": "91", "serial": "OLD-91", "portalObjectId": "123"},
        ],
    }
    assert [entry["pre_assignment_identities"]
            for entry in mac_detail(tmp_path)["interface_macs"]] == [
                ctx.mac_assigned_identities.get(tag, [])
                for tag in ("SPR1-EC01", "SPR1-EC02")]
    assert [call["path"] for call in io.calls if call["provider"] == "orch"] == [
        "/appliance", "/appliance/discovered",
        "/appliance/discovered", "/appliance/discovered"]


def test_saved_first_build_with_no_discovered_rows_completes_cold_assignment(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    console = make_console({
        node: set_sessions(node, before="unassigned", after="assigned")
        for node in NODE_PORTS
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, discovered=[])

    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert console.consumed()
    assert all(
        session.sent.index("write memory") < session.sent.index("reboot noconfirm")
        and session.sent.count("show interfaces") == 2
        for session in console.sessions)
    assert all(entry["rebooted"] and entry["verified"]
               for entry in mac_detail(tmp_path)["interface_macs"])
    assert not any(call["method"] == "POST" for call in io.calls)
    assert not any(call["path"] == "/appliance/discovered/deny"
                   for call in io.calls)
    sidecar = json.loads(path.read_text())
    assert (
        "mac_assignment_recovery" not in sidecar
        and "mac_assignment_pending" not in sidecar
        and sidecar.get("mac_assignment_unverified") == {
            "SPR1-EC01": "confirmed",
            "SPR1-EC02": "confirmed",
        }
    )


@pytest.mark.parametrize("approved", [False, True])
def test_saved_first_build_without_stale_rows_registers_both_appliances(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, approved: bool) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1797552664.5)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    console = make_console({
        node: set_sessions(node, before="unassigned", after="assigned")
        for node in NODE_PORTS
    })
    install_seams(monkeypatch, console=console)
    mac_io = make_io(tmp_path, discovered=[])
    result = mac_assign.run(ctx, mac_io)
    assert result.ok, result.summary
    assert console.consumed()
    assert ctx.mac_assignment_unverified_tags == {
        "SPR1-EC01": "confirmed", "SPR1-EC02": "confirmed"}
    assert json.loads(path.read_text())["mac_assignment_unverified"] == \
        ctx.mac_assignment_unverified_tags

    rows = [registration._owned_row(101, "SPR1-EC01", 1797552665),
            registration._owned_row(102, "SPR1-EC02", 1797552665)]
    for row, appliance in zip(rows, ctx.appliances):
        row["applianceInfo"]["hostname"] = f"Spring-Taylor-{appliance.upper()}"
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok([]), registration.ok([]),
        registration.ok([]), registration.ok([]),
        registration.ok([] if approved else rows),
        registration.ok(rows if approved else []))
    ssh, register_console = registration.install_seams(
        monkeypatch, console=registration.FakeConsole(
            registration.happy_console_scripts()))
    result = ecv_register.run(ctx, registration.make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert ssh.calls and len(register_console.sessions) == 2
    entries = registration.execute_detail(tmp_path)["appliances"]
    assert all(entry["registered"] for entry in entries)
    assert [entry["console_hostname"] for entry in entries] == [
        "spring-taylor-ec01", "spring-taylor-ec02"]
    assert not any(call["method"] == "POST" for call in fake.seen)
    assert not any(call["method"] == "POST" for call in mac_io.calls)
    sidecar = json.loads(path.read_text())
    assert sidecar["instance_devices"] == {
        appliance: {"serial": row["applianceInfo"]["serial"]}
        for appliance, row in zip(ctx.appliances, rows)}
    assert "mac_assignment_unverified" not in sidecar
    assert ctx.mac_assignment_unverified_tags == {}

    original = path.read_bytes()
    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok([] if approved else rows),
        registration.ok(rows if approved else []))
    ssh, register_console = registration.install_seams(monkeypatch)
    result = ecv_register.run(fresh, registration.make_io(tmp_path, fake))
    assert result.ok, result.summary
    assert not ssh.calls and not register_console.opens and not register_console.sessions
    assert not any(call["method"] == "POST" for call in fake.seen)
    assert path.read_bytes() == original


@pytest.mark.parametrize("approved", [False, True])
@pytest.mark.parametrize("hostname", [None, "different-host"])
def test_first_build_row_without_matching_console_hostname_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, approved: bool,
        hostname: str | None) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1797552664.5)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    console = make_console({
        node: set_sessions(node, before="unassigned", after="assigned")
        for node in NODE_PORTS
    })
    install_seams(monkeypatch, console=console)
    mac_io = make_io(tmp_path, discovered=[])

    result = mac_assign.run(ctx, mac_io)

    assert result.ok, result.summary
    assert console.consumed()
    original_sidecar = path.read_text()
    assert json.loads(original_sidecar)["mac_assignment_unverified"] == {
        "SPR1-EC01": "confirmed", "SPR1-EC02": "confirmed"}
    rows = [registration._owned_row(101, "SPR1-EC01", 1797552665),
            registration._owned_row(102, "SPR1-EC02", 1797552665)]
    if hostname is not None:
        for row in rows:
            row["applianceInfo"]["hostname"] = hostname
    original_rows = json.loads(json.dumps(rows))
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok([]), registration.ok([]),  # prechecks
        registration.ok([]), registration.ok([]),  # tree and denied rows
        registration.ok([] if approved else rows),
        registration.ok(rows if approved else []))  # poll
    ssh, register_console = registration.install_seams(
        monkeypatch, console=registration.FakeConsole(
            registration.happy_console_scripts()))

    result = ecv_register.run(ctx, registration.make_io(tmp_path, fake))

    assert not result.ok
    for phrase in ("late pre-assignment row", "left untouched",
                   "ownership could not be verified",
                   "verify ownership before removing or recovering"):
        assert phrase in result.summary.lower()
    assert ssh.calls and len(register_console.sessions) == 2
    assert not any(call["method"] == "POST" for call in fake.seen)
    assert rows == original_rows
    sidecar = json.loads(path.read_text())
    assert "instance_devices" not in sidecar
    assert sidecar["mac_assignment_unverified"] == {
        "SPR1-EC01": "confirmed", "SPR1-EC02": "confirmed"}
    assert not ctx.mac_assigned_identities
    assert not any(ecv_register._captured_identities(ctx, tag)
                   for tag in ctx.expected_tags.values())
    assert path.read_text() == original_sidecar


@pytest.mark.parametrize("approved", [False, True])
def test_foreign_appliance_under_same_tag_after_registration_starts_never_accepted(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, approved: bool) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1797552664.5)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    console = make_console({
        node: set_sessions(node, before="unassigned", after="assigned")
        for node in NODE_PORTS
    })
    install_seams(monkeypatch, console=console)
    result = mac_assign.run(ctx, make_io(tmp_path, discovered=[]))
    assert result.ok, result.summary
    assert console.consumed()

    original = path.read_text()
    # A tag and timestamp do not establish appliance identity.
    foreign = registration._owned_row(201, "SPR1-EC01", 1797552665)
    foreign["applianceInfo"]["serial"] = "9999888877776666"
    foreign["applianceInfo"]["hostname"] = "silverpeak-999999"
    original_row = json.loads(json.dumps(foreign))
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok([]), registration.ok([]),  # prechecks
        registration.ok([]), registration.ok([]),  # tree and denied rows
        registration.ok([] if approved else [foreign]),
        registration.ok([foreign] if approved else []))  # poll
    ssh, register_console = registration.install_seams(
        monkeypatch, console=registration.FakeConsole(
            registration.happy_console_scripts()))

    result = ecv_register.run(ctx, registration.make_io(tmp_path, fake))

    assert not result.ok
    for phrase in ("late pre-assignment row", "left untouched",
                   "ownership could not be verified",
                   "verify ownership before removing or recovering"):
        assert phrase in result.summary.lower()
    assert ssh.calls and len(register_console.sessions) == 2
    assert not any(call["method"] == "POST" for call in fake.seen)
    assert foreign == original_row
    assert path.read_text() == original
    assert "instance_devices" not in json.loads(path.read_text())
    assert not ctx.mac_assigned_identities
    assert not any(ecv_register._captured_identities(ctx, tag)
                   for tag in ctx.expected_tags.values())


@pytest.mark.parametrize("tag", ["SPR1-EC01", "SPR1-EC02"])
def test_ambiguous_discovery_refuses_before_any_console_or_journal(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tag: str) -> None:
    import test_ecv_register_execute as registration

    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    original = path.read_text()
    rows = [registration._owned_row(91, tag, 1797552663),
            registration._owned_row(92, tag, 1797552663)]
    ssh, console = install_seams(monkeypatch)
    io = make_io(tmp_path, discovered=rows)

    result = mac_assign.run(ctx, io)

    assert not result.ok and "ambiguous same-tag discovered rows" in result.summary
    assert "Manual recovery:" in result.summary and "left untouched" in result.summary
    assert "if it is, deny or remove" in result.summary
    assert "ownership is uncertain" in result.summary
    assert tag in result.summary and tag[-4:].lower() in result.summary.lower()
    assert path.read_text() == original
    assert "mac_assignment_recovery" not in json.loads(path.read_text())
    assert not console.opens and not console.sessions and not ssh.calls
    assert not any(call["method"] == "POST" for call in io.calls)


@pytest.mark.parametrize("lowercase_manifest", [False, True])
def test_corroborated_mac_assignment_then_registration_retires_exact_old_rows(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        lowercase_manifest: bool) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1797552664.5)
    expected_tags = {
        "ec01": "spr1-ec01" if lowercase_manifest else "SPR1-EC01",
        "ec02": "SPR1-EC02",
    }
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        **({"appliance_tags": expected_tags} if lowercase_manifest else {}))
    sidecar_path = tmp_path / "sites" / ".instances" / "SPR1.json"
    assert "instance_devices" not in json.loads(sidecar_path.read_text())
    assert not (tmp_path / "builds").exists()
    stale_rows = [
        registration._owned_row(91, "SPR1-EC01", 1797552663),
        registration._owned_row(92, "SPR1-EC02", 1797552663),
    ]
    stale_rows[0]["applianceInfo"]["site"] = (
        "SPR1-EC01" if lowercase_manifest else "spr1-ec01")
    for row in stale_rows:
        row["portalObjectId"] = f"old-portal-{row['id']}"
    registration._write_prior_success_build(tmp_path, [
        {"appliance": f"ec0{i}", "serial": row["applianceInfo"]["serial"],
         "portalObjectId": row["portalObjectId"]}
        for i, row in enumerate(stale_rows, 1)])
    console = make_console({
        node: set_sessions(node, before="unassigned", after="assigned")
        for node in NODE_PORTS
    })
    install_seams(monkeypatch, console=console)

    mac_result = mac_assign.run(ctx, make_io(tmp_path, discovered=stale_rows))

    assert mac_result.ok, mac_result.summary
    assert console.consumed()
    assert ctx.mac_assigned_identities == {
        expected_tags[f"ec0{i}"]: [
            {"id": str(row["id"]), "serial": row["applianceInfo"]["serial"],
             "portalObjectId": row["portalObjectId"]}]
        for i, row in enumerate(stale_rows, 1)
    }
    recovery = json.loads(sidecar_path.read_text())["mac_assignment_recovery"]
    assert set(recovery) == set(expected_tags.values())
    assert all(identity["mac_change_confirmed"] is True
               for identities in recovery.values() for identity in identities)
    fresh_rows = [
        registration._owned_row(101, "SPR1-EC01", 1797552665),
        registration._owned_row(102, "SPR1-EC02", 1797552665),
    ]
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok(stale_rows),
        registration.ok(None), registration.ok(None),  # deny both old rows
        registration.ok([]), registration.ok([]),  # registration prechecks
        registration.ok([]), registration.ok([]),  # tree and denied rows
        registration.ok(fresh_rows), registration.ok([]),  # fresh poll
    )
    ssh, register_console = registration.install_seams(
        monkeypatch, console=registration.FakeConsole(
            registration.happy_console_scripts()))

    class ConfirmedJournalTransport:
        def __call__(self, request: Any, timeout: float) -> Any:
            if (request.get_method() == "POST"
                    and "/appliance/discovered/deny" in request.full_url):
                current = json.loads(sidecar_path.read_text())
                for tag, identity in zip(
                        expected_tags.values(), stale_rows):
                    denied_id = str(identity["id"])
                    if request.full_url.endswith(f"id={denied_id}"):
                        assert all(
                            entry["mac_change_confirmed"] is True
                            for entry in current["mac_assignment_recovery"][tag])
            return fake(request, timeout)

    result = ecv_register.run(
        ctx, registration.make_io(tmp_path, ConfirmedJournalTransport()))

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert [call["url"].rsplit("id=", 1)[1] for call in fake.seen
            if call["method"] == "POST"
            and "/appliance/discovered/deny" in call["url"]] == ["91", "92"]
    detail = registration.execute_detail(tmp_path)
    assert detail["stale_rows_retired"] == {
        expected_tags[f"ec0{i}"]: {
            "id": row["id"], "serial": row["applianceInfo"]["serial"]}
        for i, row in enumerate(stale_rows, 1)
    }
    assert ssh.calls and len(register_console.sessions) == 2
    assert all(entry["registered"] and not entry["already_registered"]
               for entry in detail["appliances"])
    assert all(any(line.startswith("system registration ")
                   for line in session.sent)
               for session in register_console.sessions)
    sidecar = json.loads(sidecar_path.read_text())
    assert sidecar["instance_devices"] == {
        "ec01": {"serial": fresh_rows[0]["applianceInfo"]["serial"]},
        "ec02": {"serial": fresh_rows[1]["applianceInfo"]["serial"]},
    }
    assert "mac_assignment_recovery" not in sidecar


def test_fresh_context_adopts_replacement_seen_with_old_row(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    clock = [1797552664.5]
    monkeypatch.setattr(ecv_register.time, "time", lambda: clock[0])
    old = registration._owned_row(91, "SPR1-EC01", 1797552663)
    replacement = registration._owned_row(101, "SPR1-EC01", 1797552664.75)
    second = registration._owned_row(102, "SPR1-EC02", 1797552664)
    registration._write_prior_success_build(tmp_path, [{
        "appliance": "ec01", "serial": old["applianceInfo"]["serial"]}])
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"instance_devices": {
            "ec02": {"serial": second["applianceInfo"]["serial"]}}})
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    console = make_console({
        "Spring-Taylor-ec01": set_sessions(
            "Spring-Taylor-ec01", before="unassigned", after="assigned"),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(ctx, make_io(tmp_path, discovered=[old]))

    assert result.ok, result.summary
    assert json.loads(path.read_text())["mac_assignment_recovery_confirmed_at"] == {
        "SPR1-EC01": 1797552664.5}
    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    clock[0] = 1797552665.8
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok([old, replacement]), registration.ok(None),
        registration.ok([replacement, second]), registration.ok([]))
    ssh, register_console = registration.install_seams(monkeypatch)

    result = ecv_register.run(fresh, registration.make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert [call["url"].rsplit("id=", 1)[1] for call in fake.seen
            if call["method"] == "POST"
            and "/appliance/discovered/deny" in call["url"]] == ["91"]
    assert not ssh.calls and not register_console.opens
    assert all(entry["already_registered"] for entry in
               registration.execute_detail(tmp_path)["appliances"])
    sidecar = json.loads(path.read_text())
    assert sidecar["instance_devices"]["ec01"]["serial"] == \
        replacement["applianceInfo"]["serial"]
    assert "mac_assignment_recovery" not in sidecar
    assert "mac_assignment_recovery_confirmed_at" not in sidecar


@pytest.mark.parametrize("capture", [True, False])
def test_prewrite_refresh_and_fresh_registration_recovery(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capture: bool) -> None:
    import test_ecv_register_execute as registration
    from app.storage import Snapshot

    patch_sleep(monkeypatch)
    clock = [1797552664.5]
    monkeypatch.setattr(ecv_register.time, "time", lambda: clock[0])
    old = registration._owned_row(91, "SPR1-EC01", 1797552663)
    replacement = registration._owned_row(101, "SPR1-EC01", 1797552664.75)
    second = registration._owned_row(102, "SPR1-EC02", 1797552664)
    if capture:
        registration._write_prior_success_build(tmp_path, [{
            "appliance": "ec01", "serial": old["applianceInfo"]["serial"]}])
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"unrelated": {"keep": True}, "instance_devices": {
            "ec02": {"serial": second["applianceInfo"]["serial"]}}})
    ctx.writeback_snapshot = Snapshot.read(ctx.manifest_path, ctx.code)
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    console = make_console({
        "Spring-Taylor-ec01": set_sessions(
            "Spring-Taylor-ec01", before="unassigned", after="assigned"),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)
    send = FakeSession.send_line

    def check_prewrite(session: FakeSession, text: str) -> None:
        if text.startswith("interface ") and not any(
                line.startswith("interface ") for line in session.sent):
            record = json.loads(path.read_text())
            if capture:
                assert record["mac_assignment_recovery"]["SPR1-EC01"] == [{
                    "id": "91", "serial": old["applianceInfo"]["serial"]}]
            else:
                assert "mac_assignment_recovery" not in record
                assert record["mac_assignment_unverified"] == {
                    "SPR1-EC01": "pending"}
        send(session, text)

    monkeypatch.setattr(FakeSession, "send_line", check_prewrite)
    fake = registration.FakeTransport().add(
        registration.ok([]), registration.ok([]), registration.ok([]),
        registration.ok([old] if capture else []))
    result = mac_assign.run(ctx, registration.make_io(tmp_path, fake))
    assert result.ok, result.summary
    assert not fake.outcomes and console.consumed()
    record = json.loads(path.read_text())
    assert record["unrelated"] == {"keep": True}
    assert json.loads(ctx.writeback_snapshot.instance) == record
    if capture:
        assert record["mac_assignment_recovery"]["SPR1-EC01"] == [{
            "id": "91", "serial": old["applianceInfo"]["serial"],
            "mac_change_confirmed": True}]
    else:
        assert record["mac_assignment_unverified"] == {"SPR1-EC01": "confirmed"}
        assert not ctx.mac_assigned_tags and not ctx.mac_assigned_identities

    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    fresh.writeback_snapshot = Snapshot.read(fresh.manifest_path, fresh.code)
    clock[0] = 1797552665.8
    if capture:
        fake = registration.FakeTransport().add(
            registration.ok(registration.portal_config()),
            registration.ok([old, replacement]), registration.ok(None),
            registration.ok([replacement, second]), registration.ok([]))
    else:
        # A future timestamp must not turn a late old row into evidence.
        old["discoveredTime"] = 4102444800
        fake = registration.FakeTransport().add(
            registration.ok(registration.portal_config()),
            registration.ok([old]), registration.ok([]))
    original_rows = json.loads(json.dumps([old]))
    original_sidecar = path.read_text()
    ssh, register_console = registration.install_seams(monkeypatch)
    result = ecv_register.run(fresh, registration.make_io(tmp_path, fake))
    posts = [call for call in fake.seen if call["method"] == "POST"]
    assert not fake.outcomes
    assert not ssh.calls and not register_console.opens
    if capture:
        assert result.ok, result.summary
        assert len(posts) == 1 and "/appliance/discovered/deny" in posts[0]["url"]
        assert posts[0]["url"].endswith("id=91")
        record = json.loads(path.read_text())
        assert record["instance_devices"]["ec01"]["serial"] == \
            replacement["applianceInfo"]["serial"]
        assert "mac_assignment_recovery" not in record
        assert record["unrelated"] == {"keep": True}
    else:
        assert not result.ok
        message = result.summary.lower()
        assert all(fragment in message for fragment in (
            "late pre-assignment row", "after mac mutation",
            "ownership could not be verified", "left untouched",
            "operator recovery", "before rerunning"))
        assert not posts and [old] == original_rows
        assert path.read_text() == original_sidecar
        assert json.loads(fresh.writeback_snapshot.instance) == record


@pytest.mark.parametrize("lookup", ["initial", "retry"])
@pytest.mark.parametrize("evidence", [
    "missing", "serial-mismatch", "nepk-mismatch", "portal-missing",
    "conflicting-builds", "unreadable-artifact", "missing-artifact",
    "conflicting-pins", "invalid-pin", "pin-and-conflicting-build",
])
def test_uncorroborated_row_is_never_authorized_for_cleanup(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        lookup: str, evidence: str) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    old = registration._owned_row(91, "SPR1-EC01", 1797552663)
    old.update({"nePk": "19.NE", "portalObjectId": "portal-91"})
    serial = old["applianceInfo"]["serial"]
    pin: Any = {"serial": serial, "nePk": "19.NE",
                "portalObjectId": "portal-91"}
    extra: dict[str, Any] = {"unrelated": {"keep": True}}
    if evidence == "serial-mismatch":
        pin = {"serial": "another-serial"}
    elif evidence == "nepk-mismatch":
        pin = {"serial": serial, "nePk": "wrong"}
    elif evidence == "portal-missing":
        old.pop("portalObjectId")
    elif evidence == "invalid-pin":
        pin = "invalid"
    if evidence in ("serial-mismatch", "nepk-mismatch", "portal-missing",
                    "invalid-pin", "pin-and-conflicting-build"):
        extra["instance_devices"] = {"ec01": pin}
    elif evidence == "conflicting-pins":
        extra["instance_devices"] = {"ec01": pin}
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra=extra)
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    if evidence == "conflicting-pins":
        record = json.loads(path.read_text())
        record["deployed_devices"] = [
            ["19.NE", "different-serial", ctx.hostnames["ec01"]]]
        path.write_text(json.dumps(record))
    entry = {"appliance": "ec01", "serial": serial, "nePk": "19.NE",
             "portalObjectId": "portal-91"}
    if evidence in ("conflicting-builds", "unreadable-artifact",
                    "missing-artifact", "pin-and-conflicting-build"):
        artifact = registration._write_prior_success_build(tmp_path, [entry])
        if evidence == "unreadable-artifact":
            artifact.write_text("invalid")
        elif evidence == "missing-artifact":
            artifact.unlink()
        else:
            registration._write_prior_success_build(
                tmp_path, [{**entry, "serial": "different-serial"}],
                build_name="other.json")
    original_sidecar = path.read_text()
    original_row = json.loads(json.dumps(old))
    console = make_console({
        "Spring-Taylor-ec01": set_sessions(
            "Spring-Taylor-ec01", before="unassigned", after="assigned"),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)
    initial = [old] if lookup == "initial" else []
    fake = registration.FakeTransport().add(
        registration.ok([]), registration.ok(initial),
        registration.ok([old]), registration.ok([old]))
    result = mac_assign.run(ctx, registration.make_io(tmp_path, fake))

    assert not result.ok and "mac_assign ownership refusal" in result.summary
    assert "Manual recovery:" in result.summary and "left untouched" in result.summary
    assert "if it is, deny or remove" in result.summary
    assert "ownership is uncertain" in result.summary
    assert not ctx.mac_assigned_tags and not ctx.mac_assigned_identities
    record = json.loads(path.read_text())
    assert "mac_assignment_recovery" not in record
    assert "mac_assignment_unverified" not in record
    assert "mac_assignment_pending" not in record
    assert record["unrelated"] == {"keep": True}
    assert record.get("instance_devices") == extra.get("instance_devices")
    assert path.read_text() == original_sidecar
    assert not any(call["method"] == "POST"
                   and "/appliance/discovered/deny" in call["url"]
                   for call in fake.seen)
    assert all(not any(line.startswith("interface ") or line in
                       ("write memory", "reboot noconfirm")
                       for line in session.sent) for session in console.sessions)
    if lookup == "initial":
        assert console.sessions
        assert all("configure terminal" not in session.sent
                   for session in console.sessions)

    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok([old]), registration.ok([]))
    ssh, register_console = registration.install_seams(monkeypatch)
    result = ecv_register.run(fresh, registration.make_io(tmp_path, fake))

    assert not result.ok
    assert not any(call["method"] == "POST" for call in fake.seen)
    if evidence == "missing":
        assert "ownership" in result.summary.lower()
        assert not ssh.calls and not register_console.opens
    assert old == original_row and path.read_text() == original_sidecar


@pytest.mark.parametrize("source", ["instance_devices", "deployed_devices"])
def test_preassignment_corroboration_accepts_durable_serial_pin(
        tmp_path: Path, source: str) -> None:
    import test_ecv_register_execute as registration

    row = registration._owned_row(91, "SPR1-EC01", 1797552663)
    row["nePk"] = "19.NE"
    serial = row["applianceInfo"]["serial"]
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    record = json.loads(path.read_text())
    if source == "instance_devices":
        record[source] = {"ec01": {"serial": serial, "nePk": "19.NE"}}
    else:
        record[source] = [["19.NE", serial, ctx.hostnames["ec01"]]]
    path.write_text(json.dumps(record))
    boundary = ecv_register._saved_recovery_boundary(ctx)
    assert ecv_register._corroborates_pre_assignment_row(ctx, "ec01", row, boundary)
    row.pop("nePk")
    assert not ecv_register._corroborates_pre_assignment_row(ctx, "ec01", row, boundary)


def test_initial_ownership_is_rechecked_before_mac_write(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    row = registration._owned_row(91, "SPR1-EC01", 1797552663)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"instance_devices": {
            "ec01": {"serial": row["applianceInfo"]["serial"]}}})
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    console = make_console({
        "Spring-Taylor-ec01": set_sessions(
            "Spring-Taylor-ec01", before="unassigned", after="assigned"),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)
    send = FakeSession.send_line

    def replace_pin(session: FakeSession, text: str) -> None:
        if text == "configure terminal":
            record = json.loads(path.read_text())
            record["instance_devices"]["ec01"]["serial"] = "different"
            path.write_text(json.dumps(record))
        send(session, text)

    monkeypatch.setattr(FakeSession, "send_line", replace_pin)
    result = mac_assign.run(ctx, make_io(tmp_path, discovered=[row]))

    assert not result.ok and "mac_assign ownership refusal" in result.summary
    assert not ctx.mac_assigned_tags and not ctx.mac_assigned_identities
    record = json.loads(path.read_text())
    assert record["instance_devices"]["ec01"]["serial"] == "different"
    assert "mac_assignment_recovery" not in record
    assert "mac_assignment_unverified" not in record
    assert "mac_assignment_pending" not in record
    assert not any(line.startswith("interface ") or line in
                   ("write memory", "reboot noconfirm")
                   for session in console.sessions for line in session.sent)
    original_sidecar = path.read_text()
    original_row = json.loads(json.dumps(row))
    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok([row]), registration.ok([]))
    registration.install_seams(monkeypatch)
    result = ecv_register.run(fresh, registration.make_io(tmp_path, fake))
    assert not result.ok and "ownership" in result.summary.lower()
    assert not any(call["method"] == "POST" for call in fake.seen)
    assert row == original_row and path.read_text() == original_sidecar


def test_prewrite_refresh_ambiguity_refuses_before_mac_write(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"unrelated": {"keep": True}})
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    original = path.read_text()
    rows = [registration._owned_row(i, "SPR1-EC01", 1797552663)
            for i in (91, 92)]
    console = make_console({
        "Spring-Taylor-ec01": set_sessions(
            "Spring-Taylor-ec01", before="unassigned", after="assigned")})
    install_seams(monkeypatch, console=console)
    fake = registration.FakeTransport().add(
        registration.ok([]), registration.ok([]), registration.ok(rows))

    result = mac_assign.run(ctx, registration.make_io(tmp_path, fake))

    assert not result.ok and "ambiguous same-tag discovered rows" in result.summary
    assert "left untouched" in result.summary
    assert "if it is, deny or remove" in result.summary
    assert "ownership is uncertain" in result.summary
    assert not any(line.startswith("interface ") for line in console.sessions[0].sent)
    assert not any(call["method"] == "POST" for call in fake.seen)
    assert path.read_text() == original


@pytest.mark.parametrize("lost_ack", [False, True])
@pytest.mark.parametrize("visible_at_poll", [False, True])
def test_unverified_prewrite_marker_survives_interrupted_mutation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lost_ack: bool,
        visible_at_poll: bool) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1797552664.5)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    node = "Spring-Taylor-ec01"
    script = set_sessions(node, before="unassigned", after="assigned")[0]
    if lost_ack:
        script[7] = TimeoutError("MAC reply lost")
    console = FakeConsole({51701: [script]})
    install_seams(monkeypatch, console=console)
    send = FakeSession.send_line

    def interrupt(session: FakeSession, text: str) -> None:
        if not lost_ack and text.startswith("interface "):
            raise OSError("console dropped before send")
        send(session, text)

    monkeypatch.setattr(FakeSession, "send_line", interrupt)
    result = mac_assign.run(ctx, make_io(tmp_path))
    assert not result.ok
    assert json.loads(path.read_text())["mac_assignment_unverified"] == {
        "SPR1-EC01": "pending"}
    assert not ctx.mac_assigned_tags and not ctx.mac_assigned_identities
    original = path.read_text()
    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    old = registration._owned_row(91, "SPR1-EC01", 4102444800)
    if visible_at_poll:
        fake = registration.FakeTransport().add(
            registration.ok(registration.portal_config()),
            registration.ok([]), registration.ok([]),
            registration.ok([]), registration.ok([]),
            registration.ok([old]), registration.ok([]))
        registration.install_seams(
            monkeypatch, console=registration.FakeConsole(
                registration.happy_console_scripts()))
    else:
        fake = registration.FakeTransport().add(
            registration.ok(registration.portal_config()),
            registration.ok([old]), registration.ok([]))
        registration.install_seams(monkeypatch)

    result = ecv_register.run(fresh, registration.make_io(tmp_path, fake))

    assert not result.ok and "unconfirmed mac mutation attempt" in result.summary.lower()
    assert "left untouched" in result.summary.lower()
    assert not any(call["method"] == "POST" for call in fake.seen)
    assert path.read_text() == original


@pytest.mark.parametrize("rerun_mac", [False, True])
def test_partial_assignment_journal_survives_fresh_context(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        rerun_mac: bool) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1797552664.5)
    other = {"OTHER-EC01": [{"id": "other", "serial": "other-serial"}]}
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"unrelated": {"keep": True},
                       "mac_assignment_recovery": other})
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    old = registration._owned_row(91, "SPR1-EC01", 1797552663)
    old["portalObjectId"] = "old-portal"
    registration._write_prior_success_build(tmp_path, [{
        "appliance": "ec01", "serial": old["applianceInfo"]["serial"],
        "portalObjectId": "old-portal"}])
    expected = {"id": "91", "serial": old["applianceInfo"]["serial"],
                "portalObjectId": "old-portal"}
    confirmed = {**expected, "mac_change_confirmed": True}
    console = make_console({
        "Spring-Taylor-ec01": set_sessions(
            "Spring-Taylor-ec01", before="unassigned", after="assigned"),
    })
    install_seams(monkeypatch, console=console)
    assign = mac_assign._assign_on_console

    def fail_second(ctx: BuildContext, appliance: str, *args: Any,
                    **kwargs: Any) -> dict[str, Any]:
        if appliance == "ec02":
            assert json.loads(path.read_text())["mac_assignment_recovery"][
                "SPR1-EC01"] == [confirmed]
            raise ValueError("simulated second appliance failure")
        return assign(ctx, appliance, *args, **kwargs)

    monkeypatch.setattr(mac_assign, "_assign_on_console", fail_second)
    result = mac_assign.run(ctx, make_io(tmp_path, discovered=[old]))
    assert not result.ok and "simulated second" in result.summary
    assert json.loads(path.read_text())["mac_assignment_recovery"] == {
        **other, "SPR1-EC01": [confirmed]}

    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    assert not fresh.mac_assigned_tags and not fresh.mac_assigned_identities
    if rerun_mac:
        console = FakeConsole({
            51701: [["Spring-Taylor-EC01 # "]],
            51702: [["Spring-Taylor-EC02 # "]],
        })
        install_seams(monkeypatch, console=console)
        tree = [{"hostName": "Spring-Taylor-EC01"},
                {"hostName": "Spring-Taylor-EC02"}]
        result = mac_assign.run(fresh, make_io(tmp_path, tree=tree, discovered=[old]))
        assert result.ok, result.summary
        assert fresh.mac_assigned_identities["SPR1-EC01"] == [expected]

    fresh_rows = [
        registration._owned_row(101, "SPR1-EC01", 1797552665),
        registration._owned_row(102, "SPR1-EC02", 1797552665),
    ]
    live = registration._owned_row(101, "SPR1-EC01", 4102444800)
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok([old, live]), registration.ok(None),
        registration.ok([]), registration.ok([]),
        registration.ok([]), registration.ok([]),
        registration.ok(fresh_rows), registration.ok([]))
    registration.install_seams(
        monkeypatch, console=registration.FakeConsole(
            registration.happy_console_scripts()))
    result = ecv_register.run(fresh, registration.make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert not fake.outcomes
    assert [call["url"].rsplit("id=", 1)[1] for call in fake.seen
            if call["method"] == "POST"
            and "/appliance/discovered/deny" in call["url"]] == ["91"]
    sidecar = json.loads(path.read_text())
    assert sidecar["mac_assignment_recovery"] == other
    assert sidecar["unrelated"] == {"keep": True}
    assert sidecar["instance_devices"]["ec01"]["serial"] == \
        fresh_rows[0]["applianceInfo"]["serial"]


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
    for session in console.sessions:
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
            "",
            "admin", "admin", "enable",
            "", "show interfaces",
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
    # the ledger still proves the work: one telnet per box
    assert [call["method"] for call in io.calls] == \
        ["GET", "GET", "TELNET", "SSH-EXEC", "TELNET", "SSH-EXEC"]
    assert [call["status"] for call in io.calls] == \
        ["200", "200", "fast-path", "exit 0", "fast-path", "exit 0"]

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
    assert len(ssh.calls) == 1
    assert [session.sent for session in console.sessions] == [[""], [""]]
    assert [call["method"] for call in io.calls] == \
        ["GET", "GET", "GET", "SSH-EXEC", "TELNET", "TELNET"]
    assert "fast path — enrolled" in result.summary
    assert "identity verified" in result.summary


@pytest.mark.parametrize("poll_error", [TimeoutError, RuntimeError])
def test_enrolled_factory_prompt_runs_console_assignment(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        poll_error: type[Exception]) -> None:
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    scripts = {}
    for node in NODE_PORTS:
        set_script, poll_script, verify_script = set_sessions(
            node, before="unassigned", after="assigned", cold=False)
        scripts[node] = [
            ["silverpeak-a1acd3 # "], set_script,
            [poll_error("still rebooting")], poll_script, verify_script,
        ]
    console = make_console(scripts)
    install_seams(monkeypatch, console=console)
    open_console = ecv_register.open_console

    def reopen(host: str, port: int) -> FakeSession:
        assert all(session.closed for session in console.sessions)
        return open_console(host, port)

    monkeypatch.setattr(ecv_register, "open_console", reopen)
    tree = [{"hostName": "Spring-Taylor-EC01"},
            {"hostName": "Spring-Taylor-EC02"}]
    ctx = make_ctx()
    result = mac_assign.run(ctx, make_io(tmp_path, tree=tree))
    assert result.ok, result.summary
    assert not ctx.mac_assigned_tags and not ctx.mac_assigned_identities
    assert ctx.mac_assignment_unverified_tags == {
        "SPR1-EC01": "confirmed", "SPR1-EC02": "confirmed"}
    assert console.consumed()
    assert [port for _, port in console.opens] == [51701] * 5 + [51702] * 5
    assert sleeps == ([0.0] * 7 + [mac_assign.REBOOT_WAIT_INTERVAL_S]) * 2
    for offset in (0, 5):
        identity, assigned, pending, ready, verified = console.sessions[offset:offset + 5]
        assert identity.sent == pending.sent == ready.sent == [""]
        assert assigned.sent[-1] == "reboot noconfirm"
        assert verified.sent == [
            "", "admin", "admin", "enable", "", "show interfaces"]
    assert all(session.closed for session in console.sessions)
    detail = mac_detail(tmp_path)
    assert detail["console"]["reboot_wait_interval_s"] == mac_assign.REBOOT_WAIT_INTERVAL_S
    assert all(entry["rebooted"] and entry["verified"]
               for entry in detail["interface_macs"])


def test_enrolled_reboot_poll_expiry_redacts_last_exception(
        monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "sensitiveconsolevalue123456"
    console = FakeConsole({51701: [[RuntimeError(f"failure {secret}")]]})
    monkeypatch.setattr(ecv_register, "open_console", console)
    monkeypatch.setattr(mac_assign, "REBOOT_WAIT_BUDGET_S", 0.0)

    with pytest.raises(ValueError, match="reboot phase failed for ec01") as exc:
        mac_assign._wait_for_login("example", 51701, "ec01")
    assert "failure" in str(exc.value)
    assert secret not in str(exc.value)
    assert "RuntimeError:" in str(exc.value)
    assert "reboot noconfirm" in str(exc.value)
    assert console.sessions[0].closed


def test_enrolled_reboot_poll_uses_login_landmark(
        monkeypatch: pytest.MonkeyPatch) -> None:
    class LoginSession:
        def send_line(self, line: str) -> None:
            assert line == ""

        def read_until(self, pattern: str, timeout: float) -> str:
            assert pattern == mac_assign.LOGIN_PROMPT
            assert timeout == mac_assign.CONSOLE_READ_TIMEOUT_S
            return "Spring-Taylor-ec01 login:"

        def close(self) -> None:
            pass

    monkeypatch.setattr(ecv_register, "open_console",
                        lambda host, port: LoginSession())
    mac_assign._wait_for_login("example", 51701, "ec01")


def test_enrolled_unobservable_factory_row_runs_console_assignment(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    scripts = {}
    for node in NODE_PORTS:
        scripts[node] = [["silverpeak-a1acd3 login:"]] + set_sessions(
            node, before="unassigned", after="assigned", cold=False)
    console = make_console(scripts)
    install_seams(monkeypatch, console=console)
    tree = [{"hostName": "Spring-Taylor-EC01"},
            {"hostName": "Spring-Taylor-EC02"}]
    discovered = [
        {"applianceInfo": {"site": f"SPR1-EC0{i}"},
         "hostname": "silverpeak-a1acd3"}
        for i in (1, 2)]
    result = mac_assign.run(
        make_ctx(), make_io(tmp_path, tree=tree, approved=discovered))
    assert result.ok, result.summary
    assert any("show interfaces" in session.sent
               for session in console.sessions)


def test_enrolled_unobservable_planned_row_uses_fast_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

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
    original_rows = json.loads(json.dumps(discovered))
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    original_sidecar = path.read_text()
    io = make_io(tmp_path, tree=tree, discovered=discovered)
    result = mac_assign.run(
        ctx, io)
    assert result.ok, result.summary
    assert all(session.sent == [""] for session in console.sessions)
    assert "registration row hostname" in result.summary
    assert discovered == original_rows and path.read_text() == original_sidecar
    assert not ctx.mac_assigned_tags and not ctx.mac_assigned_identities
    assert not any(call["method"] == "POST" for call in io.calls)


def test_enrolled_unobservable_factory_row_assigned_macs_use_fast_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    original_sidecar = path.read_text()
    tree = [{"hostName": "Spring-Taylor-EC01"},
            {"hostName": "Spring-Taylor-EC02"}]
    rows = [{"applianceInfo": {"site": f"SPR1-EC0{i}"},
             "hostname": "silverpeak-a1acd3"} for i in (1, 2)]
    original_rows = json.loads(json.dumps(rows))
    console = make_console({
        node: [["silverpeak-a1acd3 login:"]] + fast_sessions(node)
        for node in NODE_PORTS})
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, tree=tree, discovered=rows)

    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert console.consumed()
    assert all(not any(line.startswith("interface ") or line in
                       ("configure terminal", "write memory", "reboot noconfirm")
                       for line in session.sent) for session in console.sessions)
    assert rows == original_rows and path.read_text() == original_sidecar
    assert not ctx.mac_assigned_tags and not ctx.mac_assigned_identities
    assert not any(call["method"] == "POST" for call in io.calls)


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


def test_cold_lockout_does_not_reconnect(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A cold MAC login stops immediately on an explicit account lockout."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    marker = "SENSITIVE_LOCKOUT_MARKER"
    locked = ["Spring-Taylor-ec01 login:", "Password:",
              f"account is locked; diagnostic={marker}; "
              "2 minute left to unlock\nSpring-Taylor-ec01 login:"]
    console = FakeConsole({
        51701: [locked],
        51702: fast_sessions("Spring-Taylor-ec02"),
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, tree=[])
    result = mac_assign.run(make_ctx(), io)

    assert not result.ok
    assert "mac_assign set phase failed for ec01" in result.summary
    assert "account is locked" in result.summary
    assert "2 minute" in result.summary
    assert marker not in result.summary
    assert marker not in str(io.calls)
    assert console.opens == [(EVE_ENV["EVE_HOST"], 51701)]
    assert console.sessions[0].sent == ["", "admin", "admin"]
    assert console.sessions[0].closed
    assert 120.0 not in sleeps
    assert not any(command.startswith(("configure terminal", "interface ",
                                       "write memory", "reboot"))
                   for command in console.sessions[0].sent)
    assert len(console.sessions) == 1


def test_cold_lockout_without_timer_does_not_reconnect(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    locked = ["Spring-Taylor-ec01 login:", "Password:",
              "account is locked\nSpring-Taylor-ec01 login:"]
    console = FakeConsole({51701: [locked]})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path, tree=[]))

    assert not result.ok
    assert "mac_assign set phase failed for ec01" in result.summary
    assert "account is locked" in result.summary
    assert "no unlock timer reported" in result.summary
    assert console.opens == [(EVE_ENV["EVE_HOST"], 51701)]
    assert len(console.sessions) == 1
    assert console.sessions[0].sent == ["", "admin", "admin"]
    assert console.sessions[0].closed
    assert 120.0 not in sleeps
    assert not any(command.startswith(("configure terminal", "interface ",
                                       "write memory", "reboot"))
                   for command in console.sessions[0].sent)


def test_cold_post_reboot_lockout_is_verify_failure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A cold verify login also stops at the lockout without reopening."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    sessions = set_sessions(node, before="unassigned", after="assigned")
    reboot_index = sessions[0].index(reboot_banner(node))
    sessions[0] = sessions[0][:reboot_index + 1] + [
        f"{node} login:", "Password:",
        "account is locked; 2 minute left to unlock\n"
        f"{node} login:",
    ]
    console = FakeConsole({51701: sessions})
    install_seams(monkeypatch, console=console)
    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "mac_assign verify phase failed for ec01" in result.summary
    assert "mac_assign reboot phase failed" not in result.summary
    assert "account is locked" in result.summary
    assert "2 minute" in result.summary
    assert console.opens == [(EVE_ENV["EVE_HOST"], 51701)]
    assert console.sessions[0].sent[-4:] == [
        "reboot noconfirm", "", "admin", "admin"]
    assert console.sessions[0].closed
    assert 120.0 not in sleeps
    assert sleeps == [0.0] * 7
    reboot_sent = console.sessions[0].sent.index("reboot noconfirm")
    assert "show interfaces" not in console.sessions[0].sent[reboot_sent + 1:]
    assert not any(command.startswith("interface ") for command in
                   console.sessions[0].sent[reboot_sent + 1:])


def test_console_login_lockout_waits_by_default(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The shared helper preserves its lockout wait-and-retry default."""
    sleeps = patch_sleep(monkeypatch)
    locked = ["Spring-Taylor-ec01 login:", "Password:",
              "account is locked; 2 minute left to unlock\n"
              "Spring-Taylor-ec01 login:"]
    successful = login_script("Spring-Taylor-ec01")
    console = FakeConsole({51701: [locked, successful]})
    monkeypatch.setattr(ecv_register, "open_console", console)

    session, _login, prompt = ecv_register._console_login(
        "host", 51701, "ec01")

    assert session is console.sessions[1]
    assert "Spring-Taylor-ec01 #" in prompt
    assert console.opens == [("host", 51701), ("host", 51701)]
    assert console.sessions[0].closed
    assert console.sessions[1].closed is False
    assert 120.0 in sleeps
    assert console.sessions[0].sent == ["", "admin", "admin"]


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
        ["200", "200", "fast-path", "exit 0", "fast-path", "exit 0"]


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
    for session in console.sessions:
        assert session.sent == [
            "", "admin", "admin", "enable",
            "",                                # the stale-prompt drain
            "show interfaces",                 # sent ONCE
            "configure terminal",
            *[f"interface {name} mac address {POOL[i]}"
              for i, name in enumerate(TARGETS)],
            "write memory",
            "reboot noconfirm",
            "",                                # same-session login wait
            "admin", "admin", "enable",
            "", "show interfaces",
        ]
        # 4 login + drain + STALE chunk + real dump + configure + 4
        # writes + save + banner = 14 reads; then same-session wait,
        # re-login, drain and verify.
        assert len(session.read_timeouts) == 20
        assert all(170.0 <= t <= 180.0
                   for t in session.read_timeouts[5:7])
        assert session.read_timeouts[14] == mac_assign.REBOOT_WAIT_BUDGET_S
        assert 170.0 <= session.read_timeouts[19] <= 180.0
        assert 0.0 <= session.read_timeouts[0] <= 0.01
        assert session.read_timeouts[1:4] == [
            ecv_register.LOGIN_RESPONSE_TIMEOUT_S] * 3
        assert session.read_timeouts[15:18] == [
            ecv_register.LOGIN_RESPONSE_TIMEOUT_S] * 3
        assert [t for i, t in enumerate(session.read_timeouts)
                if i not in (0, 1, 2, 3, 5, 6, 14, 15, 16, 17, 19)] \
            == [20.0] * 9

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


@pytest.mark.parametrize("false_prompt", [
    "Other-Site-ec01 #",
    "License reference #",
])
def test_show_read_requires_identity_prompt(false_prompt: str) -> None:
    node = "Spring-Taylor-ec01"
    session = FakeSession([
        "Interface lan0 state\n   HW address: 52:01:00:01:16:01\n"
        + false_prompt,
        f"\n{node.upper()} #",
    ])

    raw = mac_assign._read_show(
        session, "ec01", 51701, "verify", expected_hosts=(node,))

    assert raw.endswith(f"{node.upper()} #")
    assert not session.script
    assert len(session.read_timeouts) == 2


def test_show_read_timeout_reports_unconfirmed_blocks(
        monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter([100.0, 100.0, 280.0])
    monkeypatch.setattr(mac_assign, "time",
                        SimpleNamespace(monotonic=lambda: next(clock)))
    session = FakeSession(["Interface lan0 state\nOther-Site-ec01 #"])

    with pytest.raises(ValueError, match=(
            r"mac_assign verify phase failed for ec01 \(port 51701\): "
            r".*unconfirmed.*180s")):
        mac_assign._read_show(
            session, "ec01", 51701, "verify",
            expected_hosts=("Spring-Taylor-ec01",))


def test_console_flow_reads_complete_set_and_verify_dumps(
        monkeypatch: pytest.MonkeyPatch) -> None:
    node = "Spring-Taylor-ec01"
    script = set_sessions(node, before="unassigned", after="assigned")[0]
    set_dump = show_interfaces(node, macs_for(targets="unassigned"))
    first, rest = set_dump.split("\nInterface wan0 state", 1)
    set_index = script.index(set_dump)
    script[set_index:set_index + 1] = [
        first + "\nOther-Site-ec01 #",
        "\nInterface wan0 state" + rest,
    ]

    after = macs_for(targets="assigned")
    def block(name: str) -> str:
        return _BLOCKS[name].strip("\n").replace("__MAC__", after[name])

    verify_dump = show_interfaces(node, after)
    verify_index = script.index(verify_dump)
    script[verify_index:verify_index + 1] = [
        f"{node} # show interfaces\n{block('lan0')}\nLicense reference #",
        " 1\n" + "\n".join(block(name) for name in ("mgmt0", "wan0", "wan1"))
        + f"\n{node} #",
    ]
    session = FakeSession(script)
    monkeypatch.setattr(ecv_register, "open_console",
                        lambda host, port: session)

    detail = mac_assign._console_flow(make_ctx(), "ec01", "host", 51701,
                                      cold=True)

    assert detail["assigned"] and detail["rebooted"] and detail["verified"]
    assert detail["writes"] == [
        {"ifname": name, "mac": POOL[i]} for i, name in enumerate(TARGETS)]
    assert detail["macs"] == dict(zip(TARGETS, POOL))
    assert session.sent.count("show interfaces") == 2
    assert not session.script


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
    # the failed telnet is recorded and redacted
    assert [call["method"] for call in io.calls] == \
        ["GET", "GET", "TELNET", "SSH-EXEC"]
    assert io.calls[2]["ok"] is False
    assert io.calls[2]["status"] == "console-failed"
    assert "set phase" in (io.calls[2]["error"] or "")


def test_reboot_timeout_names_the_box_and_phase(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A silent post-reboot read fails in-phase without reconnecting."""
    set_eve_env(monkeypatch)
    sleeps = patch_sleep(monkeypatch)
    monkeypatch.setattr(mac_assign, "REBOOT_WAIT_BUDGET_S", 0.01)
    session = set_sessions("Spring-Taylor-ec01", before="unassigned",
                           after="assigned")[0]
    reboot_index = session.index(reboot_banner("Spring-Taylor-ec01"))
    session[reboot_index + 1] = TimeoutError("silent post-reboot session")
    console = FakeConsole({
        51701: [session],
    })
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path)
    result = mac_assign.run(make_ctx(), io)

    assert result.ok is False
    assert "mac_assign reboot phase failed for ec01" in result.summary
    assert "port 51701" in result.summary
    # the set/save/reboot console writes all landed before the wait
    assert console.sessions[0].sent[-2:] == ["reboot noconfirm", ""]
    assert console.opens == [(EVE_ENV["EVE_HOST"], 51701)]
    assert console.sessions[0].closed
    assert sleeps == [0.0] * 7     # configure + 4 writes + save + reboot
    assert [call["method"] for call in io.calls] == \
        ["GET", "GET", "TELNET", "SSH-EXEC", "GET", "GET"]
    assert io.calls[2]["ok"] is False
    assert io.calls[2]["status"] == "console-failed"


@pytest.mark.parametrize("enrolled", [False, True])
def test_reboot_timeout_persists_saved_pre_assignment_evidence(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        enrolled: bool) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    monkeypatch.setattr(mac_assign, "REBOOT_WAIT_BUDGET_S", 0.01)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    old = registration._owned_row(91, "SPR1-EC01", 1797552663)
    old["portalObjectId"] = "old-portal"
    registration._write_prior_success_build(tmp_path, [{
        "appliance": "ec01", "serial": old["applianceInfo"]["serial"],
        "portalObjectId": "old-portal"}])
    expected = {"id": "91", "serial": old["applianceInfo"]["serial"],
                "portalObjectId": "old-portal"}
    other = registration._owned_row(93, "OTHER-EC01", 1797552663)
    node = "Spring-Taylor-ec01"
    sessions = set_sessions(
        node, before="unassigned", after="assigned", cold=not enrolled)
    if enrolled:
        sessions = [["silverpeak-a1acd3 # "], sessions[0],
                    [TimeoutError("silent post-reboot session")]]
    else:
        reboot_index = sessions[0].index(reboot_banner(node))
        sessions = [sessions[0][:reboot_index + 1]
                    + [TimeoutError("silent post-reboot session")]]
    console = FakeConsole({51701: sessions})
    install_seams(monkeypatch, console=console)
    send_line = FakeSession.send_line

    def assert_durable_before_mutation(session: FakeSession, text: str) -> None:
        if text.startswith("interface ") or text == "reboot noconfirm":
            record = json.loads(path.read_text())
            assert record["mac_assignment_recovery"] == {"SPR1-EC01": [expected]}
            assert record["mac_assignment_pending"] == {"SPR1-EC01": [expected]}
            assert record["mac_assignment_intended"] == {
                "SPR1-EC01": dict(zip(TARGETS, POOL))}
        send_line(session, text)

    monkeypatch.setattr(FakeSession, "send_line", assert_durable_before_mutation)
    tree = [{"hostName": "Spring-Taylor-EC01"}] if enrolled else []

    result = mac_assign.run(
        ctx, make_io(tmp_path, tree=tree, discovered=[old, other]))

    assert not result.ok
    assert "mac_assign reboot phase failed for ec01" in result.summary
    assigned = console.sessions[1 if enrolled else 0]
    assert [line for line in assigned.sent if line.startswith("interface ")] == [
        f"interface {name} mac address {POOL[i]}"
        for i, name in enumerate(TARGETS)]
    assert "write memory" in assigned.sent
    assert "reboot noconfirm" in assigned.sent
    assert all(session.closed for session in console.sessions)
    assert json.loads(path.read_text())["mac_assignment_recovery"] == {
        "SPR1-EC01": [expected]}
    assert not ctx.mac_assigned_identities


@pytest.mark.parametrize("capture", [False, True])
@pytest.mark.parametrize("failure", ["save-rejected", "save-exception",
                                     "reboot-timeout", "verify-mismatch"])
def test_interrupted_durability_blocks_fresh_registration(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capture: bool, failure: str) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    old = registration._owned_row(91, "SPR1-EC01", 1797552663)
    identity = {"id": "91", "serial": old["applianceInfo"]["serial"]}
    if capture:
        registration._write_prior_success_build(tmp_path, [{
            "appliance": "ec01", "serial": identity["serial"]}])
    node = "Spring-Taylor-ec01"
    script = set_sessions(node, before="unassigned", after="assigned")[0]
    reboot = script.index(reboot_banner(node))
    if failure == "save-rejected":
        script[reboot - 1] = f"Error: save failed\n{node}(config)#"
    elif failure == "save-exception":
        script[reboot - 1] = TimeoutError("save reply lost")
    elif failure == "reboot-timeout":
        script[reboot + 1] = TimeoutError("reboot timeout")
    else:
        after = macs_for(targets="assigned")
        after["lan0"] = "52:01:00:01:16:ff"
        script[-1] = show_interfaces(node, after)
    console = FakeConsole({51701: [script]})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(ctx, make_io(tmp_path, discovered=[old] if capture else []))

    assert not result.ok
    assert f"{'save' if failure.startswith('save') else failure.split('-')[0]} phase" \
        in result.summary.lower()
    assert any(line.startswith("interface ") for line in console.sessions[0].sent)
    record = json.loads(path.read_text())
    assert record["mac_assignment_pending"] == {
        "SPR1-EC01": [identity] if capture else []}
    if capture:
        assert record["mac_assignment_recovery"] == {"SPR1-EC01": [identity]}
    else:
        assert record["mac_assignment_unverified"] == {"SPR1-EC01": "pending"}
    assert not ctx.mac_assigned_tags and not ctx.mac_assigned_identities
    before = path.read_text()
    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    rows = [old]
    original_rows = json.loads(json.dumps(rows))
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()),
        registration.ok(rows), registration.ok([]))
    registration.install_seams(monkeypatch)
    result = ecv_register.run(fresh, registration.make_io(tmp_path, fake))
    assert not result.ok and "unconfirmed mac mutation" in result.summary.lower()
    assert "left untouched" in result.summary.lower()
    assert not fake.seen and rows == original_rows and path.read_text() == before


@pytest.mark.parametrize("capture", [False, True])
def test_interrupted_save_rerun_requires_verified_durable_save(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capture: bool) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register.time, "time", lambda: 1797552664.5)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    old = registration._owned_row(91, "SPR1-EC01", 1797552663)
    identity = {"id": "91", "serial": old["applianceInfo"]["serial"]}
    if capture:
        registration._write_prior_success_build(tmp_path, [{
            "appliance": "ec01", "serial": identity["serial"]}])
    node = "Spring-Taylor-ec01"
    script = set_sessions(node, before="unassigned", after="assigned")[0]
    script[script.index(reboot_banner(node)) - 1] = TimeoutError("save failed")
    install_seams(monkeypatch, console=FakeConsole({51701: [script]}))
    result = mac_assign.run(ctx, make_io(tmp_path, discovered=[old] if capture else []))
    assert not result.ok and "save phase" in result.summary

    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    script = pending_sessions(node)[0]
    script[6] = TimeoutError("save failed again")
    console = FakeConsole({51701: [script]})
    install_seams(monkeypatch, console=console)
    result = mac_assign.run(fresh, make_io(tmp_path, discovered=[old] if capture else []))
    assert not result.ok and "save phase" in result.summary
    assert "write memory" in console.sessions[0].sent
    assert not any(line.startswith("interface ") for line in console.sessions[0].sent)
    assert "reboot noconfirm" not in console.sessions[0].sent
    assert json.loads(path.read_text())["mac_assignment_pending"] == {
        "SPR1-EC01": [identity] if capture else []}
    check = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    fake = registration.FakeTransport()
    registration.install_seams(monkeypatch)
    result = ecv_register.run(check, registration.make_io(tmp_path, fake))
    assert not result.ok and "unconfirmed mac mutation" in result.summary.lower()
    assert not fake.seen
    assert not any(call["method"] == "POST"
                   and "/appliance/discovered/deny" in call["url"]
                   for call in fake.seen)

    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    console = make_console({
        node: pending_sessions(node),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02")})
    install_seams(monkeypatch, console=console)
    result = mac_assign.run(fresh, make_io(tmp_path, discovered=[old] if capture else []))
    assert result.ok, result.summary
    sent = console.sessions[0].sent
    assert not any(line.startswith("interface ") for line in sent)
    assert sent.index("write memory") < sent.index("reboot noconfirm")
    assert sent.count("show interfaces") == 2
    record = json.loads(path.read_text())
    assert "mac_assignment_pending" not in record
    assert "mac_assignment_intended" not in record
    assert "mac_assignment_durable" not in record
    if not capture:
        assert record["mac_assignment_unverified"] == {"SPR1-EC01": "confirmed"}
        check = BuildContext.from_manifest(
            ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
        fake = registration.FakeTransport().add(
            registration.ok(registration.portal_config()),
            registration.ok([old]), registration.ok([]))
        registration.install_seams(monkeypatch)
        result = ecv_register.run(check, registration.make_io(tmp_path, fake))
        assert not result.ok and "late pre-assignment row" in result.summary.lower()
        assert not any(call["method"] == "POST" for call in fake.seen)
        return
    assert record["mac_assignment_recovery"] == {
        "SPR1-EC01": [{**identity, "mac_change_confirmed": True}]}
    check = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    replacements = [registration._owned_row(101, "SPR1-EC01", 1797552665),
                    registration._owned_row(102, "SPR1-EC02", 1797552665)]
    fake = registration.FakeTransport().add(
        registration.ok(registration.portal_config()), registration.ok([old]),
        registration.ok(None), registration.ok([]), registration.ok([]),
        registration.ok([]), registration.ok([]),
        registration.ok(replacements), registration.ok([]))
    registration.install_seams(
        monkeypatch, console=registration.FakeConsole(registration.happy_console_scripts()))
    result = ecv_register.run(check, registration.make_io(tmp_path, fake))
    assert result.ok, result.summary
    assert [call["url"].rsplit("id=", 1)[1] for call in fake.seen
            if call["method"] == "POST"
            and "/appliance/discovered/deny" in call["url"]] == ["91"]


def test_legacy_unconfirmed_journal_is_not_confirmed_by_fast_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    identity = {"id": "91", "serial": "old"}
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"mac_assignment_recovery": {"SPR1-EC01": [identity]}})
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    original = path.read_text()
    sleeps = patch_sleep(monkeypatch)
    console = make_console({
        node: fast_sessions(node) for node in NODE_PORTS})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert result.ok, result.summary
    assert sleeps == [] and path.read_text() == original
    assert not ctx.mac_assigned_tags
    assert all("write memory" not in session.sent and "reboot noconfirm" not in session.sent
               for session in console.sessions)


def test_pending_readback_must_match_running_targets(
        monkeypatch: pytest.MonkeyPatch) -> None:
    node = "Spring-Taylor-ec01"
    script = pending_sessions(node)[0]
    changed = macs_for(targets="assigned")
    changed["lan0"] = "52:01:00:01:16:ff"
    script[-1] = show_interfaces(node, changed)
    console = FakeConsole({51701: [script]})
    install_seams(monkeypatch, console=console)
    confirmations: list[str] = []
    with pytest.raises(ValueError, match="verify phase failed"):
        mac_assign._console_flow(
            make_ctx(), "ec01", "host", 51701, cold=True, pending_mutation=True,
            on_mac_change_confirmed=lambda: confirmations.append("confirmed"))
    assert not confirmations


def test_pending_durable_readback_fast_path_confirms_without_mutation(
        monkeypatch: pytest.MonkeyPatch) -> None:
    node = "Spring-Taylor-ec01"
    sleeps = patch_sleep(monkeypatch)
    console = FakeConsole({51701: fast_sessions(node)})
    install_seams(monkeypatch, console=console)
    ctx = make_ctx()
    ctx.mac_assignment_intended["SPR1-EC01"] = dict(zip(TARGETS, POOL))
    ctx.mac_assignment_durable["SPR1-EC01"] = {
        name: mac.upper() for name, mac in zip(TARGETS, POOL)}
    confirmations: list[str] = []

    detail = mac_assign._console_flow(
        ctx, "ec01", "host", 51701, cold=True, pending_mutation=True,
        on_mac_change_confirmed=lambda: confirmations.append("confirmed"))

    assert confirmations == ["confirmed"] and detail["verified"]
    assert "durable readback verified" in detail["skip_reason"]
    assert sleeps == []
    assert not any(line.startswith("interface ") or line in
                   ("write memory", "reboot noconfirm")
                   for line in console.sessions[0].sent)


@pytest.mark.parametrize("mismatch", ["intended", "durable", "missing-target",
                                      "planned-missing-target"])
def test_pending_marker_mismatch_refuses_before_mutation(
        monkeypatch: pytest.MonkeyPatch, mismatch: str) -> None:
    node = "Spring-Taylor-ec01"
    script = (set_sessions(node, before="partial", after="assigned")[0]
              if mismatch == "planned-missing-target" else fast_sessions(node)[0])
    console = FakeConsole({51701: [script]})
    install_seams(monkeypatch, console=console)
    ctx = make_ctx()
    intended = dict(zip(TARGETS, POOL))
    durable = dict(intended)
    if mismatch in ("intended", "planned-missing-target"):
        intended["lan0"] = "52:01:00:01:16:ff"
    elif mismatch == "durable":
        durable["lan0"] = "52:01:00:01:16:ff"
    else:
        intended.pop("lan0")
    ctx.mac_assignment_intended["SPR1-EC01"] = intended
    ctx.mac_assignment_durable["SPR1-EC01"] = durable
    confirmations: list[str] = []
    with pytest.raises(ValueError, match="mac_assign verify phase failed"):
        mac_assign._console_flow(
            ctx, "ec01", "host", 51701, cold=True, pending_mutation=True,
            on_mac_change_confirmed=lambda: confirmations.append("confirmed"))
    assert not confirmations
    assert not any(line.startswith("interface ") or line in
                   ("write memory", "reboot noconfirm")
                   for line in console.sessions[0].sent)


def test_partial_pending_recovery_persists_intended_before_remaining_writes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"mac_assignment_pending": {"SPR1-EC01": []}})
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    node = "Spring-Taylor-ec01"
    console = make_console({
        node: set_sessions(node, before="partial", after="assigned"),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02")})
    install_seams(monkeypatch, console=console)
    send = FakeSession.send_line

    def check_intended(session: FakeSession, text: str) -> None:
        if text.startswith("interface "):
            record = json.loads(path.read_text())
            assert record["mac_assignment_pending"] == {"SPR1-EC01": []}
            assert record["mac_assignment_intended"] == {
                "SPR1-EC01": dict(zip(TARGETS, POOL))}
        send(session, text)

    monkeypatch.setattr(FakeSession, "send_line", check_intended)
    result = mac_assign.run(ctx, make_io(tmp_path))
    assert result.ok, result.summary
    assert len([line for line in console.sessions[0].sent
                if line.startswith("interface ")]) == 3
    record = json.loads(path.read_text())
    assert all(field not in record for field in (
        "mac_assignment_pending", "mac_assignment_intended", "mac_assignment_durable"))


@pytest.mark.parametrize("targets", ["assigned", "partial"])
def test_pending_recovery_refuses_uncorroborated_row_before_mutation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, targets: str) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"mac_assignment_pending": {"SPR1-EC01": []}})
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    original = path.read_text()
    row = registration._owned_row(91, "SPR1-EC01", 1797552663)
    original_row = json.loads(json.dumps(row))
    node = "Spring-Taylor-ec01"
    console = make_console({
        node: (fast_sessions(node) if targets == "assigned" else
               set_sessions(node, before="partial", after="assigned"))})
    install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, discovered=[row])

    result = mac_assign.run(ctx, io)

    assert not result.ok and "mac_assign ownership refusal" in result.summary
    assert not any(line.startswith("interface ") or line in
                   ("configure terminal", "write memory", "reboot noconfirm")
                   for session in console.sessions for line in session.sent)
    assert path.read_text() == original and row == original_row
    assert not any(call["method"] == "POST" for call in io.calls)


@pytest.mark.parametrize("failure", ["durable", "confirmation"])
def test_sidecar_failure_after_readback_recovers_only_with_durable_marker(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    import test_ecv_register_execute as registration

    sleeps = patch_sleep(monkeypatch)
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard")
    path = tmp_path / "sites" / ".instances" / "SPR1.json"
    node = "Spring-Taylor-ec01"
    console = FakeConsole({51701: set_sessions(node, before="unassigned", after="assigned")})
    install_seams(monkeypatch, console=console)
    write = ecv_register._write_instance_record
    attempted: list[str] = []

    def fail_write(ctx: BuildContext, path: Path, record: dict[str, Any]) -> None:
        if failure == "durable" and "mac_assignment_durable" in record:
            attempted.append("durable")
            raise ValueError("simulated durable write failure")
        if failure == "confirmation" and "mac_assignment_pending" not in record:
            attempted.append("confirmation")
            raise ValueError("simulated confirmation write failure")
        write(ctx, path, record)

    monkeypatch.setattr(ecv_register, "_write_instance_record", fail_write)
    result = mac_assign.run(ctx, make_io(tmp_path))
    assert not result.ok and "mac_assign verify phase failed" in result.summary
    assert attempted == [failure]
    record = json.loads(path.read_text())
    mapping = dict(zip(TARGETS, POOL))
    assert record["mac_assignment_pending"] == {"SPR1-EC01": []}
    assert record["mac_assignment_intended"] == {"SPR1-EC01": mapping}
    assert record.get("mac_assignment_durable") == (
        {"SPR1-EC01": mapping} if failure == "confirmation" else None)
    assert record["mac_assignment_unverified"] == {"SPR1-EC01": "pending"}

    monkeypatch.setattr(ecv_register, "_write_instance_record", write)
    fresh = BuildContext.from_manifest(
        ctx.manifest, source_lab=SOURCE_LAB, manifest_path=ctx.manifest_path)
    console = make_console({
        node: (fast_sessions(node) if failure == "confirmation" else pending_sessions(node)),
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02")})
    install_seams(monkeypatch, console=console)
    sleeps.clear()
    row = registration._owned_row(91, "SPR1-EC01", 1797552663)
    original_row = json.loads(json.dumps(row))
    result = mac_assign.run(
        fresh, make_io(tmp_path, discovered=[row] if failure == "confirmation" else []))
    assert result.ok, result.summary
    assert row == original_row
    sent = console.sessions[0].sent
    assert not any(line.startswith("interface ") for line in sent)
    if failure == "confirmation":
        assert "write memory" not in sent and "reboot noconfirm" not in sent
        assert sleeps == []
        assert "durable readback verified" in mac_detail(tmp_path)["interface_macs"][0]["skip_reason"]
    else:
        assert sent.index("write memory") < sent.index("reboot noconfirm")
        assert sent.count("show interfaces") == 2
    record = json.loads(path.read_text())
    assert all(field not in record for field in (
        "mac_assignment_pending", "mac_assignment_intended", "mac_assignment_durable"))


def test_enrolled_identity_fast_path_does_not_skip_pending_save(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import test_ecv_register_execute as registration

    patch_sleep(monkeypatch)
    identity = {"id": "91", "serial": "old"}
    ctx = registration.make_saved_instance_ctx(
        tmp_path, "2026-12-18T00:00:00Z", deployment_lane="wizard",
        sidecar_extra={"mac_assignment_pending": {"SPR1-EC01": [identity]},
                       "mac_assignment_recovery": {"SPR1-EC01": [identity]}})
    node = "Spring-Taylor-ec01"
    scripts = set_sessions(node, before="assigned", after="assigned", cold=False)
    del scripts[0][6]
    console = FakeConsole({
        51701: [[f"{node} # "], *scripts],
        51702: [["Spring-Taylor-EC02 # "]]})
    install_seams(monkeypatch, console=console)
    tree = [{"hostName": "Spring-Taylor-EC01"}, {"hostName": "Spring-Taylor-EC02"}]

    result = mac_assign.run(ctx, make_io(tmp_path, tree=tree))

    assert result.ok, result.summary
    assert "write memory" in console.sessions[1].sent
    assert "reboot noconfirm" in console.sessions[1].sent
    assert console.sessions[3].sent.count("show interfaces") == 1
    assert "mac_assignment_pending" not in json.loads(
        (tmp_path / "sites" / ".instances" / "SPR1.json").read_text())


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
    session = sessions[0]
    reboot_index = session.index(reboot_banner("Spring-Taylor-ec01"))
    sessions[0] = session[:reboot_index + 1] + [
        "Spring-Taylor-ec01 login:", "Password:",
        "Spring-Taylor-ec01 > ", "Spring-Taylor-ec01 # ",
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
        ["GET", "GET", "TELNET", "SSH-EXEC", "GET", "GET", "SSH-EXEC"]
    assert io.calls[2]["status"] == "console-failed"
    assert "verify phase" in (io.calls[2]["error"] or "")


def test_verify_missing_target_block_fails_as_absent(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A complete, identity-prompt-terminated readback missing a target
    block is reported as absent rather than accepted as verified."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    sessions = set_sessions(node, before="unassigned", after="assigned")
    session = sessions[0]
    reboot_index = session.index(reboot_banner(node))
    verify_dump = show_interfaces(node, macs_for(targets="assigned"))
    wan1_block = _BLOCKS["wan1"].strip("\n").replace(
        "__MAC__", macs_for(targets="assigned")["wan1"])
    assert wan1_block in verify_dump
    verify_dump = verify_dump.replace("\n" + wan1_block, "", 1)
    sessions[0] = session[:reboot_index + 1] + [
        f"{node} login:", "Password:", f"{node} > ", f"{node} # ",
        drain_prompt(node), verify_dump,
    ]
    console = FakeConsole({51701: sessions})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert result.ok is False
    assert "mac_assign verify phase failed for ec01" in result.summary
    assert "port 51701" in result.summary
    assert "wan1: absent" in result.summary
    assert console.sessions[0].sent.count("show interfaces") == 2
    assert console.sessions[0].read_timeouts
    assert 0 < console.sessions[0].read_timeouts[-1] \
        <= mac_assign.SHOW_INTERFACES_READ_TIMEOUT_S


def test_verify_mismatched_target_mac_fails(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A complete readback with a wrong assigned MAC fails verification."""
    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    sessions = set_sessions(node, before="unassigned", after="assigned")
    session = sessions[0]
    reboot_index = session.index(reboot_banner(node))
    mismatched = macs_for(targets="assigned")
    mismatched["lan0"] = "52:01:00:01:ff:01"
    sessions[0] = session[:reboot_index + 1] + [
        f"{node} login:", "Password:", f"{node} > ", f"{node} # ",
        drain_prompt(node), show_interfaces(node, mismatched),
    ]
    console = FakeConsole({51701: sessions})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert result.ok is False
    assert "mac_assign verify phase failed for ec01" in result.summary
    assert "port 51701" in result.summary
    assert ("lan0: expected 52:01:00:01:16:01, "
            "read back 52:01:00:01:ff:01") in result.summary
    assert console.sessions[0].sent.count("show interfaces") == 2


def test_cold_post_reboot_password_timeout_is_verify_failure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "LOGIN_ATTEMPTS", 1)
    node = "Spring-Taylor-ec01"
    sessions = set_sessions(node, before="unassigned", after="assigned")
    reboot_index = sessions[0].index(reboot_banner(node))
    sessions[0] = sessions[0][:reboot_index + 1] + [
        f"{node} login:", TimeoutError("password prompt timed out")]
    console = FakeConsole({51701: sessions})
    install_seams(monkeypatch, console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "mac_assign verify phase failed for ec01" in result.summary
    assert "reboot phase failed" not in result.summary
    assert console.sessions[0].closed


def test_enrolled_post_reboot_login_failure_is_reboot_failure(
        monkeypatch: pytest.MonkeyPatch) -> None:
    node = "Spring-Taylor-ec01"
    sessions = set_sessions(node, before="unassigned", after="assigned",
                            cold=False)
    console = FakeConsole({51701: sessions[:2]})
    install_seams(monkeypatch, console=console)
    login = mac_assign._console_login
    calls = 0

    def fail_post_reboot(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise ValueError("post-reboot login failed")
        return login(*args, **kwargs)

    monkeypatch.setattr(mac_assign, "_console_login", fail_post_reboot)
    with pytest.raises(ValueError, match="mac_assign reboot phase failed for ec01"):
        mac_assign._console_flow(make_ctx(), "ec01", "host", 51701)
    assert calls == 2
    assert all(session.closed for session in console.sessions)


@pytest.mark.parametrize("deployment_type", ["standalone", "traditional_ha", "edge_ha"])
def test_cold_deployments_use_live_url_and_canonical_gap(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        deployment_type: str) -> None:
    manifest = spring_manifest()
    manifest["deployment_type"] = deployment_type
    manifest["edge_ha"] = deployment_type == "edge_ha"
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    monkeypatch.setattr(mac_assign, "build_deployment", lambda ctx, appliance: {
        "modeIfs": [{"ifName": name} for name in ("lan0", "wan1")]})
    patch_sleep(monkeypatch)
    scripts = {}
    for appliance in ctx.appliances:
        node = f"Spring-Taylor-{appliance}"
        sessions = set_sessions(node, before="unassigned", after="assigned")
        del sessions[0][len(login_script(node)) + 3 + 2]
        scripts[node] = sessions
    ssh, console = install_seams(monkeypatch, console=make_console(scripts))
    console.scripts = {port + 100: sessions for port, sessions in console.scripts.items()}
    live_map = eve_start.live_lab_node_map
    map_reads: list[str] = []

    def alternate_map(ctx: BuildContext) -> dict[str, Any]:
        map_reads.append(ctx.code)
        nodes = live_map(ctx)
        for node in nodes.values():
            port = int(node["url"].rsplit(":", 1)[1]) + 100
            node["url"] = f"telnet://{EVE_ENV['EVE_HOST'].upper()}:{port}"
        return nodes

    monkeypatch.setattr(eve_start, "live_lab_node_map", alternate_map)
    result = mac_assign.run(ctx, make_io(tmp_path))

    assert result.ok, result.summary
    assert not ssh.calls
    assert console.opens == [
        (EVE_ENV["EVE_HOST"], NODE_PORTS[f"Spring-Taylor-{appliance}"] + 100)
        for appliance in ctx.appliances]
    assert map_reads == [ctx.code] * len(ctx.appliances)
    for session in console.sessions:
        writes = [line for line in session.sent if line.startswith("interface ")]
        assert writes == [f"interface {name} mac address {POOL[slot]}"
                          for name, slot in (("mgmt0", 0), ("lan0", 1),
                                             ("wan1", 3))]
    assert all(entry["verified"] for entry in mac_detail(tmp_path)["interface_macs"])


@pytest.mark.parametrize("problem", [None, "id", "name", "template", "ambiguous"])
def test_standalone_unnamed_ec_identity(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        problem: str | None) -> None:
    source = tmp_path / "source.unl"
    extra = ('<node id="18" name="other-edge" template="silveredge"/>'
             if problem == "ambiguous" else "")
    source.write_text(
        '<lab name="Yoder-Taylor"><topology><nodes>'
        '<node id="17" name="Yoder-Taylor-branch" template="silveredge" '
        'uuid="00000000-0000-0000-0000-000000000017"/>'
        '<node id="19" name="switch" template="vpcs"/>'
        f'{extra}</nodes></topology></lab>', encoding="utf-8")
    ctx = BuildContext.from_manifest(standalone_manifest(), source_lab=source)
    row = ctx.identity_plan()["nodes"][0]
    assert row["id"] == "17" and row["new_name"] == "Spring-Taylor-branch"
    patch_sleep(monkeypatch)
    prompt_host = "silverpeak-a1acd3"
    sessions = set_sessions(prompt_host, before="unassigned", after="assigned")
    del sessions[0][len(login_script(prompt_host)) + 3 + 3]
    console = FakeConsole({51701: sessions})
    ssh, console = install_seams(
        monkeypatch, console=console,
        ssh=FakeSsh(listeners=[listener_record(
            "77", wrapper_cmdline(row, 51701))]))
    node = {"id": 17, "name": row["new_name"], "template": "silveredge",
            "url": f"telnet://{EVE_ENV['EVE_HOST']}:51701"}
    if problem == "id":
        node["id"] = 18
    elif problem == "name":
        node["name"] = "different"
    elif problem == "template":
        node["template"] = "other"
    monkeypatch.setattr(eve_start, "live_lab_node_map", lambda ctx: {"17": node})

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert not ssh.calls
    if problem is None:
        assert result.ok, result.summary
        assert console.opens == [(EVE_ENV["EVE_HOST"], 51701)]
        assert console.consumed()
        assert all(entry["verified"] for entry in mac_detail(tmp_path)["interface_macs"])
    else:
        assert not result.ok
        assert "mac_assign identity phase failed for ec01" in result.summary
        assert not console.opens


@pytest.mark.parametrize("problem", [
    "missing", "id", "name", "template", "ambiguous", "url_missing",
    "url_host", "url_bad_host", "url_port", "url_bad_port", "url_scheme", "unavailable",
    "unresolved",
])
def test_cold_identity_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: str) -> None:
    ctx = make_ctx()
    ssh, console = install_seams(monkeypatch)
    live_map = eve_start.live_lab_node_map

    def broken_map(ctx: BuildContext) -> dict[str, Any]:
        nodes = live_map(ctx)
        node = nodes["1"]
        if problem == "missing":
            del nodes["1"]
        elif problem == "id":
            node["id"] = 99
        elif problem == "name":
            node["name"] = "different"
        elif problem == "template":
            node["template"] = "other"
        elif problem == "ambiguous":
            nodes["99"] = dict(node)
        elif problem == "url_missing":
            node.pop("url")
        elif problem == "url_host":
            node["url"] = "telnet://:51701"
        elif problem == "url_bad_host":
            node["url"] = "telnet://bad host:51701"
        elif problem == "url_port":
            node["url"] = "telnet://host"
        elif problem == "url_bad_port":
            node["url"] = "telnet://host:99999"
        elif problem == "url_scheme":
            node["url"] = "ssh://host:51701"
        elif problem == "unavailable":
            raise OSError("EVE unavailable")
        return nodes

    monkeypatch.setattr(eve_start, "live_lab_node_map", broken_map)
    if problem == "unresolved":
        ctx.source_lab = tmp_path / "missing.unl"
    result = mac_assign.run(ctx, make_io(tmp_path))
    assert not result.ok
    assert "mac_assign identity phase failed for ec01" in result.summary
    assert not console.opens and not ssh.calls


def test_cold_shared_live_console_endpoint_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ssh, console = install_seams(monkeypatch)
    live_map = eve_start.live_lab_node_map

    def shared_endpoint_map(ctx: BuildContext) -> dict[str, Any]:
        nodes = live_map(ctx)
        nodes["6"]["url"] = nodes["1"]["url"].upper()
        return nodes

    monkeypatch.setattr(eve_start, "live_lab_node_map", shared_endpoint_map)
    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "mac_assign identity phase failed for ec01" in result.summary
    assert "console endpoint is shared by another node" in result.summary
    assert not console.opens and not ssh.calls


def test_cold_equivalent_ipv6_console_endpoint_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ssh, console = install_seams(monkeypatch)
    live_map = eve_start.live_lab_node_map

    def shared_endpoint_map(ctx: BuildContext) -> dict[str, Any]:
        nodes = live_map(ctx)
        nodes["1"]["url"] = "telnet://[2001:db8::1]:51701"
        nodes["6"]["url"] = "telnet://[2001:db8:0:0:0:0:0:1]:51701"
        return nodes

    monkeypatch.setattr(eve_start, "live_lab_node_map", shared_endpoint_map)
    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "console endpoint is shared by another node" in result.summary
    assert not console.opens and not ssh.calls


def test_cold_ipv4_mapped_console_endpoint_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ssh, console = install_seams(monkeypatch)
    live_map = eve_start.live_lab_node_map

    def shared_endpoint_map(ctx: BuildContext) -> dict[str, Any]:
        nodes = live_map(ctx)
        nodes["1"]["url"] = "telnet://192.0.2.10:51701"
        nodes["6"]["url"] = "telnet://[::ffff:192.0.2.10]:51701"
        return nodes

    monkeypatch.setattr(eve_start, "live_lab_node_map", shared_endpoint_map)
    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "mac_assign identity phase failed for ec01" in result.summary
    assert "console endpoint is shared by another node" in result.summary
    assert not console.opens and not ssh.calls


@pytest.mark.parametrize("names", [
    ["lan0", "custom"], ["custom"],
])
def test_cold_invalid_targets_refuse_before_transport(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, names: list[str]) -> None:
    ssh, console = install_seams(monkeypatch)
    monkeypatch.setattr(mac_assign, "build_deployment", lambda ctx, appliance: {
        "modeIfs": [{"ifName": name} for name in names]})
    monkeypatch.setattr(eve_start, "live_lab_node_map",
                        lambda ctx: pytest.fail("unexpected EVE API"))
    result = mac_assign.run(make_ctx(), make_io(tmp_path))
    assert not result.ok
    assert "unsupported deployment interface" in result.summary
    assert not ssh.calls and not console.opens


def test_missing_cold_source_payload_refuses_before_eve(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = make_ctx()
    ctx.src_deployment_ec01 = tmp_path / "missing-deployment.json"
    ssh, console = install_seams(monkeypatch)
    monkeypatch.setattr(eve_start, "live_lab_node_map",
                        lambda ctx: pytest.fail("unexpected EVE API"))

    result = mac_assign.run(ctx, make_io(tmp_path))

    assert not result.ok
    assert "mac_assign set phase failed for ec01" in result.summary
    assert "reference deployment missing" in result.summary
    assert not ssh.calls and not console.opens


def test_cold_builder_value_error_is_phase_named_and_scrubbed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ORCH_API_KEY", "sensitive-test-token")
    ssh, console = install_seams(monkeypatch)
    monkeypatch.setattr(eve_start, "live_lab_node_map",
                        lambda ctx: pytest.fail("unexpected EVE API"))

    def broken_builder(ctx: BuildContext, appliance: str) -> None:
        raise ValueError("invalid payload sensitive-test-token")

    monkeypatch.setattr(mac_assign, "build_deployment", broken_builder)
    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "mac_assign set phase failed for ec01" in result.summary
    assert "invalid payload <ORCH_API_KEY>" in result.summary
    assert not ssh.calls and not console.opens


def test_cold_targets_deduplicate_mgmt0_and_valid_names(
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mac_assign, "build_deployment", lambda ctx, appliance: {
        "modeIfs": [{"ifName": name} for name in
                    ("mgmt0", "lan0", "wan1", "mgmt0", "wan1")]})
    assert mac_assign._cold_targets(make_ctx(), "ec01") == [
        "mgmt0", "lan0", "wan1"]


@pytest.mark.parametrize("deployment_type", ["standalone", "traditional_ha", "edge_ha"])
def test_real_builder_assigns_canonical_fresh_targets(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        deployment_type: str) -> None:
    from pipeline.stages.orch_deploy import build_deployment

    set_eve_env(monkeypatch)
    patch_sleep(monkeypatch)
    manifest = spring_manifest()
    manifest["deployment_type"] = deployment_type
    manifest["edge_ha"] = deployment_type == "edge_ha"
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    targets = TARGETS if ctx.is_edge_ha else TARGETS[:3]
    scripts = {}
    for appliance in ctx.appliances:
        node = f"Spring-Taylor-{appliance}"
        sessions = set_sessions(node, before="unassigned", after="assigned")
        if not ctx.is_edge_ha:
            del sessions[0][len(login_script(node)) + 3 + 3]
        scripts[node] = sessions
    console = make_console(scripts)
    ssh, console = install_seams(monkeypatch, console=console)
    monkeypatch.setattr(mac_assign, "build_deployment", build_deployment)
    result = mac_assign.run(ctx, make_io(tmp_path))
    assert result.ok, result.summary
    assert not ssh.calls
    assert [port for _host, port in console.opens] == [
        NODE_PORTS[f"Spring-Taylor-{appliance}"] for appliance in ctx.appliances]
    assert console.consumed()
    assert all(session.closed for session in console.sessions)
    for session in console.sessions:
        assert [line for line in session.sent if line.startswith("interface ")] == [
            f"interface {name} mac address {POOL[i]}"
            for i, name in enumerate(targets)]
    detail = mac_detail(tmp_path)
    for entry in detail["interface_macs"]:
        assert entry["targets"] == targets
        assert entry["writes"] == [
            {"ifname": name, "mac": POOL[i]} for i, name in enumerate(targets)]
        assert entry["macs"] == {name: POOL[i] for i, name in enumerate(targets)}
        assert entry["rebooted"] is True
        assert entry["verified"] is True


def test_cold_alternate_numeric_ipv4_console_endpoint_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ssh, console = install_seams(monkeypatch)
    live_map = eve_start.live_lab_node_map

    def shared_endpoint_map(ctx: BuildContext) -> dict[str, Any]:
        nodes = live_map(ctx)
        nodes["1"]["url"] = "telnet://192.0.2.10:51701"
        nodes["6"]["url"] = "telnet://0xc000020a:51701"
        return nodes

    monkeypatch.setattr(eve_start, "live_lab_node_map", shared_endpoint_map)
    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert "console endpoint is shared by another node" in result.summary
    assert not console.opens and not ssh.listener_calls
    for alias in ("0xc000020a", "0300.0.2.10", "192.0.522", "3221225994"):
        assert mac_assign._endpoint_host(alias) == "192.0.2.10"


def run_cold_with_listeners(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                            listeners: list[tuple[str, str, bytes]], *,
                            bind: str = "*", family: str = "4",
                            v6only: str = "-",
                            host: str | None = None,
                            listeners_after: list[
                                tuple[str, str, bytes]] | None = None
                            ) -> tuple[Any, FakeSsh, FakeConsole]:
    patch_sleep(monkeypatch)
    console = make_console({"Spring-Taylor-ec01": set_sessions(
        "Spring-Taylor-ec01", before="unassigned", after="assigned",
        targets=TARGETS[:3])})
    ssh, console = install_seams(
        monkeypatch, ssh=FakeSsh(listeners=listeners,
                                 listeners_after=listeners_after,
                                 bind=bind, family=family, v6only=v6only),
        console=console)
    if host is not None:
        monkeypatch.setenv("EVE_HOST", host)
        live_map = eve_start.live_lab_node_map

        def alternate_host(ctx: BuildContext) -> dict[str, Any]:
            nodes = live_map(ctx)
            node_host = f"[{host}]" if ":" in host else host
            nodes["1"]["url"] = f"telnet://{node_host}:51701"
            return nodes

        monkeypatch.setattr(eve_start, "live_lab_node_map", alternate_host)
    manifest = spring_manifest()
    manifest.update(deployment_type="traditional_ha", edge_ha=False)
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    io = make_io(tmp_path, tree=[{"hostName": ctx.hostnames["ec02"]}])
    return mac_assign.run(ctx, io), ssh, console


def intended_row() -> dict[str, Any]:
    return next(row for row in make_ctx().identity_plan()["nodes"]
                if row["new_name"].lower().endswith("ecv01"))


def test_cold_listener_new_pid_still_passes_with_one_open(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    row = intended_row()
    qemu = argv_bytes("qemu-system-x86_64", "-name", row["new_name"],
                      "-uuid", row["new_uuid"])
    builder = mac_assign.build_deployment
    built_for: list[str] = []

    def count_builds(ctx: BuildContext, appliance: str) -> Any:
        built_for.append(appliance)
        return builder(ctx, appliance)

    monkeypatch.setattr(mac_assign, "build_deployment", count_builds)
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch, [listener_record("1111", qemu)],
        listeners_after=[listener_record("2222", qemu)])
    assert result.ok, result.summary
    assert len(ssh.listener_calls) == 2
    assert all("ss -H -ltnp4e" in command
               and "ss -H -ltnp6e" in command
               and "readlink -n" in command
               for command in ssh.listener_calls)
    assert len(console.opens) == 1
    assert built_for.count("ec01") == 1
    assert console.sessions[0].sent.count("show interfaces") == 2


@pytest.mark.parametrize("bind", ["*", "0.0.0.0", EVE_ENV["EVE_HOST"]])
def test_cold_listener_accepts_reachable_bind(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bind: str) -> None:
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch, [listener_record(
            "5", wrapper_cmdline(intended_row(), 51701))],
        bind=bind)
    assert result.ok, result.summary
    assert len(ssh.listener_calls) == 2
    assert len(console.opens) == 1


@pytest.mark.parametrize(("host", "family", "bind"), [
    ("2001:db8::1", "6", "::"),
    ("2001:db8::1", "6", "[2001:db8::1]"),
])
def test_cold_listener_accepts_matching_ipv6_bind(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str,
        family: str, bind: str) -> None:
    record = listener_record("5", wrapper_cmdline(intended_row(), 51701))
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch, [record], bind=bind, family=family, host=host)
    assert result.ok, result.summary
    assert len(ssh.listener_calls) == 2
    assert len(console.opens) == 1


@pytest.mark.parametrize("bind", ["*", "::"])
def test_cold_listener_accepts_dual_stack_ipv6_wildcard(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bind: str) -> None:
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch,
        [listener_record("5", wrapper_cmdline(intended_row(), 51701))],
        bind=bind, family="6", v6only="v6only:0", host="192.0.2.10")
    assert result.ok, result.summary
    assert len(ssh.listener_calls) == 2
    assert len(console.opens) == 1


@pytest.mark.parametrize(("bind", "v6only"), [
    ("*", "v6only:1"),
    ("::", "-"),
    ("*", "v6only:"),
    ("*", "v6only:00"),
    ("2001:db8::1", "v6only:0"),
])
def test_cold_listener_rejects_ipv4_without_dual_stack_wildcard(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bind: str,
        v6only: str) -> None:
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch,
        [listener_record("5", wrapper_cmdline(intended_row(), 51701))],
        bind=bind, family="6", v6only=v6only, host="192.0.2.10")
    assert not result.ok
    assert "every resolved console destination" in result.summary
    assert len(ssh.listener_calls) == 1
    assert not console.opens


@pytest.mark.parametrize(("attribute", "record_value", "accepted"), [
    ("v6only:0", "v6only:0", True),
    ("v6only:1", "v6only:1", False),
    ("", "-", False),
    ("v6only:garbage", "v6only:garbage", False),
    ("v6only:0 v6only:0", "invalid", False),
])
def test_cold_listener_command_captures_socket_v6only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, attribute: str,
        record_value: str, accepted: bool) -> None:
    install_seams(monkeypatch)
    pid = os.getpid()
    ss = tmp_path / "ss"
    ss.write_text(
        "#!/bin/sh\n"
        "case \"$2\" in\n"
        f"-ltnp4e) printf '%s\\n' 'LISTEN 0 5 127.0.0.1:51701 "
        f"0.0.0.0:* users:((\"python\",pid={pid},fd=3)) ino:123';;\n"
        f"-ltnp6e) printf '%s\\n' 'LISTEN 0 5 *:51701 *:* "
        f"users:((\"python\",pid={pid},fd=4),"
        f"(\"helper\",pid={pid},fd=5)) ino:456 {attribute}';;\n"
        "*) exit 1;;\n"
        "esac\n")
    ss.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(mac_assign, "_listener_argv_matches",
                        lambda *args: True)
    answers: list[str] = []

    def run_command(command: str) -> tuple[int, str, str]:
        completed = subprocess.run(command, shell=True, text=True,
                                   capture_output=True, check=False)
        answers.append(completed.stdout)
        return completed.returncode, completed.stdout, completed.stderr

    monkeypatch.setattr(ecv_register, "ssh_exec", run_command)
    row = intended_row()
    monkeypatch.setattr(mac_assign, "_destination_addresses", lambda host: {
        ipaddress.ip_address("192.0.2.10")})

    def verify() -> None:
        mac_assign._verify_cold_listener(
            CallLedger(), lambda before: None, "ec01", EVE_ENV["EVE_HOST"],
            51701, row["new_name"], row["new_uuid"])

    if accepted:
        verify()
    else:
        with pytest.raises(ValueError, match="every resolved console destination"):
            verify()
    assert len(answers) == 1
    records = [line.split() for line in answers[0].splitlines()]
    assert [(fields[0], fields[1], fields[2], fields[3]) for fields in records] == [
        ("4", "127.0.0.1:51701", str(pid), "-"),
        ("6", "*:51701", str(pid), record_value),
        ("6", "*:51701", str(pid), record_value),
    ]
    assert all(len(fields) == 6 and bytes.fromhex(fields[4])
               and bytes.fromhex(fields[5]).endswith(b"\0") for fields in records)


def test_cold_listener_dual_stack_foreign_process_does_not_cover_ipv4(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    foreign = listener_record("5", argv_bytes("sh", "-c", "unrelated"),
                              executable="/usr/bin/dash")
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch, [foreign], bind="*", family="6",
        v6only="v6only:0", host="192.0.2.10")
    assert not result.ok
    assert "every resolved console destination" in result.summary
    assert len(ssh.listener_calls) == 1
    assert not console.opens


def test_cold_listener_dual_stack_covers_both_resolved_families(
        monkeypatch: pytest.MonkeyPatch) -> None:
    row = intended_row()
    good = listener_record("5", wrapper_cmdline(row, 51701))
    foreign = listener_record("6", argv_bytes("sh", "-c", "unrelated"),
                              executable="/usr/bin/dash")
    ssh, _ = install_seams(
        monkeypatch, ssh=FakeSsh(listeners=[foreign, good], family="6",
                                 v6only="v6only:0"))
    monkeypatch.setattr(mac_assign, "_destination_addresses", lambda host: {
        ipaddress.ip_address("192.0.2.10"), ipaddress.ip_address("2001:db8::1")})
    mac_assign._verify_cold_listener(
        CallLedger(), lambda before: None, "ec01", EVE_ENV["EVE_HOST"],
        51701, row["new_name"], row["new_uuid"])
    assert len(ssh.listener_calls) == 1


def test_cold_listener_accepts_deleted_wrapper_executable(
        monkeypatch: pytest.MonkeyPatch) -> None:
    row = intended_row()
    ssh, _ = install_seams(monkeypatch, ssh=FakeSsh(listeners=[
        listener_record("5", wrapper_cmdline(row, 51701),
                       executable="/opt/unetlab/wrappers/qemu_wrapper (deleted)")
    ]))
    mac_assign._verify_cold_listener(
        CallLedger(), lambda before: None, "ec01", EVE_ENV["EVE_HOST"],
        51701, row["new_name"], row["new_uuid"])
    assert len(ssh.listener_calls) == 1


@pytest.mark.parametrize("foreign_first", [False, True])
def test_cold_listener_ignores_unrelated_socket_holder(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        foreign_first: bool) -> None:
    good = listener_record("1111", wrapper_cmdline(intended_row(), 51701))
    shell = listener_record("2222", argv_bytes("sh", "-c", "unrelated"),
                            executable="/usr/bin/dash")
    listeners = [shell, good] if foreign_first else [good, shell]
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch, listeners)
    assert result.ok, result.summary
    assert len(ssh.listener_calls) == 2
    assert len(console.opens) == 1


@pytest.mark.parametrize(("v4_owner", "v6_owner", "expected"), [
    ("intended", "intended", True),
    ("foreign", "intended", False),
    ("foreign", "foreign", False),
])
def test_cold_listener_requires_coverage_of_both_address_families(
        monkeypatch: pytest.MonkeyPatch, v4_owner: str, v6_owner: str,
        expected: bool) -> None:
    install_seams(monkeypatch)
    row = intended_row()
    destinations = {ipaddress.ip_address("192.0.2.10"),
                    ipaddress.ip_address("2001:db8::1")}
    monkeypatch.setattr(mac_assign, "_destination_addresses",
                        lambda host: destinations)
    good = listener_record("5", wrapper_cmdline(row, 51701))
    foreign = listener_record("6", argv_bytes("sh", "-c", "unrelated"),
                              executable="/usr/bin/dash")
    records = {"intended": good, "foreign": foreign}
    lines = []
    for family, endpoint, owner in [
            ("4", "0.0.0.0:51701", v4_owner),
            ("6", "[::]:51701", v6_owner)]:
        pid, executable, raw = records[owner]
        lines.append(f"{family} {endpoint} {pid} - "
                     f"{executable.encode().hex()} {raw.hex()}")
    monkeypatch.setattr(ecv_register, "ssh_exec",
                        lambda command: (0, "\n".join(lines), ""))

    def verify() -> None:
        mac_assign._verify_cold_listener(
            CallLedger(), lambda before: None, "ec01", EVE_ENV["EVE_HOST"],
            51701, row["new_name"], row["new_uuid"])

    if expected:
        verify()
    else:
        with pytest.raises(ValueError, match="every resolved console destination"):
            verify()


def test_cold_listener_requires_coverage_of_each_address(
        monkeypatch: pytest.MonkeyPatch) -> None:
    install_seams(monkeypatch, ssh=FakeSsh(
        listeners=[listener_record("5", wrapper_cmdline(intended_row(), 51701))],
        bind="192.0.2.10"))
    monkeypatch.setattr(mac_assign, "_destination_addresses", lambda host: {
        ipaddress.ip_address("192.0.2.10"), ipaddress.ip_address("192.0.2.11")})
    row = intended_row()
    with pytest.raises(ValueError, match="every resolved console destination"):
        mac_assign._verify_cold_listener(
            CallLedger(), lambda before: None, "ec01", EVE_ENV["EVE_HOST"],
            51701, row["new_name"], row["new_uuid"])


def test_cold_listener_rechecks_before_readback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    row = intended_row()
    good = listener_record("1111", wrapper_cmdline(row, 51701))
    foreign = listener_record(
        "2222", wrapper_cmdline(
            {"new_name": "Other-ECV01", "new_uuid": row["new_uuid"]}, 51701))
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch, [good], listeners_after=[foreign])
    assert not result.ok
    assert "mac_assign listener phase failed for ec01" in result.summary
    assert len(ssh.listener_calls) == 2
    assert len(console.opens) == 1
    assert console.sessions[0].sent.count("show interfaces") == 1
    sent = console.sessions[0].sent
    assert sent[sent.index("reboot noconfirm") + 1:] == [""]
    assert console.sessions[0].script[0] == "Password:"


@pytest.mark.parametrize(("host", "family", "bind"), [
    ("192.0.2.10", "6", "[::]"),
    ("2001:db8::1", "4", "0.0.0.0"),
])
def test_cold_listener_rejects_cross_family_wildcard(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str,
        family: str, bind: str) -> None:
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch,
        [listener_record("5", wrapper_cmdline(intended_row(), 51701))],
        bind=bind, family=family, host=host)
    assert not result.ok
    assert "mac_assign listener phase failed for ec01" in result.summary
    assert len(ssh.listener_calls) == 1
    assert not console.opens


def test_cold_listener_rejects_wrong_bind_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch, [listener_record(
            "5", wrapper_cmdline(intended_row(), 51701))],
        bind="192.0.2.99")
    assert not result.ok
    assert "mac_assign listener phase failed for ec01" in result.summary
    assert len(ssh.listener_calls) == 1
    assert not console.opens


def test_cold_listener_does_not_combine_different_process_bindings(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ssh, console = install_seams(monkeypatch)
    row = intended_row()
    exe = "/opt/unetlab/wrappers/qemu_wrapper".encode().hex()
    answer = (f"4 192.0.2.99:51701 5 - {exe} "
              f"{wrapper_cmdline(row, 51701).hex()}\n"
              f"4 *:51701 6 - {exe} {argv_bytes('other').hex()}\n")
    monkeypatch.setattr(ecv_register, "ssh_exec",
                        lambda command: (0, answer, ""))
    result = mac_assign.run(make_ctx(), make_io(tmp_path))
    assert not result.ok
    assert "mac_assign listener phase failed for ec01" in result.summary
    assert not ssh.calls and not console.opens


def test_cold_listener_ssh_failure_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, console = install_seams(monkeypatch)
    monkeypatch.setattr(ecv_register, "ssh_exec",
                        lambda command: (1, "", "ss failed"))
    result = mac_assign.run(make_ctx(), make_io(tmp_path))
    assert not result.ok
    assert "mac_assign listener phase failed for ec01" in result.summary
    assert "listener ssh check failed (exit 1)" in result.summary
    assert not console.opens


@pytest.mark.parametrize(("ssh_host", "url_host", "bind"), [
    ("192.0.2.10", "0xc000020a", "192.0.2.10"),
    ("2001:db8::1", "2001:db8:0:0:0:0:0:1", "[2001:db8::1]"),
])
def test_cold_listener_normalizes_numeric_hosts(
        monkeypatch: pytest.MonkeyPatch, ssh_host: str, url_host: str,
        bind: str) -> None:
    row = intended_row()
    ssh, _ = install_seams(
        monkeypatch, ssh=FakeSsh(
            listeners=[listener_record("5", wrapper_cmdline(row, 51701))],
            bind=bind, family="6" if ":" in ssh_host else "4"))
    monkeypatch.setenv("EVE_HOST", ssh_host)
    mac_assign._verify_cold_listener(
        CallLedger(), lambda before: None, "ec01", url_host, 51701,
        row["new_name"], row["new_uuid"])
    assert len(ssh.listener_calls) == 1


def test_cold_console_host_mismatch_refuses_before_listener(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ssh, console = install_seams(monkeypatch)
    live_map = eve_start.live_lab_node_map

    def alternate_host(ctx: BuildContext) -> dict[str, Any]:
        nodes = live_map(ctx)
        nodes["1"]["url"] = "telnet://other-host.example:51701"
        return nodes

    monkeypatch.setattr(eve_start, "live_lab_node_map", alternate_host)
    result = mac_assign.run(make_ctx(), make_io(tmp_path))
    assert not result.ok
    assert "mac_assign listener phase failed for ec01" in result.summary
    assert "does not match the EVE SSH host" in result.summary
    assert not ssh.calls and not ssh.listener_calls and not console.opens


@pytest.mark.parametrize("case", [
    "no_listener", "foreign_name", "foreign_uuid", "spoofed_substring",
    "partial_argv", "spoofed_executable", "spoofed_wrapper_exe",
    "spoofed_qemu_exe",
    "wrapper_wrong_path", "qemu_suffix",
    "wrapper_qemu_flags", "qemu_wrapper_flags"])
def test_cold_listener_ownership_refuses_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    row = intended_row()
    name, uuid = row["new_name"], row["new_uuid"]
    good = wrapper_cmdline(row, 51701)
    listeners: list[tuple[str, str, bytes]] = {
        "no_listener": [],
        "foreign_name": [listener_record("5", wrapper_cmdline(
            {"new_name": "Other-ECV01", "new_uuid": uuid}, 51701))],
        "foreign_uuid": [listener_record("5", wrapper_cmdline(
            {"new_name": name, "new_uuid": "deadbeef"}, 51701))],
        "spoofed_substring": [listener_record("5", argv_bytes(
            "sh", "-c", f"x -t {name} -C 51701 -name {name} -uuid {uuid}"))],
        "partial_argv": [listener_record("5", good[:-1])],  # missing final NUL
        "spoofed_executable": [listener_record("5", argv_bytes(
            "sh", "-t", name, "-C", "51701", "-name", name, "-uuid", uuid))],
        "spoofed_wrapper_exe": [listener_record(
            "5", good, executable="/bin/sh")],
        "spoofed_qemu_exe": [listener_record(
            "5", argv_bytes("qemu-system-x86_64", "-name", name,
                            "-uuid", uuid), executable="/bin/sh")],
        "wrapper_wrong_path": [listener_record("5", argv_bytes(
            "/tmp/qemu_wrapper", "-t", name, "-C", "51701", "-uuid", uuid))],
        "qemu_suffix": [listener_record("5", argv_bytes(
            "qemu-system-x86_64-fake", "-name", name, "-uuid", uuid))],
        "wrapper_qemu_flags": [listener_record("5", argv_bytes(
            "/opt/unetlab/wrappers/qemu_wrapper", "-name", name, "-uuid", uuid))],
        "qemu_wrapper_flags": [listener_record("5", argv_bytes(
            "/usr/bin/qemu-system-x86_64", "-t", name, "-C", "51701",
            "-uuid", uuid))],
    }[case]
    result, ssh, console = run_cold_with_listeners(
        tmp_path, monkeypatch, listeners)
    assert not result.ok
    assert "mac_assign listener phase failed for ec01" in result.summary
    assert not console.opens
    assert len(ssh.listener_calls) == 1


def test_cold_listener_unavailable_uuid_refuses_before_ssh(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ssh, console = install_seams(monkeypatch)
    ctx = make_ctx()
    ledger = CallLedger()
    with pytest.raises(ValueError, match="uuid is unavailable"):
        mac_assign._verify_cold_listener(
            ledger, lambda before: None, "ec01", "host", 51701, "name", "")
    assert not ssh.listener_calls and not console.opens


def test_cold_connection_failure_only_attempts_once(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install_seams(monkeypatch)
    attempts: list[tuple[str, int]] = []

    def refuse(host: str, port: int) -> None:
        attempts.append((host, port))
        raise OSError("connection refused")

    monkeypatch.setattr(ecv_register, "open_console", refuse)
    result = mac_assign.run(make_ctx(), make_io(tmp_path))
    assert not result.ok
    assert "mac_assign boot phase failed for ec01" in result.summary
    assert attempts == [(EVE_ENV["EVE_HOST"], 51701)]


@pytest.mark.parametrize("cold_wrapper_present", [False, True])
def test_mixed_edge_ha_requires_cold_wrapper_before_console(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        cold_wrapper_present: bool) -> None:
    set_eve_env(monkeypatch)
    console = FakeConsole({
        51701: [["Spring-Taylor-EC01 # "]],
        51702: fast_sessions("Spring-Taylor-ec02"),
    })
    ports = dict(NODE_PORTS)
    if not cold_wrapper_present:
        del ports["Spring-Taylor-ec02"]
    ssh, console = install_seams(monkeypatch, ssh=FakeSsh(ports=ports),
                                 console=console)
    result = mac_assign.run(
        make_ctx(), make_io(tmp_path, tree=[{"hostName": "Spring-Taylor-EC01"}]))
    assert len(ssh.calls) == 1
    if cold_wrapper_present:
        assert result.ok, result.summary
        assert [port for _, port in console.opens] == [51701, 51702]
    else:
        assert not result.ok
        assert "no running qemu_wrapper" in result.summary
        assert "ec02" in result.summary
        assert not console.opens


@pytest.mark.parametrize("failure", ["ssh_env", "ps"])
@pytest.mark.parametrize("all_enrolled", [False, True])
def test_edge_ha_discovery_failure_only_falls_back_when_all_enrolled(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        failure: str, all_enrolled: bool) -> None:
    set_eve_env(monkeypatch)
    ssh, console = install_seams(monkeypatch)
    monkeypatch.setattr(eve_start, "live_lab_node_map",
                        lambda ctx: pytest.fail("unexpected EVE API"))
    if failure == "ssh_env":
        monkeypatch.delenv("EVE_HOST", raising=False)
    else:
        monkeypatch.setattr(ecv_register, "ssh_exec",
                            lambda command: (1, "", "ps failed"))
    count = 2 if all_enrolled else 1
    tree = [{"hostName": f"Spring-Taylor-EC0{i}"}
            for i in range(1, count + 1)]
    discovered = [
        {"applianceInfo": {"site": f"SPR1-EC0{i}"},
         "hostname": f"Spring-Taylor-EC0{i}"}
        for i in range(1, count + 1)]

    result = mac_assign.run(
        make_ctx(), make_io(tmp_path, tree=tree, approved=discovered))

    assert result.ok is all_enrolled
    if all_enrolled:
        assert "registration row hostname" in result.summary
        assert "EVE console ports unavailable" in (
            mac_detail(tmp_path)["console"]["port_discovery_fallback"])
    elif failure == "ssh_env":
        assert "config-missing" in result.summary
    else:
        assert "ssh command failed" in result.summary
    assert not ssh.calls and not console.opens


@pytest.mark.parametrize("deployment_type", ["standalone", "traditional_ha"])
def test_non_edge_ha_all_enrolled_skips_without_eve(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        deployment_type: str) -> None:
    manifest = spring_manifest()
    manifest.update(deployment_type=deployment_type, edge_ha=False)
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    ssh, console = install_seams(monkeypatch)
    monkeypatch.setattr(eve_start, "live_lab_node_map",
                        lambda ctx: pytest.fail("unexpected EVE API"))
    tree = [{"hostName": ctx.hostnames[appliance]}
            for appliance in ctx.appliances]
    io = make_io(tmp_path, tree=tree)

    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert "not edge_ha" in result.summary
    assert mac_detail(tmp_path)["skipped"] == result.summary
    assert [(call["provider"], call["method"]) for call in io.calls] == [
        ("orch", "GET")]
    assert not ssh.calls and not console.opens


def test_mixed_non_edge_ha_only_processes_cold_appliance(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = spring_manifest()
    manifest.update(deployment_type="traditional_ha", edge_ha=False)
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    console = make_console({
        "Spring-Taylor-ec02": fast_sessions("Spring-Taylor-ec02"),
    })
    ssh, console = install_seams(monkeypatch, console=console)
    io = make_io(tmp_path, tree=[{"hostName": ctx.hostnames["ec01"]}])

    result = mac_assign.run(ctx, io)

    assert result.ok, result.summary
    assert not ssh.calls
    assert [port for _, port in console.opens] == [51702]
    assert console.consumed()
    assert [entry["appliance"] for entry in mac_detail(tmp_path)["interface_macs"]] == ["ec02"]
    assert [call["method"] for call in io.calls] == ["GET", "GET", "TELNET", "SSH-EXEC"]


class SlowLoginSession(FakeSession):
    """A fresh-boot EC-V whose login replies arrive after 20-60 s."""

    def read_until(self, pattern: str, timeout: float) -> str:
        if pattern in (ecv_register.PROMPT_OP, ecv_register.PROMPT_PRIV) \
                and timeout < ecv_register.LOGIN_RESPONSE_TIMEOUT_S:
            self.read_timeouts.append(timeout)
            raise TimeoutError(
                f"console never showed {pattern!r} within {timeout:.0f}s "
                "(last output: ' \\r\\n')")
        return super().read_until(pattern, timeout)


def test_cold_slow_login_reply_uses_login_response_budget(
        monkeypatch: pytest.MonkeyPatch) -> None:
    node = "Spring-Taylor-ec01"
    session = SlowLoginSession(fast_sessions(node)[0])
    monkeypatch.setattr(ecv_register, "open_console",
                        lambda host, port: session)

    detail = mac_assign._console_flow(make_ctx(), "ec01", "host", 51701,
                                      cold=True)

    assert detail["assigned"]
    assert ecv_register.CONSOLE_READ_TIMEOUT_S \
        < ecv_register.LOGIN_RESPONSE_TIMEOUT_S
    assert ecv_register.LOGIN_RESPONSE_TIMEOUT_S in session.read_timeouts


def test_cold_login_uses_console_login_and_retries_transient(
        monkeypatch: pytest.MonkeyPatch) -> None:
    patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    first = FakeSession([f"{node} login:", "Password:",
                         TimeoutError("console never showed '> ' "
                                      "(last output: 'build 1-dev')")])
    retry = FakeSession(fast_sessions(node)[0])
    queue = [first, retry]
    calls: list[dict[str, Any]] = []
    real = mac_assign._console_login

    def spy(host: str, port: int, appliance: str, **kw: Any):
        calls.append(kw)
        return real(host, port, appliance, **kw)

    monkeypatch.setattr(mac_assign, "_console_login", spy)
    monkeypatch.setattr(ecv_register, "open_console",
                        lambda host, port: queue.pop(0))

    detail = mac_assign._console_flow(make_ctx(), "ec01", "host", 51701,
                                      cold=True)

    assert detail["assigned"]
    assert calls[0]["ready_session"] is first
    assert f"{node} login:" in calls[0]["ready_prompt"]
    assert first.closed


def test_cold_initial_login_retry_refuses_mismatched_listener(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps = patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    row = intended_row()
    good = listener_record("1111", wrapper_cmdline(row, 51701))
    foreign = listener_record(
        "2222", wrapper_cmdline(
            {"new_name": "Other-ECV01", "new_uuid": row["new_uuid"]}, 51701))
    console = FakeConsole({51701: [
        [f"{node} login:", "Password:",
         TimeoutError("console never showed '> ' (last output: 'build 1-dev')")],
        fast_sessions(node)[0],
    ]})
    ssh, console = install_seams(
        monkeypatch, ssh=FakeSsh(listeners=[good], listeners_after=[foreign]),
        console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert ("mac_assign listener phase failed for ec01 (port 51701):"
            in result.summary)
    assert "prompt seen but login failed" not in result.summary
    assert len(ssh.listener_calls) == 2
    assert len(console.opens) == 1
    assert console.sessions[0].sent == ["", "admin", "admin"]
    assert console.sessions[0].closed
    assert sleeps == [ecv_register.LOGIN_RETRY_INTERVAL_S]


def test_cold_post_reboot_login_retry_refuses_mismatched_listener(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps = patch_sleep(monkeypatch)
    node = "Spring-Taylor-ec01"
    row = intended_row()
    good = listener_record("1111", wrapper_cmdline(row, 51701))
    foreign = listener_record(
        "2222", wrapper_cmdline(
            {"new_name": "Other-ECV01", "new_uuid": row["new_uuid"]}, 51701))

    class ChangedListenerSsh(FakeSsh):
        def _listener_answer(self, command: str) -> str:
            if len(self.listener_calls) == 3:
                self.listeners_after = [foreign]
            return super()._listener_answer(command)

    script = set_sessions(node, before="unassigned", after="assigned")[0]
    reboot_index = script.index(reboot_banner(node))
    script[reboot_index + 3] = TimeoutError(
        "console never showed '> ' (last output: 'build 1-dev')")
    console = FakeConsole({51701: [script, fast_sessions(node)[0]]})
    ssh, console = install_seams(
        monkeypatch, ssh=ChangedListenerSsh(listeners=[good]), console=console)

    result = mac_assign.run(make_ctx(), make_io(tmp_path))

    assert not result.ok
    assert ("mac_assign listener phase failed for ec01 (port 51701):"
            in result.summary)
    # Pre-open, post-reboot reuse, then the newly guarded fresh retry.
    assert len(ssh.listener_calls) == 3
    assert len(console.opens) == 1
    session = console.sessions[0]
    assert session.sent.count("show interfaces") == 1
    assert [line for line in session.sent if line.startswith("interface ")] == [
        f"interface {name} mac address {POOL[i]}"
        for i, name in enumerate(TARGETS)]
    assert "write memory" in session.sent
    assert session.sent[session.sent.index("reboot noconfirm") + 1:] == [
        "", "admin", "admin"]
    assert session.closed
    assert sleeps == [0.0] * 7 + [ecv_register.LOGIN_RETRY_INTERVAL_S]


def test_cold_full_flow_uses_shared_budget_after_reboot(
        monkeypatch: pytest.MonkeyPatch) -> None:
    class LoginBudgetSession(FakeSession):
        def _guard_login_reply(self, patterns: Any, timeout: float) -> None:
            login_landmarks = {
                ecv_register.PASSWORD_PROMPT,
                ecv_register.PROMPT_OP,
                ecv_register.PROMPT_PRIV,
            }
            if isinstance(patterns, str):
                requested = {patterns}
            else:
                requested = set(patterns)
            if (len(requested) == 1 and requested <= login_landmarks
                    and timeout < ecv_register.LOGIN_RESPONSE_TIMEOUT_S):
                self.read_timeouts.append(timeout)
                raise TimeoutError("slow login response exceeded its budget")

        def read_until(self, pattern: str, timeout: float) -> str:
            self._guard_login_reply(pattern, timeout)
            return super().read_until(pattern, timeout)

        def read_until_any(self, patterns: list[str], timeout: float, *,
                           preserve_leading: bool = False) -> str:
            self._guard_login_reply(patterns, timeout)
            return super().read_until_any(
                patterns, timeout, preserve_leading=preserve_leading)

    node = "Spring-Taylor-ec01"
    session = LoginBudgetSession(set_sessions(
        node, before="unassigned", after="assigned")[0])
    monkeypatch.setattr(ecv_register, "open_console",
                        lambda host, port: session)

    detail = mac_assign._console_flow(make_ctx(), "ec01", "host", 51701,
                                      cold=True)

    assert detail["assigned"] and detail["rebooted"] and detail["verified"]
    assert [write["ifname"] for write in detail["writes"]] == TARGETS
    assert detail["macs"] == dict(zip(TARGETS, POOL))
    assert session.read_timeouts[1:4] == [
        ecv_register.LOGIN_RESPONSE_TIMEOUT_S] * 3
    assert session.read_timeouts[14:17] == [
        ecv_register.LOGIN_RESPONSE_TIMEOUT_S] * 3
    assert session.read_timeouts.count(
        ecv_register.LOGIN_RESPONSE_TIMEOUT_S) == 6
    with pytest.raises(TimeoutError):
        session.read_until_any(
            [ecv_register.PROMPT_OP], ecv_register.CONSOLE_READ_TIMEOUT_S)
    assert ecv_register.CONSOLE_READ_TIMEOUT_S \
        < ecv_register.LOGIN_RESPONSE_TIMEOUT_S
    assert session.closed


def test_cold_post_reboot_login_retries_transient_no_prompt(
        monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps = patch_sleep(monkeypatch)
    monkeypatch.setattr(ecv_register, "CONSOLE_SETTLE_INTERVAL_S", 0.0)
    monkeypatch.setattr(ecv_register, "CONSOLE_SETTLE_BUDGET_S", 0.01)
    monkeypatch.setattr(ecv_register, "LOGIN_RETRY_INTERVAL_S", 0.0)
    monkeypatch.setattr(ecv_register, "CONSOLE_PACE_S", 0.0)
    monkeypatch.setattr(mac_assign, "BOOT_WAIT_BUDGET_S", 0.01)
    monkeypatch.setattr(mac_assign, "CONSOLE_PACE_S", 0.0)

    node = "Spring-Taylor-ec01"
    full_script = set_sessions(
        node, before="unassigned", after="assigned")[0]
    reboot_ready_index = (
        len(login_script(node)) + 1 + 1 + 1 + len(TARGETS) + 1 + 1)
    first = full_script[:reboot_ready_index] + [
        f"{node} login:",
        "Password:",
        TimeoutError("console never showed '> ' (last output: 'build 1-dev')"),
    ]
    retry = login_script(node) + [
        drain_prompt(node),
        show_interfaces(node, macs_for(targets="assigned")),
    ]
    console = FakeConsole({51701: [first, retry]})
    install_seams(monkeypatch, console=console)

    detail = mac_assign._console_flow(make_ctx(), "ec01", "host", 51701,
                                      cold=True)

    assert detail["assigned"] and detail["rebooted"] and detail["verified"]
    assert console.consumed()
    assert console.opens == [("host", 51701), ("host", 51701)]
    assert len(console.sessions) == 2
    assert console.sessions[0].closed and console.sessions[1].closed
    assert console.sessions[1].sent == [
        "", "admin", "admin", "enable", "", "show interfaces"]
    assert all(seconds == 0.0 for seconds in sleeps)


