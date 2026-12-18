"""Stage — ``mac_assign``: ECOS interface-MAC assignment on the BARE
appliance CONSOLE (Greg's live-calibrated recipe, 2026-12-11).

Why the beat exists (live calibration 2026-12-08): hypervisor MACs
alone leave ECOS ``mac: "Unassigned"`` on every interface (21.NE live:
all four Unassigned with the pool untouched) and the HA/LAN silent — a
working site (13.NE) shows every ACTIVE interface carrying an
ECOS-assigned MAC and an empty pool.  The preconfig YAML CANNOT carry
ECOS MAC assignments (Greg 2026-12-11), so the ZTP lane needs this beat
as its own stage.

Greg's directive (LIVE-PROVEN end to end on the ec01 console the same
day — this is ground truth, not a derivation):

- **Console login ladder** — ``login:`` -> ``admin`` -> ``Password:``
  -> ``admin`` -> operator prompt ``hostname >`` -> ``enable`` (no
  password) -> privileged ``hostname #`` -> ``configure terminal`` ->
  ``(config)#``.  Cold initial and post-reboot verification logins use
  ``ecv_register``'s shared response budgets and retry policy, including
  transient fresh-session retries and lockout handling.
- **Ports** for cold boxes come from the identity-matched live EVE node
  URL; mixed edge HA also requires their ps entries before probing enrolled boxes.
- **One read = pool + target state**: ``show interfaces``'s
  ``eth0..eth3`` blocks' ``HW address:`` lines ARE the pool (bare box
  ec01: ``52:01:00:01:16:00..03``), and the SAME dump carries every
  target's current ``HW address:`` (``Unassigned`` or set).  The LIVE
  block format (fresh ec02 capture, ground truth) is a ``Interface
  <name> state`` header at column zero with every field indented
  (``   HW address:         52:01:00:02:16:00``) — the parser was
  first calibrated against an IMAGINED header and parsed zero blocks.
- **Targets** are ``mgmt0`` plus the deployment's own distinct ifNames
  (ORO1: lan0, wan0, wan1), mapped POSITIONALLY onto the pool:
  mgmt0=eth0, lan0=eth1, wan0=eth2, wan1=eth3.  A target that already
  carries a valid MAC keeps its value and does NOT shift the others.
- **Write** per missing target at ``(config)#``:
  ``interface <ifname> mac address <pool-mac>`` — ECOS answers
  ``** REBOOT required when interface MAC assignment changes. **`` /
  ``** Please REBOOT appliance NOW. **``.
- **Save** with ``write memory`` (silent success at ``(config)#``),
  then **reboot** with ``reboot noconfirm``: the console shows
  ``Rebooting - This may take some time...`` then ``System shutdown
  initiated -- logging off.`` and the SAME console session returns to
  ``login:`` in ~60-120 s (INTERNAL reboot — the qemu process persists,
  the port never changes).
- **Readback**: re-login -> ``enable`` -> ``show interfaces`` -> every
  target block's ``HW address:`` must be a valid MAC (``_MAC_RE``),
  never ``Unassigned``.

**Post-join console independence (Greg: "you don't know the password once
it's joined to orch").**  Tree membership alone is not identity proof.  An
enrolled edge HA box gets a bounded read-only console identity probe and
registration row reconciliation; other enrolled boxes are skipped. Only
positive planned-hostname evidence takes the
zero-write fast path; factory or missing identity runs the existing factory
console flow.  A credential rejection there is a reset-required refusal,
never an invitation to guess a post-join credential.

**Console-read budgets (LIVE fixes, run 4ab5556e, 2026-12-12)** —
``show interfaces`` is a ~37 KB dump streaming at ~400 B/s (~90-100 s
to arrive), so BOTH of its reads run through :func:`_read_show`, a
loop that spends :data:`SHOW_INTERFACES_READ_TIMEOUT_S` (a 180 s
safety cap) as the REMAINING budget of each chunk instead of
``ecv_register``'s 20 s per-read budget: 20 s truncated the stream
before the target blocks (16-20 KB in) and every target parsed as
absent -> Unassigned -> the pool refusal.  Login responses use
``ecv_register``'s shared 60 s response budget; other command replies
retain the 20 s budget.  After EACH login the flow also nudges and reads
once (:func:`_drain_prompt`) so a console
already sitting at ``#`` cannot hand the ``show interfaces`` read its
residual prompt (live repro: a 19-byte, 0.0 s instant return) — but
the drain's own nudge then manufactures a SECOND prompt that survives
the drain (runs 196a7580 / d390059d: the deterministic refusal again),
which is why the show read is a LOOP that accumulates chunks until a
block header and the appliance's terminal prompt have both arrived.

Fast path (re-run doctrine): the first ``show interfaces`` shows EVERY
target already carrying a valid MAC -> zero writes, no ``write
memory``, no reboot, zero sleeps, and the summary says so.

Lane position is unchanged: ``mac_assign`` still runs IMMEDIATELY
after ``eve_start`` (Greg 2026-12-11, PR #156's position holds).

Every failure raises :class:`ValueError` naming the box and the phase
it died in — ``set`` / ``save`` / ``reboot`` / ``verify`` — prefixed
``mac_assign <phase> phase failed for <appliance> (port N)``.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult
from . import ecv_register, eve_start
from . import orch_group
# Console machinery imported from ecv_register — helpers, never copies:
# the login ladder, the prompt landmarks, the read/pace budgets, the
# ps-port regexes and the redaction path must stay single-sourced (the
# seams tests patch are ecv_register's own: ``ssh_exec`` /
# ``open_console``).
from .ecv_register import (
    CONSOLE_PACE_S,
    CONSOLE_READ_TIMEOUT_S,
    LOGIN_PROMPT,
    READ_PROMPTS,
    _PS_NAME_RE,
    _PORT_RE,
    _UNRECOGNIZED_RE,
    _console_login,
    _console_tail,
    read_until_terminal_prompt,
)
from .eve_start import _NAME_RE
from .orch_deploy import _MAC_RE, build_deployment

STAGE = "mac_assign"
MANUAL_RECOVERY_MESSAGE = (
    "The row was left untouched. Manual recovery: confirm in the Orchestrator "
    "whether this discovered row belongs to this site instance (it may belong "
    "to another site or a previous instance); then deny or remove that "
    "discovered row in the Orchestrator, and rerun the build."
)

#: The pool source: ``show interfaces``'s ``eth0..eth3`` blocks'
#: ``HW address:`` lines, read IN ORDER (bare-box ec01 live:
#: ``52:01:00:01:16:00..03`` = the availMACs pool).
POOL_IFS: tuple[str, ...] = ("eth0", "eth1", "eth2", "eth3")
TARGET_SLOTS = {"mgmt0": 0, "lan0": 1, "wan0": 2, "wan1": 3}

#: [Live calibration 2026-12-11] ``reboot noconfirm`` is an INTERNAL
#: reboot: the qemu process and therefore the console port stay up, and
#: the box answers ``login:`` again in ~60-120 s.  Poll the SAME port
#: within this budget; expiry fails LOUDLY naming the box and the phase.
REBOOT_WAIT_BUDGET_S = 300.0
REBOOT_WAIT_INTERVAL_S = 10.0
PRE_WRITE_DISCOVERY_ATTEMPTS = 2
PRE_WRITE_DISCOVERY_INTERVAL_S = 1.0

#: A newly started EC-V can report running in EVE for several minutes
#: before its console reaches getty.  This boot budget is separate from
#: the deliberate 20 s cap on individual command replies.
BOOT_WAIT_BUDGET_S = 600.0
BOOT_POLL_READ_TIMEOUT_S = 5.0

#: The reboot banner ECOS prints when ``reboot noconfirm`` is accepted
#: (live: ``Rebooting - This may take some time...`` then ``System
#: shutdown initiated -- logging off.``) — read once, then the port is
#: waited on for ``login:``.
REBOOT_BANNER: tuple[str, ...] = ("Rebooting", "logging off")

#: [LIVE — run 4ab5556e, 2026-12-12] the read budget for ONE
#: ``show interfaces`` dump.  The live output is ~37 KB at ~400 B/s,
#: i.e. ~90-100 s to stream (measured: a full capture needed a ~100 s
#: window on a fresh ec02), and the TARGET blocks (mgmt0/lan0/wan0/
#: wan1) sit 16-20 KB into it — past the 20 s
#: ``CONSOLE_READ_TIMEOUT_S`` this stage inherits from
#: ``ecv_register`` for its SHORT replies (config answers, the reboot
#: banner).  Under that 20 s window the parse never saw the targets,
#: defaulted all four to Unassigned and refused on the pool
#: (``mac_assign set phase failed ... mgmt0=<no eth0 HW address>``).
#: 180 s is only a SAFETY CAP: :func:`_read_show` reads in chunks
#: with ``timeout=remaining`` of this budget and returns the moment a
#: real ``Interface <name> state`` header appears (that chunk ends at
#: the output's own final prompt — ``silverpeak-xxxxxx #`` matches
#: READ_PROMPTS' `` #``), so a complete dump never waits here.
SHOW_INTERFACES_READ_TIMEOUT_S = 180.0

#: [LIVE ground truth — fresh ec02 capture 2026-12-11] ``show
#: interfaces`` names every block ``Interface <name> state`` — capital
#: ``I`` at COLUMN ZERO, trailing `` state`` — with every field
#: INDENTED under it, e.g. ``   HW address:         52:01:00:02:16:00``.
#: The parser was originally calibrated against an IMAGINED header
#: (``eth0`` / ``Interface: eth0`` at line start), which parsed ZERO
#: blocks on the live box.
#: ``MULTILINE`` lets :func:`_read_show` ``search()`` the header
#: ANYWHERE in a whole captured chunk (``match``/line-walking in
#: :func:`_parse_show_interfaces` is unaffected: it matches one line
#: at a time, where ``^``/``$`` still mean start/end of that line).
_BLOCK_RE = re.compile(r"^Interface\s+(\S+)\s+state\s*$", re.MULTILINE)

#: One indented ``HW address:`` field line inside a block — the value
#: is the interface's current MAC (``52:01:00:02:16:00``) or the
#: literal ``Unassigned`` (fresh-box targets) / ``N/A`` (loopback).
_HW_ADDR_RE = re.compile(r"^\s*HW\s+address\s*:\s*(\S+)", re.IGNORECASE)
_IDENTITY_PROMPT_RE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9_.-]*)\s*[#>]\s*$", re.MULTILINE)
_LOGIN_BANNER_RE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9_.-]*)\s+login:", re.IGNORECASE)


def _console_identity(host: str, port: int, appliance: Appliance) -> str:
    """Bounded, read-only prompt probe; an unobservable console is benign."""
    session = None
    text = ""
    deadline = time.monotonic() + BOOT_WAIT_BUDGET_S
    first = True
    try:
        session = ecv_register.open_console(host, port)
        session.send_line("")
        while first or time.monotonic() < deadline:
            first = False
            remaining = max(0.0, deadline - time.monotonic())
            try:
                chunk = session.read_until_any(
                    [*READ_PROMPTS, LOGIN_PROMPT],
                    min(BOOT_POLL_READ_TIMEOUT_S, remaining))
            except TimeoutError:
                continue
            text += chunk
            login_matches = list(_LOGIN_BANNER_RE.finditer(text))
            if login_matches:
                return login_matches[-1].group(1)
            matches = list(_IDENTITY_PROMPT_RE.finditer(text))
            if matches:
                return matches[-1].group(1)
            if LOGIN_PROMPT in chunk or not chunk:
                return ""
    except Exception:
        return ""
    finally:
        _close(session)
    return ""


# ------------------------------------------------------------- parsing
def _parse_show_interfaces(text: str, names: tuple[str, ...]
                           ) -> dict[str, str]:
    """``{interface: HW address}`` from one live ``show interfaces`` dump.

    Walks the dump linearly: a line matching the LIVE block header
    (``Interface <name> state``) opens that block, and the block's
    first indented ``HW address:`` line closes it with the value.  Only
    ``names`` is recorded (the pool ``eth0..eth3`` plus the targets)
    and only the FIRST reading of a name is kept; a name the dump never
    mentions is simply absent — the caller reads that as Unassigned.
    """
    lines = text.splitlines()
    found: dict[str, str] = {}
    current: str | None = None
    for line in lines:
        header = _BLOCK_RE.match(line)
        if header:
            current = header.group(1)
            continue
        if current is None or current in found or current not in names:
            continue
        value = _HW_ADDR_RE.match(line)
        if value:
            found[current] = value.group(1)
    return found


def _targets(ctx: BuildContext, appliance: Appliance) -> list[str]:
    """``mgmt0`` plus the deployment's own distinct ifNames (ORO1:
    lan0, wan0, wan1) — the SAME target set the orch-proxy beat used."""
    targets = ["mgmt0"]
    for mif in (build_deployment(ctx, appliance) or {}).get("modeIfs", []):
        name = str(mif.get("ifName") or "")
        if name and name not in targets:
            targets.append(name)
    return targets


def _cold_targets(ctx: BuildContext, appliance: Appliance) -> list[str]:
    from ..http import scrub

    try:
        deployment = build_deployment(ctx, appliance)
    except Exception as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("mac_assign "):
            raise
        raise ValueError(
            f"mac_assign set phase failed for {appliance}: {scrub(exc)}"
        ) from exc
    targets = ["mgmt0"]
    for mif in (deployment or {}).get("modeIfs", []):
        name = str(mif.get("ifName") or "")
        if name not in TARGET_SLOTS:
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: unsupported "
                f"deployment interface {name!r}")
        if name in targets:
            continue
        targets.append(name)
    if len(targets) > 4:
        raise ValueError(f"mac_assign set phase failed for {appliance}: "
                         "more than four interface targets")
    return targets


def _endpoint_host(host: str) -> str:
    if ":" not in host:
        try:  # inet_aton accepts short, octal and hex numeric IPv4 forms
            return socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            pass
    try:
        address = ipaddress.ip_address(host)
        if (isinstance(address, ipaddress.IPv6Address)
                and address.ipv4_mapped is not None):
            return str(address.ipv4_mapped)
        return str(address)
    except ValueError:
        return host.rstrip(".").casefold()


def _cold_console_endpoint(ctx: BuildContext, appliance: Appliance
                           ) -> tuple[str, int, str, str]:
    """Match the local lab identity against the current EVE node map."""
    from ..eve_xml import parse_lab
    from ..http import scrub

    try:
        plan = ctx.identity_plan()
        if not plan.get("available"):
            raise ValueError("source lab identity plan is unavailable")
        source = list(parse_lab(ctx.source_lab).iter("node"))
        rows = [row for row in plan.get("nodes", [])
                if _NAME_RE[appliance].search(str(row.get("new_name") or ""))]
        if not rows and ctx.is_standalone:
            source_ecs = [node for node in source
                          if (node.get("template") or "").lower() == "silveredge"]
            if len(source_ecs) != 1:
                raise ValueError("source EC identity is missing or ambiguous")
            rows = [row for row in plan.get("nodes", [])
                    if row.get("id") == source_ecs[0].get("id")]
        if len(rows) != 1:
            raise ValueError("planned node identity is missing or ambiguous")
        row = rows[0]
        node_id = eve_start.validate_node_id(row.get("id"))
        name = row.get("new_name")
        source_nodes = [node for node in source if node.get("id") == str(node_id)]
        if len(source_nodes) != 1 or not name:
            raise ValueError("planned node identity is unresolved")
        template = source_nodes[0].get("template")
        if not template or template.lower() != "silveredge":
            raise ValueError("planned node template is unresolved or invalid")
        node_map = eve_start.live_lab_node_map(ctx)
        matches = []
        for key, node in node_map.items():
            if not isinstance(node, dict):
                raise ValueError("invalid live node map")
            live_id = node.get("id")
            live_name = node.get("name")
            if str(live_id) == str(node_id) or live_name == name or str(key) == str(node_id):
                if (str(key) != str(node_id) or str(live_id) != str(node_id)
                        or live_name != name or node.get("template") != template):
                    raise ValueError("live node identity conflicts with plan")
                matches.append(node)
        if len(matches) != 1:
            raise ValueError("live node identity is missing or ambiguous")
        url = urlsplit(matches[0].get("url") or "")
        if (url.scheme != "telnet" or not url.hostname or not url.port
                or any(char.isspace() for char in url.hostname)):
            raise ValueError("live node has no valid telnet URL host and port")
        for key, node in node_map.items():
            if str(key) == str(node_id):
                continue
            try:
                other = urlsplit(node.get("url") or "")
                shared = (
                    other.scheme == "telnet" and other.hostname
                    and not any(char.isspace() for char in other.hostname)
                    and _endpoint_host(other.hostname) == _endpoint_host(url.hostname)
                    and other.port == url.port)
            except (AttributeError, TypeError, ValueError):
                continue  # An invalid URL cannot advertise a valid endpoint.
            if shared:
                raise ValueError("live console endpoint is shared by another node")
        return (url.hostname, url.port, str(name),
                str(row.get("new_uuid") or ""))
    except Exception as exc:
        raise ValueError(f"mac_assign identity phase failed for {appliance}: "
                         f"{scrub(exc)}") from exc


def _listener_argv_matches(argv: list[str], port: int, name: str,
                           uuid: str, executable: str) -> bool:
    def pair(flag: str, value: str) -> bool:
        return any(argv[i] == flag and argv[i + 1] == value
                   for i in range(len(argv) - 1))

    if not argv or not pair("-uuid", uuid):
        return False
    executable = executable.removesuffix(" (deleted)")
    return (
        (executable == "/opt/unetlab/wrappers/qemu_wrapper"
         and argv[0] == "/opt/unetlab/wrappers/qemu_wrapper"
         and pair("-t", name) and pair("-C", str(port)))
        or (executable.rsplit("/", 1)[-1] == "qemu-system-x86_64"
            and argv[0].rsplit("/", 1)[-1] == "qemu-system-x86_64"
            and pair("-name", name)))


def _destination_addresses(host: str) -> set[
        ipaddress.IPv4Address | ipaddress.IPv6Address]:
    literal = host.strip("[]")
    try:
        return {ipaddress.ip_address(literal)}
    except ValueError:
        try:
            return {ipaddress.IPv4Address(socket.inet_aton(literal))}
        except OSError:
            pass
    addresses = set()
    for family, _type, _proto, _canonname, sockaddr in socket.getaddrinfo(
            literal, None, type=socket.SOCK_STREAM):
        if family == socket.AF_INET:
            addresses.add(ipaddress.IPv4Address(sockaddr[0]))
        elif family == socket.AF_INET6:
            addresses.add(ipaddress.IPv6Address(sockaddr[0].split("%", 1)[0]))
    return addresses


def _listener_endpoint_matches(family: str, endpoint: str, port: int,
                               destinations: set[
                                   ipaddress.IPv4Address | ipaddress.IPv6Address],
                               v6only: str
                               ) -> bool:
    address, sep, listener_port = endpoint.rpartition(":")
    address = address.removeprefix("[").removesuffix("]")
    if not sep or listener_port != str(port):
        return False
    if family == "4":
        if not any(item.version == 4 for item in destinations):
            return False
        if address in ("*", "0.0.0.0"):
            return True
    elif family == "6":
        if address in ("*", "::"):
            return any(item.version == 6 or
                       (item.version == 4 and v6only == "v6only:0")
                       for item in destinations)
        if not any(item.version == 6 for item in destinations):
            return False
    else:
        return False
    try:
        local = ipaddress.ip_address(address)
    except ValueError:
        return False
    return local.version == int(family) and local in destinations


def _verify_cold_listener(ledger: Any, _adopt: Any, appliance: Appliance,
                          host: str, port: int, name: str, uuid: str) -> None:
    """Refuse unless a process LISTENing on ``port`` carries the planned
    node executable, name + uuid as exact argv elements, and a
    destination-family-compatible bind (one SSH command, no retry)."""
    from ..http import ConfigMissingError, scrub

    def refuse(reason: str) -> ValueError:
        return ValueError(f"mac_assign listener phase failed for {appliance} "
                          f"(port {port}): {reason}")

    if not uuid or not name:
        raise refuse("planned node uuid is unavailable")
    from . import eve_lab
    try:
        ssh_host, _, _ = eve_lab._ssh_env()
    except ConfigMissingError as exc:
        raise refuse(f"EVE SSH configuration unavailable: {scrub(exc)}") from exc
    if _endpoint_host(host) != _endpoint_host(ssh_host.strip("[]")):
        raise refuse("console URL host does not match the EVE SSH host")
    try:
        destinations = _destination_addresses(host)
    except OSError as exc:
        raise refuse(f"console URL host address lookup failed: {scrub(exc)}") from exc
    if not destinations:
        raise refuse("console URL host has no resolved IP addresses")
    command = (
        "set -f; for family in 4 6; do "
        f"if [ \"$family\" = 4 ]; then lines=$(ss -H -ltnp4e "
        f"'sport = :{int(port)}') || exit $?; "
        f"else lines=$(ss -H -ltnp6e 'sport = :{int(port)}') || exit $?; fi; "
        "printf '%s\\n' \"$lines\" | "
        "while read -r state recv send local peer process; do "
        "v6only=-; for field in $process; do "
        "case \"$field\" in v6only:*) "
        "if [ \"$v6only\" = - ]; then v6only=$field; "
        "else v6only=invalid; fi;; esac; done; "
        "for p in $(printf '%s\\n' \"$process\" | "
        "grep -o 'pid=[0-9]*' | cut -d= -f2); do "
        "printf '%s %s %s %s ' \"$family\" \"$local\" \"$p\" \"$v6only\"; "
        "readlink -n \"/proc/$p/exe\" 2>/dev/null | "
        "od -An -v -tx1 | tr -d ' \\n'; printf ' '; "
        "od -An -v -tx1 \"/proc/$p/cmdline\" 2>/dev/null | "
        "tr -d ' \\n'; echo; done; done; done")
    before = len(ledger.records)
    seq = ledger.begin(STAGE, "eve", "ssh-exec", command)
    _adopt(before)
    try:
        status, out, err = ecv_register.ssh_exec(command)
    except Exception as exc:
        ledger.finish(seq, status="ssh-error", ok=False, error=scrub(exc))
        raise refuse(f"listener ssh check failed: {scrub(exc)}") from exc
    ok = status == 0
    ledger.finish(seq, status=f"exit {status}", ok=ok,
                  error=None if ok else scrub(err or out)[:300])
    if not ok:
        raise refuse(f"listener ssh check failed (exit {status})")
    listeners = 0
    covered: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for line in str(out).splitlines():
        fields = line.split()
        if len(fields) != 6:
            continue
        family, endpoint, pid, v6only, executable_hex, cmdline_hex = fields
        if not pid.isdigit():
            continue
        listeners += 1
        reachable = {address for address in destinations
                     if _listener_endpoint_matches(family, endpoint, port,
                                                   {address}, v6only)}
        if not reachable:
            continue
        try:
            executable = bytes.fromhex(executable_hex).decode(
                "utf-8", errors="replace")
            raw = bytes.fromhex(cmdline_hex)
        except ValueError:
            continue
        if not raw.endswith(b"\0"):
            continue  # truncated cmdline cannot prove ownership
        argv = raw[:-1].decode("utf-8", errors="replace").split("\0")
        if _listener_argv_matches(argv, port, name, uuid, executable):
            covered.update(reachable)
    if not listeners:
        raise refuse("no process is listening on the console port")
    if covered != destinations:
        raise refuse("listeners do not verify the planned node name and uuid "
                     "for every resolved console destination")


# ------------------------------------------------------ console helpers
def _pace() -> None:
    """One paced write (spec R5: ``short, paced writes``)."""
    time.sleep(CONSOLE_PACE_S)


def _close(session: Any) -> None:
    """Best-effort console close — a teardown failure never masks the
    real error."""
    if session is None:
        return
    try:
        session.close()
    except Exception:  # pragma: no cover - best-effort
        pass


def _phase_failure(exc: BaseException, appliance: Appliance, port: int,
                   phase: str) -> ValueError:
    """A console-seam failure -> a REDACTED, phase-naming ValueError.

    The raw ``TimeoutError`` tail carries console bytes; the shared
    redaction path (:func:`ecv_register._console_tail`) blanks them
    before the message can reach a record or the summary.
    """
    tail = (_console_tail(exc)
            or f"{type(exc).__name__} (console output redacted)")
    return ValueError(
        f"mac_assign {phase} phase failed for {appliance} (port {port}): "
        f"{tail}"
    )


def _send(session: Any, line: str, appliance: Appliance, port: int,
          phase: str) -> None:
    """One console write; a transport failure is phase-named and
    redacted, never propagated raw."""
    try:
        session.send_line(line)
    except (TimeoutError, OSError) as exc:
        raise _phase_failure(exc, appliance, port, phase) from exc


def _read(session: Any, appliance: Appliance, port: int, phase: str,
          prompts: Any = READ_PROMPTS, *,
          timeout: float = CONSOLE_READ_TIMEOUT_S,
          preserve_leading: bool = False) -> str:
    """One prompt-bounded console read (operator / configure /
    privileged, or an explicit landmark list such as the reboot banner).

    ``timeout`` is the CAP, not a wait: a read returns the moment a
    landmark arrives.  Only ``show interfaces`` reads widen the normal
    command-reply budget here — :func:`_read_show` passes the REMAINING
    :data:`SHOW_INTERFACES_READ_TIMEOUT_S` budget on each loop
    iteration.  Login responses use ``_console_login``'s shared
    response budget; the reboot wait explicitly uses its longer budget.
    """
    try:
        if preserve_leading:
            return session.read_until_any(
                list(prompts), timeout, preserve_leading=True)
        return session.read_until_any(list(prompts), timeout)
    except (TimeoutError, OSError) as exc:
        raise _phase_failure(exc, appliance, port, phase) from exc


def _drain_prompt(session: Any, appliance: Appliance, port: int,
                  phase: str) -> None:
    """Consume whatever prompt a login can leave pending (stale-prompt
    drain) — nudge, then read.

    [LIVE repro — run 4ab5556e, 2026-12-12] driving the deployed code
    against a live console, ``_console_login`` returned in 0.0 s (the
    box was ALREADY at ``#``, so the ladder short-circuits without
    consuming the prompt) and the FIRST ``read_until_any`` after
    ``send_line("show interfaces")`` matched that RESIDUAL prompt
    instantly — 19 bytes, ``silverpeak-911816 #``, parsed to ``{}``
    -> the same pool refusal on any warm re-run.

    The bare-newline nudge reprints whatever the guest tty is at: on a
    fresh login it reprints the just-consumed prompt (one harmless
    extra roundtrip), on a stale-at-``#`` console it surfaces the
    leftover prompt so THIS read consumes it.

    [LIVE — runs 196a7580 / d390059d] the drain alone is NOT enough:
    its nudge MANUFACTURES a second prompt P2 while its read only
    consumes P1 (FIFO), so P2 survives and the ``show interfaces``
    read matches it instantly — a prompt-only chunk, parse ``{}``,
    the deterministic pool refusal.  :func:`_read_show`'s loop is
    what absorbs that survivor; the drain is kept because it still
    removes the FIRST stale prompt and the scripts read for it.
    """
    _send(session, "", appliance, port, phase)
    _read(session, appliance, port, phase)


def _wait_for_boot_prompt(host: str, port: int, appliance: Appliance,
                          expected_hosts: tuple[str, ...] = ()
                          ) -> tuple[Any, str]:
    """Return a console session once a login or shell prompt is visible.

    Every bounded poll starts with a bare newline because an idle getty
    prints its prompt only once.  A prompt on the first read therefore uses
    only the normal connect nudge and needs no extra polling nudges.
    """
    started = time.monotonic()
    deadline = started + BOOT_WAIT_BUDGET_S
    session = None
    last = b""
    prompts = [*READ_PROMPTS, LOGIN_PROMPT]
    while True:
        try:
            if session is None:
                session = ecv_register.open_console(host, port)
            session.send_line("")
            remaining = max(0.0, deadline - time.monotonic())
            if remaining <= 0:
                raise TimeoutError("boot budget expired")
            text = read_until_terminal_prompt(
                session, prompts, min(BOOT_POLL_READ_TIMEOUT_S, remaining),
                expected_hosts=expected_hosts, appliance=str(appliance))
            return session, text
        except (TimeoutError, OSError) as exc:
            tail = _console_tail(exc)
            if tail:
                last = tail.encode("utf-8", errors="replace")
            elapsed = time.monotonic() - started
            if time.monotonic() >= deadline:
                _close(session)
                raise ValueError(
                    f"mac_assign boot phase failed for {appliance} "
                    f"(port {port}): appliance never reached a prompt "
                    f"after {elapsed:.1f}s (last observed bytes: "
                    f"{last!r})"
                ) from exc


def _read_show(session: Any, appliance: Appliance, port: int,
               phase: str, *, expected_hosts: tuple[str, ...] = ()) -> str:
    """ONE ``show interfaces`` read as a LOOP over prompt-bounded chunks.

    [LIVE — runs 196a7580 / d390059d, the drain's off-by-one] the
    drain is NOT sufficient on its own: on a console whose login left
    prompt P1 pending, the drain's nudge makes the box print P2 and
    the drain's read matches P1 (FIFO) — **P2 survives the drain**.
    The ``show interfaces`` read that follows then matches P2
    INSTANTLY: a prompt-only chunk, parsed to ``{}`` -> the same
    deterministic pool refusal ("4 target(s) Unassigned ... but the
    eth0 eth1 eth2 eth3 HW-address pool is not positionally usable"),
    run after run.

    So a read of THIS command is a loop, not one call:

    - each iteration reads with ``timeout=remaining`` of the single
      :data:`SHOW_INTERFACES_READ_TIMEOUT_S` budget (the live stream
      is ~37 KB at ~400 B/s ≈ 90-100 s), accumulating chunks;
    - stale prompts and prompt-like text within the dump end individual
      chunks, not the command: keep reading without re-sending;
    - return only once a block header and an identity-matching trailing
      prompt have both arrived;
    - budget expiry fails LOUDLY, phase- and box-naming, in the same
      style as every other failure here.
    """
    deadline = time.monotonic() + SHOW_INTERFACES_READ_TIMEOUT_S
    raw = ""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if _BLOCK_RE.search(raw):
                raise ValueError(
                    f"mac_assign {phase} phase failed for {appliance} "
                    f"(port {port}): `show interfaces` returned incomplete "
                    f"or unconfirmed output within "
                    f"{SHOW_INTERFACES_READ_TIMEOUT_S:.0f}s "
                    "(terminal identity prompt not seen)"
                )
            raise ValueError(
                f"mac_assign {phase} phase failed for {appliance} "
                f"(port {port}): `show interfaces` never returned an "
                f"`Interface <name> state` block within "
                f"{SHOW_INTERFACES_READ_TIMEOUT_S:.0f}s (only "
                f"{len(raw)} byte(s) of prompt-only output arrived) — "
                "the read loop re-reads a stale prompt chunk instead "
                "of re-sending the command, so a console that only "
                "ever answers prompts is stuck: check the appliance "
                "console on the EVE host"
            )
        chunk = _read(session, appliance, port, phase, timeout=remaining,
                      preserve_leading=True)
        raw += chunk
        trailing = raw.rsplit("\n", 1)[-1].strip()
        if (_BLOCK_RE.search(raw)
                and ecv_register.prompt_line_matches(
                    trailing, expected_hosts, str(appliance))):
            return raw


def _wait_for_login(host: str, port: int, appliance: Appliance,
                    expected_hosts: tuple[str, ...] = ()) -> None:
    """Poll fresh console sessions until the reboot reaches ``login:``."""
    deadline = time.monotonic() + REBOOT_WAIT_BUDGET_S
    last = "login prompt not seen"
    while True:
        session = None
        try:
            session = ecv_register.open_console(host, port)
            session.send_line("")
            first = read_until_terminal_prompt(
                session, [LOGIN_PROMPT], CONSOLE_READ_TIMEOUT_S,
                expected_hosts=expected_hosts, appliance=str(appliance))
            if LOGIN_PROMPT in first:
                return
            last = "login prompt not seen"
        except Exception as exc:
            last = f"{type(exc).__name__}: {_console_tail(exc) or 'console silent'}"
        finally:
            _close(session)
        if time.monotonic() >= deadline:
            raise ValueError(
                f"mac_assign reboot phase failed for {appliance} (port {port}): "
                f"`login:` did not return within {REBOOT_WAIT_BUDGET_S:.0f}s "
                f"after `reboot noconfirm`; last failure: {last}")
        time.sleep(REBOOT_WAIT_INTERVAL_S)


# ----------------------------------------------------- the console flow
def _assign_on_console(ctx: BuildContext, appliance: Appliance,
                       host: str, port: int, ledger: Any,
                       _adopt: Any, *, cold: bool = False,
                       targets: list[str] | None = None,
                       listener_check: Callable[[], None] | None = None,
                       mutation_guard: Callable[[], None] | None = None,
                       before_mac_mutation: Callable[[dict[str, str]], None] | None = None,
                       on_mac_durable: Callable[[dict[str, str]], None] | None = None,
                       on_mac_change_confirmed: Callable[[], None] | None = None,
                       pending_mutation: bool = False
                       ) -> dict[str, Any]:
    """Ledger wrapper around :func:`_console_flow` for ONE appliance.

    One telnet record per appliance (``path`` = host:port, scrubbed),
    finished ``fast-path`` / ``macs-set`` on success and
    ``console-failed`` with the REDACTED tail on any failure.
    """
    before = len(ledger.records)
    seq = ledger.begin(STAGE, "eve", "telnet", f"{host}:{port}")
    _adopt(before)
    try:
        detail = _console_flow(ctx, appliance, host, port, cold=cold,
                               targets=targets,
                               listener_check=listener_check,
                               mutation_guard=mutation_guard,
                               before_mac_mutation=before_mac_mutation,
                               on_mac_durable=on_mac_durable,
                               on_mac_change_confirmed=on_mac_change_confirmed,
                               pending_mutation=pending_mutation)
    except Exception as exc:
        if ledger.records[seq - 1]["ok"] is None:
            error = (_console_tail(exc)
                     or f"{type(exc).__name__} (console output redacted)")
            ledger.finish(seq, status="console-failed", ok=False, error=error)
        raise
    ledger.finish(seq,
                  status="fast-path" if detail.get("skip_reason")
                  else "macs-set",
                  ok=True)
    return detail


def _console_flow(ctx: BuildContext, appliance: Appliance,
                  host: str, port: int, *, cold: bool = False,
                  targets: list[str] | None = None,
                  listener_check: Callable[[], None] | None = None,
                  mutation_guard: Callable[[], None] | None = None,
                  before_mac_mutation: Callable[[dict[str, str]], None] | None = None,
                  on_mac_durable: Callable[[dict[str, str]], None] | None = None,
                  on_mac_change_confirmed: Callable[[], None] | None = None,
                  pending_mutation: bool = False
                  ) -> dict[str, Any]:
    """The per-appliance console sequence (see the module docstring).

    Fast path: every target already carries a valid MAC -> ONE read,
    ZERO writes, no save, no reboot, no sleeps.
    """
    targets = tuple(targets if targets is not None else
                    (_cold_targets(ctx, appliance) if cold
                     else _targets(ctx, appliance)))
    phase = "set"
    session = None
    callback_failed = False
    confirmed = False

    def confirm() -> None:
        nonlocal callback_failed, confirmed
        if not confirmed and on_mac_change_confirmed is not None:
            try:
                on_mac_change_confirmed()
            except Exception:
                callback_failed = True
                raise
            confirmed = True

    hosts = ecv_register.expected_prompt_hosts(ctx, appliance)
    try:
        if cold:
            try:
                if listener_check is not None:
                    listener_check()
                session = ecv_register.open_console(host, port)
                session.send_line("")
                ready = read_until_terminal_prompt(session,
                    [*READ_PROMPTS, LOGIN_PROMPT], BOOT_WAIT_BUDGET_S,
                    expected_hosts=hosts, appliance=str(appliance))
            except (TimeoutError, OSError) as exc:
                raise _phase_failure(exc, appliance, port, "boot") from exc
        else:
            session, ready = _wait_for_boot_prompt(
                host, port, appliance, hosts)
        try:
            session, _login_evidence, _prompt_evidence = _console_login(
                host, port, appliance, ready_session=session,
                ready_prompt=ready,
                before_open=listener_check if cold else None,
                stop_on_lockout=cold, expected_hosts=hosts)
        except Exception as exc:
            if isinstance(exc, ValueError) and str(exc).startswith(
                    "mac_assign listener phase failed "):
                raise
            tail = (_console_tail(exc)
                    or f"{type(exc).__name__} (console output redacted)")
            raise ValueError(
                f"mac_assign {phase} phase failed for {appliance} "
                f"(port {port}): prompt seen but login failed ({tail})"
            ) from exc
        # a console already at ``#`` hands its RESIDUAL prompt to the
        # first read otherwise (live: 19-byte instant return).
        _drain_prompt(session, appliance, port, phase)

        # ---- ONE read: the pool AND every target's current state ----
        _send(session, "show interfaces", appliance, port, phase)
        raw = _read_show(session, appliance, port, phase, expected_hosts=hosts)
        state = _parse_show_interfaces(raw, (*POOL_IFS, *targets))
        pool = [str(state.get(eth) or "") for eth in POOL_IFS]
        current = {t: str(state.get(t) or "") for t in targets}
        missing = [t for t in targets if not _MAC_RE.match(current[t])]
        detail: dict[str, Any] = {
            "appliance": appliance,
            "hostname": ctx.hostnames[appliance],
            "console_port": port,
            "targets": list(targets),
            "pool": pool,
            "current_macs": {t: current[t] or "Unassigned" for t in targets},
            "assigned": not missing,
            "writes": [],
            "rebooted": False,
            "verified": False,
        }
        tag = ecv_register._normalized_tag(ctx.expected_tags[appliance])
        intended = ctx.mac_assignment_intended.get(tag) if pending_mutation else None
        durable = ctx.mac_assignment_durable.get(tag) if pending_mutation else None
        for label, mapping in (("intended", intended), ("durable", durable)):
            if mapping is not None and (
                    set(mapping) != set(targets)
                    or any(current[t].upper() != mapping[t].upper()
                           for t in targets if t not in missing)):
                raise ValueError(
                    f"mac_assign verify phase failed for {appliance} (port {port}): "
                    f"pending {label} MAC mapping does not match observed targets")
        if intended is not None and durable is not None and any(
                intended[t].upper() != durable[t].upper() for t in targets):
            raise ValueError(
                f"mac_assign verify phase failed for {appliance} (port {port}): "
                "pending intended and durable MAC mappings differ")
        if not missing and pending_mutation and durable is not None:
            confirm()
            detail["macs"] = dict(current)
            detail["verified"] = True
            detail["skip_reason"] = (
                "durable readback verified: zero writes, no write memory, "
                "no reboot, zero sleeps")
            return detail
        if not missing and not pending_mutation:
            # Fast path (re-run doctrine): zero writes, no save, no
            # reboot, zero sleeps.
            detail["macs"] = {t: current[t] for t in targets}
            detail["skip_reason"] = (
                "fast path: every target already carries a valid MAC "
                "(zero writes, no write memory, no reboot, zero sleeps)")
            return detail

        # ---- the FIXED positional map: targets[i] -> pool[i] --------
        # A target that already carries a valid MAC keeps its value and
        # does NOT shift the others' positions (mgmt0=eth0, lan0=eth1,
        # wan0=eth2, wan1=eth3).
        padded = pool + [""] * max(0, len(targets) - len(pool))
        plan = [(TARGET_SLOTS[t] if cold else i, t)
                for i, t in enumerate(targets) if t in set(missing)]
        unusable = [
            f"{t}="
            + (padded[i] or f"<no {POOL_IFS[i] if i < len(POOL_IFS) else 'eth'} HW address>")
            for i, t in plan if not _MAC_RE.match(padded[i])
        ]
        if unusable:
            raise ValueError(
                f"mac_assign set phase failed for {appliance} "
                f"(port {port}): {len(missing)} target(s) Unassigned "
                f"({', '.join(missing)}) but the {' '.join(POOL_IFS)} "
                "HW-address pool is not positionally usable at "
                + "; ".join(unusable)
                + " — the stage never guesses a MAC"
            )
        detail["writes"] = [{"ifname": t, "mac": padded[i]}
                            for i, t in plan]
        written = {w["ifname"]: w["mac"] for w in detail["writes"]}
        planned = {**{t: current[t] for t in targets if t not in missing}, **written}
        if pending_mutation and any(
                mapping is not None and any(
                    planned[t].upper() != mapping[t].upper() for t in targets)
                for mapping in (intended, durable)):
            raise ValueError(
                f"mac_assign verify phase failed for {appliance} (port {port}): "
                "pending MAC mapping does not match planned targets")
        expected = planned

        # ---- the writes at (config)# --------------------------------
        if mutation_guard is not None:
            mutation_guard()
        if detail["writes"]:
            _pace()
            _send(session, "configure terminal", appliance, port, phase)
            _read(session, appliance, port, phase)          # -> (config)#
        for index, write in enumerate(detail["writes"]):
            _pace()
            if index == 0 and before_mac_mutation is not None:
                try:
                    before_mac_mutation(planned)
                except Exception:
                    callback_failed = True
                    raise
            _send(session, f"interface {write['ifname']} mac address "
                           f"{write['mac']}", appliance, port, phase)
            reply = _read(session, appliance, port, phase)
            if _UNRECOGNIZED_RE.search(reply):
                raise ValueError(
                    f"mac_assign set phase failed for {appliance} "
                    f"(port {port}): the console rejected `interface "
                    f"{write['ifname']} mac address <mac>` ('Unrecognized "
                    "command' in the reply, redacted) — check the ECOS "
                    "interface-MAC syntax against the live recipe"
                )
            if "REBOOT required" in reply:
                # ECOS's own confirmation — recorded, never assumed.
                detail["reboot_required"] = True

        phase = "save"
        _pace()
        _send(session, "write memory", appliance, port, phase)
        reply = _read(session, appliance, port, phase)          # silent success
        if re.search(r"\b(?:error|failed|failure|unrecognized)\b", reply, re.IGNORECASE):
            raise ValueError(
                f"mac_assign save phase failed for {appliance} (port {port}): "
                "console rejected `write memory`")

        phase = "reboot"
        _pace()
        _send(session, "reboot noconfirm", appliance, port, phase)
        _read(session, appliance, port, phase, prompts=REBOOT_BANNER)
        if cold:
            _send(session, "", appliance, port, phase)
            try:
                login_ready = read_until_terminal_prompt(
                    session, [LOGIN_PROMPT], REBOOT_WAIT_BUDGET_S,
                    expected_hosts=hosts, appliance=str(appliance))
            except (TimeoutError, OSError) as exc:
                raise _phase_failure(exc, appliance, port, phase) from exc
            if listener_check is not None:
                listener_check()
        else:
            _close(session)
            session = None
            _wait_for_login(host, port, appliance, hosts)

        # ---- readback: re-login -> show interfaces -> verify --------
        # [ec01 proof] the verify NEVER re-derives the pool: once a
        # target absorbs an eth MAC its own block can carry it while the
        # eth0 block is gone from the dump. Compare against recorded writes;
        # recovery also compares values observed before the forced save.
        if cold:
            phase = "verify"
            session, _login_evidence, _prompt_evidence = _console_login(
                host, port, appliance, ready_session=session,
                ready_prompt=login_ready, before_open=listener_check,
                stop_on_lockout=True, expected_hosts=hosts)
        else:
            session, _login_evidence, _prompt_evidence = _console_login(
                host, port, appliance, expected_hosts=hosts)
            phase = "verify"
        # same stale-prompt drain as the set-phase login.
        _drain_prompt(session, appliance, port, phase)
        _send(session, "show interfaces", appliance, port, phase)
        raw = _read_show(session, appliance, port, phase, expected_hosts=hosts)
        after = _parse_show_interfaces(raw, targets)
        problems: list[str] = []
        for target in targets:
            value = str(after.get(target) or "")
            if not _MAC_RE.match(value):
                problems.append(f"{target}: {value or 'absent'}")
            elif target in expected and value.upper() != expected[target].upper():
                problems.append(
                    f"{target}: expected {expected[target]}, read back {value}")
        if problems:
            raise ValueError(
                f"mac_assign verify phase failed for {appliance} "
                f"(port {port}): after `reboot noconfirm` the "
                "`show interfaces` readback still shows "
                + "; ".join(problems)
            )
        if on_mac_durable is not None:
            on_mac_durable({t: str(after[t]) for t in targets})
        confirm()
        detail.update({
            "assigned": True,
            "rebooted": True,
            "verified": True,
            "macs": {t: str(after.get(t) or "") for t in targets},
        })
        return detail
    except Exception as exc:
        if callback_failed:
            raise
        if isinstance(exc, ValueError) and str(exc).startswith("mac_assign "):
            raise   # already phase-named (our own refusal / the wait)
        raise _phase_failure(exc, appliance, port, phase) from exc
    finally:
        _close(session)


# ------------------------------------------------------- port discovery
def _discover_ports(ctx: BuildContext, ledger: Any,
                    _adopt: Any, appliances: list[Appliance] | None = None,
                    *, required: list[Appliance] | None = None
                    ) -> dict[Appliance, int]:
    """EVE console ports from ``ps`` — the SAME mapping ecv_register
    uses (re-read every run, never cached: ports change every start).

    ``required`` narrows the loud no-wrapper refusal to the boxes that
    genuinely cannot proceed without a console (the cold ones).  An
    ENROLLED box whose node is not running only loses its optional
    identity probe; it must never fail a build whose cold peer needs the
    console.
    """
    from ..http import scrub
    targets = appliances if appliances is not None else list(ctx.appliances)
    needed = targets if required is None else required

    command = "ps -eo args | grep qemu_wrapper | grep -v grep"
    before = len(ledger.records)
    seq = ledger.begin(STAGE, "eve", "ssh-exec", command)
    _adopt(before)
    try:
        status, out, err = ecv_register.ssh_exec(command)
    except Exception as exc:
        ledger.finish(seq, status="ssh-error", ok=False, error=scrub(exc))
        raise ValueError(
            f"mac_assign set phase failed for "
            f"{', '.join(targets)}: ssh exec on the EVE host "
            f"failed: {scrub(exc)}"
        ) from exc
    ok = status == 0
    ledger.finish(seq, status=f"exit {status}", ok=ok,
                  error=None if ok else scrub(err or out)[:300])
    if not ok:
        raise ValueError(
            f"mac_assign set phase failed for "
            f"{', '.join(targets)}: ssh command failed "
            f"(exit {status}) on the EVE host: {command} :: "
            f"{scrub((err or out)[:300])}"
        )
    ports: dict[Appliance, int] = {}
    for line in out.splitlines():
        name_match = _PS_NAME_RE.search(line)
        port_match = _PORT_RE.search(line)
        if not name_match or not port_match:
            continue
        name = name_match.group(1)
        for appliance in targets:
            pattern = _NAME_RE.get(appliance)
            if (pattern is not None
                    and ports.get(appliance) is None
                    and pattern.search(name)
                    and ctx.name.lower() in name.lower()):
                ports[appliance] = int(port_match.group(1))
    for appliance in needed:
        if ports.get(appliance) is None:
            pattern = _NAME_RE.get(appliance)
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: no running "
                f"qemu_wrapper console line matches it (site "
                f"{ctx.name!r}, node name pattern "
                f"{pattern.pattern if pattern else appliance!r}) in ps — "
                "the node is not running: run eve_start first (console "
                "ports are re-read from ps every run and never cached)"
            )
    return ports


# ------------------------------------------------------ credential source
def _tree_field(row: dict[str, Any], *keys: str) -> str:
    """Read a non-empty appliance-tree field, top-level then nested."""
    info = row.get("applianceInfo")
    info = info if isinstance(info, dict) else {}
    for key in keys:
        for source in (row, info):
            value = source.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
    return ""


def _enrolled_appliances(ctx: BuildContext, tree_payload: Any
                         ) -> set[Appliance]:
    """Boxes present in the appliance tree as OURS (site-scoped).

    Delegates to ``orch_group.tree_row_is_ours``: hostname is authoritative
    and a planned nePk only counts for a row that carries no site or our
    own code — the default guess ``19.NE`` belongs to another site, and
    matching it once skipped this stage's console work entirely.
    """
    rows = orch_group._discovered_rows(tree_payload)
    return {
        appliance for appliance in ctx.appliances
        if any(orch_group.tree_row_is_ours(ctx, row, appliance)
               for row in rows)
    }


def _error_chain_text(exc: BaseException) -> str:
    """Every message in an exception's cause chain, lower-cased.

    ``_console_flow`` re-raises a login failure as a phase-named
    ``ValueError`` whose text carries only the redacted console tail — the
    credential verdict ("failed ... with the FACTORY credential") lives on
    the CAUSE.  Classifying a rejection therefore has to read the chain,
    not just the wrapper.
    """
    seen: set[int] = set()
    parts: list[str] = []
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        parts.append(str(current))
        current = current.__cause__ or current.__context__
    return " ".join(parts).lower()


def _probe_identity(host: str, port: int, appliance: Appliance,
                    ledger: Any, _adopt: Any) -> str:
    before = len(ledger.records)
    seq = ledger.begin(STAGE, "eve", "telnet", f"{host}:{port}")
    _adopt(before)
    identity = _console_identity(host, port, appliance)
    ledger.finish(seq, status="identity-probe", ok=True)
    return identity


# ------------------------------------------------------------- execute
def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Console MAC assignment for cold appliances and enrolled edge HA.

    Call order: appliance-tree enrollment read -> enrolled edge HA ps port read
    and enrolled identity probes -> live node identity check for each cold
    box -> console flow unless positive enrollment identity permits the fast
    path. Enrolled non-edge HA boxes are skipped.

    Raises :class:`~pipeline.http.HttpCallError` (typed; the env gate)
    or :class:`ValueError` (legible, phase-named refusal).  Every
    interaction is recorded through the ledger into ``io.calls``: the tree
    read, a pre-assignment discovery read for cold or enrolled edge HA boxes,
    an approved read for enrolled edge HA, one EVE ps read for enrolled edge HA,
    and each bounded identity probe / assignment session.
    """
    from ..http import CallLedger, ConfigMissingError
    from . import eve_lab

    recovery_boundary = ecv_register._saved_recovery_boundary(ctx)
    ecv_register.load_mac_assignment_evidence(ctx, recovery_boundary)
    ledger = CallLedger()

    def _adopt(before: int) -> None:
        io.calls.extend(ledger.records[before:])

    enrolled = _enrolled_appliances(
        ctx, io.call(STAGE, "orch", "GET", "/appliance"))
    cold = [appliance for appliance in ctx.appliances
            if appliance not in enrolled]
    pending_appliances = {
        appliance for appliance in ctx.appliances
        if ecv_register._normalized_tag(ctx.expected_tags[appliance])
        in ctx.mac_assignment_pending}
    if not ctx.is_edge_ha:
        if not cold and not pending_appliances:
            return {"stage": STAGE, "site": ctx.code,
                    "skipped": "not edge_ha — all appliances enrolled"}
        enrolled &= pending_appliances
    cold_targets = {appliance: _cold_targets(ctx, appliance)
                    for appliance in cold}
    discovered_rows: list[dict[str, Any]] = []
    approved_rows: list[dict[str, Any]] = []
    if cold or enrolled:
        discovered_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/discovered"))
    if enrolled:
        approved_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/approved"))
    def tagged_identities(rows: list[dict[str, Any]], appliance: Appliance,
                          tag: str) -> tuple[list[dict[str, Any]], bool]:
        candidates: dict[tuple[str, str, str],
                         list[tuple[dict[str, Any], dict[str, Any]]]] = {}
        saw_tag = False
        for row in rows:
            if orch_group._tag_of(row) != ecv_register._normalized_tag(tag):
                continue
            saw_tag = True
            if (row.get("id") is None or not str(row["id"]).strip()
                    or not ecv_register._valid_serial(ecv_register._row_serial(row))):
                continue
            identity = {
                "id": str(row["id"]).strip(),
                "serial": ecv_register._row_serial(row),
                **({"portalObjectId": str(row["portalObjectId"]).strip()}
                   if row.get("portalObjectId") is not None else {}),
            }
            key = ecv_register._row_identity(row)
            candidates.setdefault(key, []).append((row, identity))
        if len(candidates) > 1:
            raise ValueError(
                f"mac_assign ownership refusal for {appliance} tag {tag}: "
                f"ambiguous same-tag discovered rows ({len(candidates)} distinct "
                "identities; IDs and serials redacted); refusing console mutation; "
                f"{MANUAL_RECOVERY_MESSAGE}")
        if candidates:
            group = next(iter(candidates.values()))
            if all(ecv_register._corroborates_pre_assignment_row(
                    ctx, appliance, row, recovery_boundary) for row, _ in group):
                return [group[0][1]], False
        return [], saw_tag

    identities_by_appliance: dict[Appliance, list[dict[str, Any]]] = {}
    unresolved_by_appliance: dict[Appliance, bool] = {}
    for appliance in ctx.appliances:
        if appliance not in cold and appliance not in enrolled:
            continue
        tag = ctx.expected_tags[appliance]
        identities, unresolved = tagged_identities(discovered_rows, appliance, tag)
        identities_by_appliance[appliance] = identities
        unresolved_by_appliance[appliance] = unresolved
    host = ""
    port_fallback = ""
    ports: dict[Appliance, int] = {}
    try:
        if enrolled:
            host, _user, _key_path = eve_lab._ssh_env()
            ports = _discover_ports(ctx, ledger, _adopt, list(ctx.appliances),
                                    required=list(set(cold) | (enrolled & pending_appliances)))
    except (ConfigMissingError, ValueError) as exc:
        if (ctx.is_edge_ha and cold) or (enrolled & pending_appliances):
            raise
        ports = {}
        port_fallback = (f"EVE console ports unavailable ({exc}); enrolled "
                         "identity decided from registration rows alone")
    details: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        if appliance not in cold and appliance not in enrolled:
            continue
        tag = ctx.expected_tags[appliance]
        identities = identities_by_appliance[appliance]
        pending_mutation = appliance in pending_appliances

        def mutation_guard() -> None:
            if unresolved_by_appliance[appliance]:
                raise ValueError(
                    f"mac_assign ownership refusal for {appliance} tag {tag}: "
                    "same-tag discovered row ownership could not be corroborated; "
                    "row left untouched, refusing console mutation; "
                    f"{MANUAL_RECOVERY_MESSAGE}")

        def before_mac_mutation(intended: dict[str, str]) -> None:
            if not pending_mutation and identities:
                refreshed, unresolved = tagged_identities(discovered_rows, appliance, tag)
                identities[:] = refreshed
                unresolved_by_appliance[appliance] = unresolved
                mutation_guard()
            if not pending_mutation and not identities:
                for attempt in range(PRE_WRITE_DISCOVERY_ATTEMPTS):
                    if attempt:
                        time.sleep(PRE_WRITE_DISCOVERY_INTERVAL_S)
                    rows = orch_group._discovered_rows(
                        io.call(STAGE, "orch", "GET", "/appliance/discovered"))
                    refreshed, unresolved = tagged_identities(rows, appliance, tag)
                    identities.extend(refreshed)
                    unresolved_by_appliance[appliance] = unresolved
                    mutation_guard()
                    if identities:
                        break
            try:
                ecv_register.start_mac_assignment(
                    ctx, tag, identities, recovery_boundary, intended=intended)
            except (OSError, ValueError) as exc:
                raise ValueError(
                    f"mac_assign set phase failed for {appliance}: "
                    f"cannot persist pending MAC assignment: {exc}") from exc

        def on_mac_durable(macs: dict[str, str]) -> None:
            try:
                ecv_register.mark_mac_assignment_durable(ctx, tag, macs, recovery_boundary)
            except (OSError, ValueError) as exc:
                raise ValueError(
                    f"mac_assign verify phase failed for {appliance}: "
                    f"cannot persist durable MAC readback: {exc}") from exc

        def on_mac_change_confirmed() -> None:
            try:
                ecv_register.finish_mac_assignment(ctx, tag, recovery_boundary)
            except (OSError, ValueError) as exc:
                raise ValueError(
                    f"mac_assign verify phase failed for {appliance}: "
                    f"cannot confirm durable MAC assignment: {exc}") from exc

        if appliance in enrolled:
            observed = (_probe_identity(host, ports[appliance], appliance,
                                        ledger, _adopt)
                        if appliance in ports else "")
            tag_rows = [row for row in (*discovered_rows, *approved_rows)
                        if orch_group._tag_of(row) == tag.upper()]
            planned = ctx.hostnames[appliance]
            if observed:
                verified = observed.lower() == planned.lower()
                evidence = f"console hostname {observed!r}"
            elif any(orch_group.row_is_factory(row) for row in tag_rows):
                verified = False
                evidence = "registration row reports factory identity"
            elif any(orch_group.row_hostname(row).lower() == planned.lower()
                     for row in tag_rows):
                verified = True
                evidence = f"registration row hostname {planned!r}"
            else:
                verified = False
                evidence = "no positive identity evidence"
            if verified and not pending_mutation:
                details.append({
                    "appliance": appliance,
                    "hostname": planned,
                    "console_port": ports.get(appliance),
                    "targets": _targets(ctx, appliance),
                    "pool": [],
                    "current_macs": {},
                    "assigned": True,
                    "writes": [],
                    "rebooted": False,
                    "verified": True,
                    "macs": {},
                    "identity_evidence": evidence,
                    "skip_reason": (
                        "fast path — enrolled; identity verified "
                        f"({evidence}); zero console writes"),
                })
                continue
            if appliance not in ports:
                raise ValueError(
                    f"mac_assign set phase failed for {appliance}: {evidence}; "
                    "console port is unavailable, so the required bounded "
                    "factory console flow cannot run")
            try:
                detail = _assign_on_console(
                    ctx, appliance, host, ports[appliance], ledger, _adopt,
                    mutation_guard=mutation_guard,
                    before_mac_mutation=before_mac_mutation,
                    on_mac_durable=on_mac_durable,
                    on_mac_change_confirmed=on_mac_change_confirmed,
                    pending_mutation=pending_mutation)
            except Exception as exc:
                text = _error_chain_text(exc)
                if ("login incorrect" in text or "credential" in text
                        or "factory-only path" in text):
                    raise ValueError(
                        f"mac_assign set phase failed for {appliance}: "
                        f"observed identity {observed or evidence!r} versus "
                        f"planned identity {planned!r}; a joined-but-"
                        "unconfigured box needs a reset (post-join "
                        "credentials are never guessed)") from exc
                raise
            detail["identity_evidence"] = evidence
        else:
            cold_host, cold_port, cold_name, cold_uuid = _cold_console_endpoint(
                ctx, appliance)
            def listener_check() -> None:
                _verify_cold_listener(ledger, _adopt, appliance, cold_host,
                                      cold_port, cold_name, cold_uuid)

            detail = _assign_on_console(
                ctx, appliance, cold_host, cold_port, ledger, _adopt, cold=True,
                targets=cold_targets[appliance],
                listener_check=listener_check,
                mutation_guard=mutation_guard,
                before_mac_mutation=before_mac_mutation,
                on_mac_durable=on_mac_durable,
                on_mac_change_confirmed=on_mac_change_confirmed,
                pending_mutation=pending_mutation)
        if detail.get("rebooted") and detail.get("verified"):
            detail["pre_assignment_identities"] = \
                ctx.mac_assigned_identities.get(tag, [])
        details.append(detail)
    return {
        "stage": STAGE,
        "site": ctx.code,
        "console": {
            "port_discovery": (
                "enrolled edge HA: ps requires cold peers and locates enrolled ports; "
                "cold connections use the identity-matched live EVE node URL"),
            "login": ("login: -> admin -> Password: -> admin -> operator "
                      "prompt -> enable (no password) -> privileged -> "
                      "configure terminal -> (config)# (factory "
                      "admin/admin, ecv_register's landmarks)"),
            "commands": ["show interfaces (pool + target state, one read)",
                         "interface <ifname> mac address <pool-mac> "
                         "(per missing target)",
                         "write memory", "reboot noconfirm",
                         "show interfaces (verify after re-login)"],
            "reboot_wait_budget_s": REBOOT_WAIT_BUDGET_S,
            "reboot_wait_interval_s": REBOOT_WAIT_INTERVAL_S,
            "reboot_banner": list(REBOOT_BANNER),
            "phases_named_on_failure": ["set", "save", "reboot", "verify"],
            "post_join": ("GET /appliance enrollment skips non-edge_ha boxes; "
                          "edge_ha boxes have a zero-console write boundary "
                          "only after positive identity evidence"),
            "port_discovery_fallback": port_fallback,
        },
        "interface_macs": details,
    }


def build_plan(ctx: BuildContext) -> dict[str, Any]:
    """The dry-run artifact: what execute would do, and nothing more."""
    return {
        "stage": STAGE,
        "site": ctx.code,
        "deployment_type": str(ctx.manifest.get("deployment_type") or ""),
        "edge_ha": bool(ctx.is_edge_ha),
        "mode": (
            "GET /appliance enrollment gate per appliance; enrolled non-edge_ha "
            "boxes are skipped; enrolled edge_ha boxes "
            "receive a bounded read-only console identity probe plus one "
            "discovered/approved reconciliation, and only positive planned-"
            "hostname evidence permits the zero-write fast path; edge HA ps "
            "discovery requires cold peers; cold boxes use the identity-matched live "
            "EVE node URL -> factory admin/admin console login -> enable -> "
            "privileged) -> `show interfaces` (ONE read: the eth0..eth3 "
            "HW-address pool + every target's current HW address) -> "
            "[only when a target is Unassigned] `configure terminal` -> "
            "`interface <ifname> mac address <pool-mac>` per missing "
            "target -> `write memory` -> `reboot noconfirm` -> wait on the "
            "cold box's SAME console session for `login:`; enrolled recovery "
            f"polls fresh sessions ({REBOOT_WAIT_BUDGET_S:.0f}s budget) -> "
            "re-login -> `show interfaces` verify"
        ),
        "targets": (
            "mgmt0 + the deployment's own distinct ifNames (ORO1: lan0, "
            "wan0, wan1); FIXED positional map mgmt0=eth0, lan0=eth1, "
            "wan0=eth2, wan1=eth3 — a target that already carries a "
            "valid MAC keeps its value and never shifts the others"
        ),
        "console": {
            "port_discovery": (
                "edge HA: ps requires cold peers and locates enrolled ports; "
                "cold connections use the identity-matched live EVE node URL"),
            "login": ("cold boxes only: factory admin/admin -> operator "
                      "prompt -> enable (no password) -> privileged -> "
                      "configure terminal -> (config)# (ecv_register's "
                      "credentials and landmarks)"),
            "reboot_wait_budget_s": REBOOT_WAIT_BUDGET_S,
            "reboot_wait_interval_s": REBOOT_WAIT_INTERVAL_S,
            "phases_named_on_failure": ["set", "save", "reboot", "verify"],
        },
        "why": ("preconfig YAML cannot carry ECOS MAC assignments (Greg, "
                "2026-12-11); 2026-12-08 live evidence: Unassigned MACs "
                "silence HA/LAN; Greg's console recipe live-proven on "
                "ec01 the same day"),
        "never": ("never guesses a MAC or credential — every Unassigned "
                  "target needs its own positionally-mapped eth HW address; "
                  "never approves and never uses orch-proxy interface "
                  "writes (GET /appliance is enrollment detection only; "
                  "tree passwords are never used; PR #156's approval wait "
                  "remains removed)"),
    }


def _execute_summary(detail: dict[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    if detail.get("skipped"):
        return detail["skipped"]
    parts = []
    for entry in detail["interface_macs"]:
        appliance = entry["appliance"]
        if str(entry.get("skip_reason") or "").startswith(
                "fast path — enrolled"):
            parts.append(f"{appliance}: {entry['skip_reason']}")
        elif entry.get("skip_reason"):
            parts.append(f"{appliance}: fast path — all targets assigned "
                         "(zero writes)")
        else:
            parts.append(f"{appliance}: {len(entry['writes'])} set + "
                         "reboot + verified")
        if entry.get("ownership_warning"):
            parts.append(f"{appliance}: {entry['ownership_warning']}")
    return "console mac_assign: " + "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write ``mac-assign.json`` (plan, then the live console detail)."""
    plan_artifact = io.write_json("mac-assign.json", build_plan(ctx))
    if io.dry_run:
        return StageResult(
            STAGE, True, [plan_artifact],
            f"plan: ECOS interface MAC assignment for {len(ctx.appliances)} "
            f"appliance(s) ({ctx.manifest.get('deployment_type', '')})",
        )

    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io)
    except (HttpCallError, ValueError) as exc:
        # The ledger already recorded the failed attempt (or nothing
        # dispatched at all — a pre-connection gate); the error text
        # rides the summary, the plan artifact stays on disk.
        return StageResult(STAGE, False, [plan_artifact],
                           f"{type(exc).__name__}: {exc}")
    io.write_json("mac-assign.json", detail)
    return StageResult(STAGE, True, [plan_artifact], _execute_summary(detail))
