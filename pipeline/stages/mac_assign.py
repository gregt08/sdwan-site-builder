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
  ``(config)#``.  The ladder, the telnet session, the prompt landmarks
  and the redaction path are ``ecv_register``'s — IMPORTED, never
  copied (one login ladder in the repo, one ``TelnetConsole``).
- **Ports** come from argv-preserving ``/proc/<pid>/cmdline`` records
  for exact ``qemu_wrapper`` processes, re-read before each cold console
  assignment and never cached (ports change every start).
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
  initiated -- logging off.`` and the SAME port returns to ``login:``
  in ~60-120 s (INTERNAL reboot — the qemu process persists, the port
  never changes).
- **Readback**: re-login -> ``enable`` -> ``show interfaces`` -> every
  target block's ``HW address:`` must be a valid MAC (``_MAC_RE``),
  never ``Unassigned``.

**Post-join console independence (Greg: "you don't know the password once
it's joined to orch").**  Tree membership alone is not identity proof.  An
enrolled box gets a bounded read-only console identity probe and registration
row reconciliation.  Only positive planned-hostname evidence takes the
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
absent -> Unassigned -> the pool refusal.  After EACH login the flow
also nudges and reads once (:func:`_drain_prompt`) so a console
already sitting at ``#`` cannot hand the ``show interfaces`` read its
residual prompt (live repro: a 19-byte, 0.0 s instant return) — but
the drain's own nudge then manufactures a SECOND prompt that survives
the drain (runs 196a7580 / d390059d: the deterministic refusal again),
which is why the show read is a LOOP that re-reads a prompt-only
chunk until a real block header arrives.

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
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from ..ctx import Appliance, BuildContext
from ..eve_xml import parse_lab
from . import StageIO, StageResult
from . import ecv_register
from . import eve_start
from . import orch_group
# Console machinery imported from ecv_register — helpers, never copies:
# the login ladder, the prompt landmarks, the read/pace budgets, the
# redaction path must stay single-sourced (the
# seams tests patch are ecv_register's own: ``ssh_exec`` /
# ``open_console``).
from .ecv_register import (
    CONSOLE_PACE_S,
    CONSOLE_READ_TIMEOUT_S,
    LOGIN_PROMPT,
    READ_PROMPTS,
    _UNRECOGNIZED_RE,
    _console_login,
    _console_tail,
)
from .eve_start import _resolve_targets
from .orch_deploy import _MAC_RE, build_deployment

STAGE = "mac_assign"


class _LiveLabUnavailable(ValueError):
    """The EVE API could not provide live lab evidence."""


#: The pool source: ``show interfaces``'s ``eth0..eth3`` blocks'
#: ``HW address:`` lines, read IN ORDER (bare-box ec01 live:
#: ``52:01:00:01:16:00..03`` = the availMACs pool).
POOL_IFS: tuple[str, ...] = ("eth0", "eth1", "eth2", "eth3")

#: [Live calibration 2026-12-11] ``reboot noconfirm`` is an INTERNAL
#: reboot: the qemu process and therefore the console port stay up, and
#: the box answers ``login:`` again in ~60-120 s.  Poll the SAME port
#: within this budget; expiry fails LOUDLY naming the box and the phase.
REBOOT_WAIT_BUDGET_S = 300.0
REBOOT_WAIT_INTERVAL_S = 10.0

#: A newly started EC-V can report running in EVE for several minutes
#: before its console reaches getty.  Keep each probe short; this is a
#: wall-clock boot budget, separate from the deliberate 20 s cap on
#: individual command replies.
BOOT_WAIT_BUDGET_S = 600.0
BOOT_POLL_READ_TIMEOUT_S = 5.0

#: The reboot banner ECOS prints when ``reboot noconfirm`` is accepted
#: (live: ``Rebooting - This may take some time...`` then ``System
#: shutdown initiated -- logging off.``) — read once, then the port is
#: polled for ``login:``.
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
_CONSOLE_URL_RE = re.compile(
    r"telnet://(?:\[[0-9a-fA-F:.%]+\]|[^:/?#@\s]+):([0-9]{1,5})")
_WRAPPER_SCAN_COMMAND = (
    "python3 -c '"
    "import glob, sys\n"
    "separator = b\"\\x1f\"\n"
    "wrapper = b\"/opt/unetlab/wrappers/qemu_wrapper\"\n"
    "for path in glob.glob(\"/proc/[0-9]*/cmdline\"):\n"
    "    try:\n"
    "        with open(path, \"rb\") as process:\n"
    "            raw = process.read()\n"
    "    except OSError:\n"
    "        continue\n"
    "    parts = raw.split(b\"\\0\")\n"
    "    argv = parts[:-1] if parts and parts[-1] == b\"\" else parts\n"
    "    if not argv or argv[0] != wrapper:\n"
    "        continue\n"
    "    if any(separator in arg or b\"\\n\" in arg or b\"\\r\" in arg for arg in argv):\n"
    "        sys.stderr.write(\"invalid qemu_wrapper argv framing\\n\")\n"
    "        sys.exit(1)\n"
    "    pid = path.split(\"/\")[-2].encode()\n"
    "    sys.stdout.buffer.write(separator.join([pid, *argv]) + b\"\\n\")"
    "'"
)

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


def _target_candidates(ctx: BuildContext, appliance: Appliance) -> list[str]:
    """Return all required interfaces in their stable positional order."""
    names: list[str] = []
    for mif in (build_deployment(ctx, appliance) or {}).get("modeIfs", []):
        name = str(mif.get("ifName") or "")
        if name not in names:
            names.append(name)

    fixed = {"lan0": 1, "wan0": 2, "wan1": 3}
    names.sort(key=lambda name: fixed.get(name, len(fixed) + 1))
    return ["mgmt0", *names]


def _target_slots(names: list[str]) -> dict[str, int]:
    """Map named interfaces to their fixed ECOS physical MAC slots."""
    slots = {"mgmt0": 0}
    fixed = {"lan0": 1, "wan0": 2, "wan1": 3}
    unsupported = sorted(set(names) - set(fixed) - {"mgmt0"})
    if unsupported:
        raise ValueError(
            f"unsupported interface name(s) [{', '.join(unsupported)}]; "
            "supported set is {lan0, wan0, wan1}"
        )
    slots.update({name: fixed[name] for name in names if name in fixed})
    return slots


def _target_pool_slots(ctx: BuildContext,
                       targets: list[str]) -> dict[str, int]:
    """Return each target's physical eth slot without compacting gaps."""
    return _target_slots(targets)


def _targets(ctx: BuildContext, appliance: Appliance) -> list[str]:
    """Targets mapped positionally onto the four physical eth slots."""
    targets = _target_candidates(ctx, appliance)
    unsupported = sorted(set(targets[1:]) - {"lan0", "wan0", "wan1"})
    if unsupported:
        raise ValueError(
            f"mac_assign set phase failed for {appliance}: site "
            f"{ctx.name!r} has unsupported interface name(s) "
            f"[{', '.join(name or '<empty>' for name in unsupported)}]; "
            "supported set is "
            "{lan0, wan0, wan1}"
        )
    if len(targets) > len(POOL_IFS):
        requested = ", ".join(targets)
        raise ValueError(
            f"mac_assign set phase failed for {appliance}: site "
            f"{ctx.name!r} requires interfaces [{requested}] "
            f"({len(targets)} targets), but the four-slot "
            "HW-address pool (eth0..eth3) "
            "supports at most four targets including mgmt0; reduce the "
            "deployment's named interfaces to fit eth0..eth3"
        )
    return targets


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
          timeout: float = CONSOLE_READ_TIMEOUT_S) -> str:
    """One prompt-bounded console read (operator / configure /
    privileged, or an explicit landmark list such as the reboot banner).

    ``timeout`` is the CAP, not a wait: a read returns the moment a
    landmark arrives, and only the ``show interfaces`` reads widen it —
    :func:`_read_show` passes the REMAINING
    :data:`SHOW_INTERFACES_READ_TIMEOUT_S` budget on each loop
    iteration.  Every other reply here is short and keeps the shared
    20 s budget.
    """
    try:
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
                          validate_connect: Callable[[], None]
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
        if session is None:
            validate_connect()
        try:
            if session is None:
                session = ecv_register.open_console(host, port)
            session.send_line("")
            remaining = max(0.0, deadline - time.monotonic())
            if remaining <= 0:
                raise TimeoutError("boot budget expired")
            text = session.read_until_any(
                prompts, min(BOOT_POLL_READ_TIMEOUT_S, remaining))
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
               phase: str) -> str:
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
    - a chunk with NO block header is stale (a prompt) — loop and read
      again from the same stream, no re-send: the box has already
      printed the command's output after the stray prompt;
    - return as soon as :data:`_BLOCK_RE` hits anywhere in the
      accumulated text: a real block header means this chunk IS the
      output, and it ends at the output's own final prompt, so it is
      complete;
    - budget expiry fails LOUDLY, phase- and box-naming, in the same
      style as every other failure here.
    """
    deadline = time.monotonic() + SHOW_INTERFACES_READ_TIMEOUT_S
    raw = ""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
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
        chunk = _read(session, appliance, port, phase, timeout=remaining)
        raw += chunk
        if _BLOCK_RE.search(raw):
            return raw


def _wait_for_login(host: str, port: int, appliance: Appliance,
                    validate_connect: Callable[[], None]) -> None:
    """Poll the SAME console port for ``login:`` after ``reboot noconfirm``.

    An EC reboot is internal (qemu and its console port persist), so
    the port is re-opened every :data:`REBOOT_WAIT_INTERVAL_S` until the
    box is back at ``login:`` — normally ~60-120 s.  Budget expiry
    raises a ValueError NAMING the box and the ``reboot`` phase.
    """
    deadline = time.monotonic() + REBOOT_WAIT_BUDGET_S
    last = "never connected"
    while True:
        session = None
        found = False
        validate_connect()
        try:
            session = ecv_register.open_console(host, port)
            # an idle getty prints its prompt ONCE — a bare newline
            # reprints whatever the guest tty is at.
            session.send_line("")
            first = session.read_until_any([LOGIN_PROMPT],
                                           CONSOLE_READ_TIMEOUT_S)
            found = LOGIN_PROMPT in first
        except Exception as exc:
            # silence / refused / reset mid-shutdown: retry until the
            # budget; the tail is redacted the same way login does.
            last = (f"{type(exc).__name__}: "
                    + (_console_tail(exc) or "console silent"))
        finally:
            _close(session)
        if found:
            return
        if time.monotonic() >= deadline:
            raise ValueError(
                f"mac_assign reboot phase failed for {appliance} "
                f"(port {port}): the console never came back to "
                f"`{LOGIN_PROMPT}` within {REBOOT_WAIT_BUDGET_S:.0f}s of "
                f"`reboot noconfirm` (last: {last}) — the reboot is "
                "INTERNAL (the qemu process and the console port stay "
                "up), so a box that never answers is stuck mid-shutdown: "
                "check qemu on the EVE host"
            )
        time.sleep(REBOOT_WAIT_INTERVAL_S)


# ----------------------------------------------------- the console flow
def _assign_on_console(ctx: BuildContext, appliance: Appliance,
                       host: str, port: int, ledger: Any,
                       _adopt: Any) -> dict[str, Any]:
    """Ledger wrapper around :func:`_console_flow` for ONE appliance.

    One telnet record per appliance (``path`` = host:port, scrubbed),
    finished ``fast-path`` / ``macs-set`` on success and
    ``console-failed`` with the REDACTED tail on any failure.
    """
    before = len(ledger.records)
    seq = ledger.begin(STAGE, "eve", "telnet", f"{host}:{port}")
    _adopt(before)
    def validate_connect() -> None:
        current = _revalidate_assignment_port(ctx, appliance, ledger, _adopt)
        if current != port:
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: expected "
                f"console port {port} changed to {current}; refusing to "
                "open a console")

    try:
        detail = _console_flow(ctx, appliance, host, port, validate_connect)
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
                  host: str, port: int,
                  validate_connect: Callable[[], None]) -> dict[str, Any]:
    """The per-appliance console sequence (see the module docstring).

    Fast path: every target already carries a valid MAC -> ONE read,
    ZERO writes, no save, no reboot, no sleeps.
    """
    targets = tuple(_targets(ctx, appliance))
    phase = "set"
    session = None
    try:
        session, ready = _wait_for_boot_prompt(
            host, port, appliance, validate_connect)
        try:
            session, _login_evidence, _prompt_evidence = _console_login(
                host, port, appliance, ready_session=session,
                ready_prompt=ready, validate_connect=validate_connect)
        except Exception as exc:
            if isinstance(exc, ValueError) and str(exc).startswith("mac_assign "):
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
        raw = _read_show(session, appliance, port, phase)
        state = _parse_show_interfaces(raw, (*POOL_IFS, *targets))
        pool = [str(state.get(eth) or "") for eth in POOL_IFS]
        current = {t: str(state.get(t) or "") for t in targets}
        missing = [t for t in targets if not _MAC_RE.match(current[t])]
        detail: dict[str, Any] = {
            "appliance": appliance,
            "hostname": ctx.hostnames[appliance],
            "console_port": port,
            "targets": list(targets),
            "pool_slots": list(POOL_IFS),
            "pool": pool,
            "current_macs": {t: current[t] or "Unassigned" for t in targets},
            "assigned": not missing,
            "writes": [],
            "rebooted": False,
            "verified": False,
        }
        if not missing:
            # Fast path (re-run doctrine): zero writes, no save, no
            # reboot, zero sleeps.
            detail["macs"] = {t: current[t] for t in targets}
            detail["skip_reason"] = (
                "fast path: every target already carries a valid MAC "
                "(zero writes, no write memory, no reboot, zero sleeps)")
            return detail

        # A valid existing MAC keeps its value and does not shift any
        # other target away from its physical slot.
        padded = pool + [""] * max(0, len(targets) - len(pool))
        target_slots = _target_pool_slots(ctx, targets)
        plan = [(target_slots[t], t) for t in targets if t in set(missing)]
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

        # ---- the writes at (config)# --------------------------------
        _pace()
        _send(session, "configure terminal", appliance, port, phase)
        _read(session, appliance, port, phase)          # -> (config)#
        for write in detail["writes"]:
            _pace()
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
        _read(session, appliance, port, phase)          # silent success

        phase = "reboot"
        _pace()
        _send(session, "reboot noconfirm", appliance, port, phase)
        _read(session, appliance, port, phase, prompts=REBOOT_BANNER)
        _close(session)
        session = None
        _wait_for_login(host, port, appliance, validate_connect)

        # ---- readback: re-login -> show interfaces -> verify --------
        # [ec01 proof] the verify NEVER re-derives the pool: once a
        # target absorbs an eth MAC its own block can carry it while the
        # eth0 block is gone from the dump.  The comparison is against
        # ``written`` — the SET phase's RECORDED map, carried across the
        # reboot in this flow.  A pre-set target (never written) must
        # still read a valid MAC, never ``Unassigned``.
        session, _login_evidence, _prompt_evidence = _console_login(
            host, port, appliance, validate_connect=validate_connect)
        phase = "verify"
        # same stale-prompt drain as the set-phase login.
        _drain_prompt(session, appliance, port, phase)
        _send(session, "show interfaces", appliance, port, phase)
        raw = _read_show(session, appliance, port, phase)
        after = _parse_show_interfaces(raw, targets)
        problems: list[str] = []
        for target in targets:
            value = str(after.get(target) or "")
            if not _MAC_RE.match(value):
                problems.append(f"{target}: {value or 'absent'}")
            elif target in written and value.upper() != written[target].upper():
                problems.append(
                    f"{target}: expected {written[target]}, read back {value}")
        if problems:
            raise ValueError(
                f"mac_assign verify phase failed for {appliance} "
                f"(port {port}): after `reboot noconfirm` the "
                "`show interfaces` readback still shows "
                + "; ".join(problems)
            )
        detail.update({
            "assigned": True,
            "rebooted": True,
            "verified": True,
            "macs": {t: str(after.get(t) or "") for t in targets},
        })
        return detail
    except Exception as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("mac_assign "):
            raise   # already phase-named (our own refusal / the wait)
        raise _phase_failure(exc, appliance, port, phase) from exc
    finally:
        _close(session)


# ------------------------------------------------------- port discovery
def _resolve_planned_lab_nodes(
        ctx: BuildContext, appliances: list[Appliance]
        ) -> dict[Appliance, dict[str, str]]:
    """Resolve each role's planned transformed lab identity."""
    plan = ctx.identity_plan()
    entries = plan.get("nodes") if plan.get("available") else None
    if not isinstance(entries, list):
        raise ValueError(
            f"mac_assign set phase failed for {', '.join(appliances)}: "
            f"cannot resolve exact node names from site {ctx.code}.unl "
            "(the site lab identity plan is unavailable)"
        )

    source_nodes = list(parse_lab(ctx.source_lab).iter("node"))
    templates: dict[str, str] = {}
    for node in source_nodes:
        node_id = node.get("id")
        if not node_id or node_id in templates:
            raise ValueError(
                f"mac_assign set phase failed for {', '.join(appliances)}: "
                f"site {ctx.code}.unl has missing or duplicate node IDs; "
                "refusing to guess a console"
            )
        templates[node_id] = node.get("template") or ""
    node_map = {
        str(index): {
            "name": entry.get("new_name"),
            "template": templates.get(str(entry.get("id") or ""), ""),
            "entry": entry,
        }
        for index, entry in enumerate(entries) if isinstance(entry, dict)
    }
    resolved: dict[Appliance, dict[str, str]] = {}
    for appliance in appliances:
        try:
            entry = _resolve_targets(node_map, [appliance])[appliance]["entry"]
        except ValueError as exc:
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: cannot "
                f"resolve exactly one node name/UUID from site "
                f"{ctx.code}.unl ({exc}); refusing to guess a console"
            ) from exc
        name = str(entry.get("new_name") or "")
        node_uuid = str(entry.get("new_uuid") or "")
        node_id = str(entry.get("id") or "")
        template = templates.get(node_id, "")
        if not name or not node_uuid or not node_id or not template:
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: exact node "
                f"{name or '<unnamed>'!r} in site {ctx.code}.unl has an "
                "incomplete planned identity or UUID; refusing to guess a console"
            )
        resolved[appliance] = {
            "id": node_id, "name": name, "template": template,
            "uuid": node_uuid,
        }
    return resolved


def _resolve_lab_node_names(
        ctx: BuildContext, appliances: list[Appliance]
        ) -> dict[Appliance, tuple[str, str]]:
    return {role: (node["name"], node["uuid"])
            for role, node in _resolve_planned_lab_nodes(ctx, appliances).items()}


def _normalized_host(host: str) -> str:
    host = host.strip().removeprefix("[").removesuffix("]").rstrip(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.casefold()


def _live_console_port(url: Any, expected_host: str) -> int:
    match = _CONSOLE_URL_RE.fullmatch(url) if isinstance(url, str) else None
    if match:
        try:
            host = urlsplit(url).hostname
            normalized = _normalized_host(host) if host else ""
            if not normalized or normalized != _normalized_host(expected_host):
                match = None
        except ValueError:
            match = None
    port = int(match.group(1)) if match else 0
    return port if 1 <= port <= 65535 else 0


def _verify_live_lab_nodes(ctx: BuildContext, appliances: list[Appliance]
                           ) -> dict[Appliance, int]:
    """Bind all planned console targets to the current EVE lab roster."""
    from ..http import ConfigMissingError, HttpCallError, HttpError
    from . import eve_lab

    planned = _resolve_planned_lab_nodes(ctx, appliances)
    try:
        node_map = eve_start.live_lab_node_map(ctx)
    except (HttpCallError, OSError) as exc:
        reason = type(exc).__name__
        if isinstance(exc, ConfigMissingError):
            reason += f": missing {', '.join(exc.missing)}"
        elif isinstance(exc, HttpError):
            reason += f": HTTP {exc.status}"
        raise _LiveLabUnavailable(
            f"mac_assign set phase failed: live lab {ctx.code}.unl is "
            f"unavailable ({reason}); planned identities "
            f"{planned!r}; refusing to open a console"
        ) from exc
    except ValueError as exc:
        raise ValueError(
            f"mac_assign set phase failed: invalid live lab response for "
            f"{ctx.code}.unl; planned identities {planned!r}; "
            "refusing to open a console"
        ) from exc
    if not isinstance(node_map, dict) or not all(
            isinstance(node, dict) for node in node_map.values()):
        raise ValueError(
            f"mac_assign set phase failed: invalid live lab node map; "
            f"planned identities {planned!r}; refusing to open a console")
    host, _user, _key_path = eve_lab._ssh_env()
    ports: dict[Appliance, int] = {}
    target_nodes: set[int] = set()
    for role in appliances:
        expected = {key: planned[role][key] for key in ("id", "name", "template")}
        try:
            node = _resolve_targets(node_map, [role])[role]
        except ValueError as exc:
            live = [{key: node.get(key) for key in ("id", "name", "template")}
                    for node in node_map.values()]
            raise ValueError(
                f"mac_assign set phase failed for {role}: cannot resolve live "
                f"lab identity ({exc}); live identities {live!r} versus "
                f"planned identity {expected!r}; refusing to open a console"
            ) from exc
        live_identity = {key: str(node.get(key) or "")
                         for key in ("id", "name", "template")}
        if live_identity != expected:
            raise ValueError(
                f"mac_assign set phase failed for {role}: live identity "
                f"{live_identity!r} versus planned identity {expected!r}; "
                "refusing to open a console"
            )
        target_nodes.add(id(node))
        port = _live_console_port(node.get("url"), host)
        if not port:
            raise ValueError(
                f"mac_assign set phase failed for {role}: live node "
                f"{expected['name']!r} has a missing or invalid console URL; "
                "refusing to open a console"
            )
        ports[role] = port
    for node in node_map.values():
        if id(node) in target_nodes:
            continue
        url = node.get("url")
        if url is None or url == "":
            continue
        port = _live_console_port(url, host)
        if not port:
            raise ValueError(
                f"mac_assign set phase failed: live node "
                f"{node.get('name')!r} has an invalid console URL; "
                "refusing to open a console")
        for role, target_port in ports.items():
            if port == target_port:
                raise ValueError(
                    f"mac_assign set phase failed for {role}: live EVE "
                    f"console port {port} is also claimed by roster node "
                    f"{node.get('name')!r}; refusing to open a shared console")
    return ports


def _wrapper_claims(record: str) -> list[tuple[str, str, str, int]]:
    fields = record.split("\x1f")
    if (len(fields) < 3 or not re.fullmatch(r"[0-9]+", fields[0])
            or fields[1] != "/opt/unetlab/wrappers/qemu_wrapper"):
        return []
    options: dict[str, list[str]] = {"-t": [], "-uuid": [], "-C": []}
    tokens = fields[2:]
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token not in ("-t", "-uuid", "-C"):
            index += 1
            continue
        if index + 1 >= len(tokens) or tokens[index + 1].startswith("-"):
            options[token].append("")
            index += 1
        else:
            options[token].append(tokens[index + 1])
            index += 2
    identified = (len(options["-t"]) == 1 and bool(options["-t"][0])
                  and len(options["-uuid"]) <= 1
                  and (not options["-uuid"] or bool(options["-uuid"][0]))
                  and len(options["-C"]) == 1)
    name = options["-t"][0].casefold() if identified else ""
    node_uuid = (options["-uuid"][0].casefold()
                 if identified and options["-uuid"] else "")
    return [
        (fields[0], name, node_uuid, int(value))
        for value in options["-C"]
        if re.fullmatch(r"[0-9]{1,5}", value) and 1 <= int(value) <= 65535
    ]


def _discover_ports(ctx: BuildContext, ledger: Any,
                    _adopt: Any, appliances: list[Appliance] | None = None,
                    *, live_ports: dict[Appliance, int],
                    required: list[Appliance] | None = None
                    ) -> dict[Appliance, int]:
    """EVE console ports from argv-preserving process records.

    ``required`` narrows the loud no-wrapper refusal to the boxes that
    genuinely cannot proceed without a console (the cold ones).  An
    ENROLLED box whose node is not running only loses its optional
    identity probe; it must never fail a build whose cold peer needs the
    console.
    """
    from ..http import scrub
    targets = appliances if appliances is not None else list(ctx.appliances)
    needed = targets if required is None else required

    owners_by_port: dict[int, Appliance] = {}
    for appliance in targets:
        port = live_ports[appliance]
        other = owners_by_port.get(port)
        if other is not None:
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: live EVE "
                f"console port {port} is claimed by targets {other} and "
                f"{appliance}; refusing to open a shared console"
            )
        owners_by_port[port] = appliance

    command = _WRAPPER_SCAN_COMMAND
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
    node_identities = _resolve_lab_node_names(ctx, targets)
    matching_ports: dict[Appliance, set[int]] = {
        appliance: set() for appliance in targets
    }
    port_claims: dict[int, set[tuple[str, str, str]]] = {}
    by_identity = {
        (name.casefold(), node_uuid.casefold()): appliance
        for appliance, (name, node_uuid) in node_identities.items()
    }
    for record in out.split("\n"):
        for pid, name, node_uuid, port in _wrapper_claims(record):
            identity = (name, node_uuid)
            port_claims.setdefault(port, set()).add((pid, name, node_uuid))
            appliance = by_identity.get(identity)
            if appliance is not None:
                matching_ports[appliance].add(port)

    ports: dict[Appliance, int] = {}
    for appliance, found in matching_ports.items():
        if len(found) == 1:
            ports[appliance] = next(iter(found))
        elif len(found) > 1:
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: exact "
                f"EVE node {node_identities[appliance][0]!r} "
                f"(UUID {node_identities[appliance][1]}) has multiple running "
                f"qemu_wrapper console ports {sorted(found)} in ps — "
                "refusing to guess which console to use"
            )
    for appliance, port in ports.items():
        if port != live_ports[appliance]:
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: live "
                f"advertised console port {live_ports[appliance]} differs "
                f"from ps discovered port {port}; refusing to open a console"
            )
    for appliance in targets:
        port = live_ports[appliance]
        expected_identity = tuple(
            value.casefold() for value in node_identities[appliance])
        claims = port_claims.get(port, set())
        if (len({pid for pid, _name, _uuid in claims}) > 1
                or any((name, node_uuid) != expected_identity
                       for _pid, name, node_uuid in claims)):
            claimed = ", ".join(
                f"{name!r} (UUID {node_uuid}, PID {pid})" if name else
                f"unidentified (PID {pid})"
                for pid, name, node_uuid in sorted(claims)
            )
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: EVE console "
                f"port {port} for exact node "
                f"{node_identities[appliance][0]!r} is also claimed by "
                f"qemu_wrapper process claim(s) {claimed}; refusing "
                "to open an ambiguous console"
            )
    for appliance in needed:
        if ports.get(appliance) is None:
            raise ValueError(
                f"mac_assign set phase failed for {appliance}: no running "
                f"qemu_wrapper console line matches exact EVE node "
                f"{node_identities[appliance][0]!r} with UUID "
                f"{node_identities[appliance][1]!r} (site {ctx.name!r}) "
                "in ps — "
                "the node is not running: run eve_start first (console "
                "ports are re-read from ps every run and never cached)"
            )
    return ports


def _revalidate_assignment_port(ctx: BuildContext, appliance: Appliance,
                                ledger: Any, _adopt: Any) -> int:
    """Refresh the live identity and console endpoint before console use."""
    targets = list(ctx.appliances)
    live_ports = _verify_live_lab_nodes(ctx, targets)
    ports = _discover_ports(ctx, ledger, _adopt, targets,
                            live_ports=live_ports, required=[appliance])
    return ports[appliance]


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
    """Console MAC assignment for every appliance.

    Call order: appliance-tree enrollment read -> ps port read -> freshly
    revalidated identity probes for enrolled boxes -> console flow unless
    positive identity evidence permits the zero-write enrolled fast path.

    Raises :class:`~pipeline.http.HttpCallError` (typed; the env gate)
    or :class:`ValueError` (legible, phase-named refusal).  Every
    interaction is recorded through the ledger into ``io.calls``: the tree
    read, two registration reads when any box is enrolled, EVE ps reads,
    and each bounded identity probe / assignment console session.
    """
    from ..http import CallLedger
    from . import eve_lab

    # Refuse unsupported interface shapes before the enrollment request,
    # EVE ps read, or any console connection.
    for appliance in ctx.appliances:
        _targets(ctx, appliance)

    ledger = CallLedger()

    def _adopt(before: int) -> None:
        io.calls.extend(ledger.records[before:])

    enrolled = _enrolled_appliances(
        ctx, io.call(STAGE, "orch", "GET", "/appliance"))
    cold = [appliance for appliance in ctx.appliances
            if appliance not in enrolled]
    discovered_rows: list[dict[str, Any]] = []
    approved_rows: list[dict[str, Any]] = []
    if enrolled:
        discovered_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/discovered"))
        approved_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/approved"))
    host = ""
    port_fallback = ""
    ports: dict[Appliance, int] = {}
    try:
        live_ports = _verify_live_lab_nodes(ctx, list(ctx.appliances))
    except _LiveLabUnavailable as exc:
        if cold:
            raise
        port_fallback = (f"EVE console ports unavailable ({exc}); enrolled "
                         "identity decided from registration rows alone")
    else:
        host, _user, _key_path = eve_lab._ssh_env()
        ports = _discover_ports(ctx, ledger, _adopt, list(ctx.appliances),
                                live_ports=live_ports, required=cold)
    details: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        if appliance in enrolled:
            observed = ""
            if appliance in ports:
                ports[appliance] = _revalidate_assignment_port(
                    ctx, appliance, ledger, _adopt)
                observed = _probe_identity(host, ports[appliance], appliance,
                                           ledger, _adopt)
            tag = ctx.expected_tags[appliance]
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
            if verified:
                details.append({
                    "appliance": appliance,
                    "hostname": planned,
                    "console_port": ports.get(appliance),
                    "targets": _targets(ctx, appliance),
                    "pool_slots": list(POOL_IFS),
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
                assignment_port = _revalidate_assignment_port(
                    ctx, appliance, ledger, _adopt)
                detail = _assign_on_console(
                    ctx, appliance, host, assignment_port, ledger, _adopt)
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
            if detail.get("rebooted") and detail.get("verified"):
                ctx.mac_assigned_tags.add(tag)
            details.append(detail)
        else:
            assignment_port = _revalidate_assignment_port(
                ctx, appliance, ledger, _adopt)
            detail = _assign_on_console(
                ctx, appliance, host, assignment_port, ledger, _adopt)
            if detail.get("rebooted") and detail.get("verified"):
                # The box is now booting with its FINAL MACs and will register
                # under a new serial: remember it so ecv_register retires the
                # pre-assignment discovery row instead of approving a serial
                # the box no longer has (Greg 2026-12-12).
                ctx.mac_assigned_tags.add(ctx.expected_tags[appliance])
            details.append(detail)
    return {
        "stage": STAGE,
        "site": ctx.code,
        "target_slot_policy": {
            "pool_interfaces": list(POOL_IFS),
            "max_targets": len(POOL_IFS),
            "targets_by_appliance": {
                appliance: _target_candidates(ctx, appliance)
                for appliance in ctx.appliances
            },
        },
        "console": {
            "port_discovery": (
                "/proc/<pid>/cmdline argv records for exact qemu_wrapper "
                "processes; revalidated before each cold assignment"),
            "login": ("login: -> admin -> Password: -> admin -> operator "
                      "prompt -> enable (no password) -> privileged -> "
                      "configure terminal -> (config)# (factory "
                      "admin/admin, ecv_register's own ladder)"),
            "commands": ["show interfaces (pool + target state, one read)",
                         "interface <ifname> mac address <pool-mac> "
                         "(per missing target)",
                         "write memory", "reboot noconfirm",
                         "show interfaces (verify after re-login)"],
            "target_slots": {
                "interfaces": list(POOL_IFS),
                "max_targets": len(POOL_IFS),
            },
            "reboot_wait_budget_s": REBOOT_WAIT_BUDGET_S,
            "reboot_wait_interval_s": REBOOT_WAIT_INTERVAL_S,
            "reboot_banner": list(REBOOT_BANNER),
            "phases_named_on_failure": ["set", "save", "reboot", "verify"],
            "post_join": ("GET /appliance enrollment is a hard zero-console "
                          "write boundary only after positive identity evidence"),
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
            "GET /appliance enrollment gate per appliance; enrolled boxes "
            "receive a bounded read-only console identity probe plus one "
            "discovered/approved reconciliation, and only positive planned-"
            "hostname evidence permits the zero-write fast path; otherwise "
            "EVE ps "
            "port discovery -> factory admin/admin console login -> enable -> "
            "privileged) -> `show interfaces` (ONE read: the eth0..eth3 "
            "HW-address pool + every target's current HW address) -> "
            "[only when a target is Unassigned] `configure terminal` -> "
            "`interface <ifname> mac address <pool-mac>` per missing "
            "target -> `write memory` -> `reboot noconfirm` -> poll the "
            f"SAME console port for `login:` ({REBOOT_WAIT_BUDGET_S:.0f}s "
            "budget) -> re-login -> `show interfaces` verify"
        ),
        "targets": (
            "mgmt0 + the deployment's required distinct ifNames in stable "
            "slot order; maximum four targets total, including mgmt0. "
            "FIXED positional map mgmt0=eth0, lan0=eth1, wan0=eth2, "
            "wan1=eth3 — a target that already carries a valid MAC keeps "
            "its value and never shifts the others. Over-limit manifests "
            "fail before console access and name the requested interfaces."
        ),
        "target_slot_policy": {
            "pool_interfaces": list(POOL_IFS),
            "max_targets": len(POOL_IFS),
            "targets_by_appliance": {
                appliance: _target_candidates(ctx, appliance)
                for appliance in ctx.appliances
            },
        },
        "console": {
            "port_discovery": (
                "/proc/<pid>/cmdline argv records for exact qemu_wrapper "
                "processes; revalidated before each cold assignment"),
            "login": ("cold boxes only: factory admin/admin -> operator "
                      "prompt -> enable (no password) -> privileged -> "
                      "configure terminal -> (config)# (ecv_register's "
                      "ladder, imported — never duplicated)"),
            "reboot_wait_budget_s": REBOOT_WAIT_BUDGET_S,
            "reboot_wait_interval_s": REBOOT_WAIT_INTERVAL_S,
            "phases_named_on_failure": ["set", "save", "reboot", "verify"],
            "target_slots": {
                "interfaces": list(POOL_IFS),
                "max_targets": len(POOL_IFS),
            },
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
    return "console mac_assign: " + "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write ``mac-assign.json`` (plan, then the live console detail)."""
    plan_artifact = io.write_json("mac-assign.json", build_plan(ctx))
    if io.dry_run:
        return StageResult(
            STAGE, True, [plan_artifact],
            f"plan: ECOS interface MAC assignment for {len(ctx.appliances)} "
            f"appliance(s) ({ctx.deployment_type})",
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
