"""Stage — ``vex_console_apply``: fully automated vEX bring-up + Mist join.

Greg's directive (2026-12-09): "The virtual EX joining to mist should be
automated not manual. Nothing should be manual."  ORO1's first fully-green
run (888273e9) still adopted the vEX by hand over the telnet console; this
stage drives that console from the pipeline.

Position: after ``console_plan`` (which STAGES the runbook) and before
``verify`` (whose ``mist-vex-connected`` check reads the inventory this
stage converges) — preconfig_ztp lane ONLY (``LANE_ZTP_ONLY_STAGES``), so
the proven wizard/golden run is untouched.

Three paths, chosen from the live Mist inventory (identity = MAC/model/
site, NEVER the hostname pre-rename — a VJUNOS row is the box):

1. **fast path (the re-run case):** a VJUNOS row already assigned to this
   site AND named ``{Site}-vEX`` AND ``connected`` -> ZERO writes (two
   GETs).  ORO1's adopted vEX lands here.
2. **converge:** a VJUNOS row for this site that is unnamed and/or
   unconnected -> ``PUT`` rename (TOP-LEVEL ``/sites/{site_id}/devices/
   00000000-0000-0000-1000-<mac12>``; the org-scoped form 404s, PR #99)
   then poll until it is named AND connected (``connected`` dips false for
   one redial cycle then returns true).  A row already assigned here is
   never re-assigned; a row assigned to ANOTHER site is never stolen.
3. **claim / cold adopt:** read the committed Mist ID on the exact EVE
   console. Only bootstrap a blank switch. Match the device-specific ID
   against the organization's VJUNOS inventory, including on retries.
   Inventory order, recency and the EVE interface MAC prove no ownership.

Secrets (hard rules, same as ``mist_site`` / ``ecv_register``):

* the blob is a per-generation secret — its lines live in locals and the
  telnet stream ONLY: never written to an artifact, never logged, never
  put in a ledger record (the ledger stores method + path, never bodies);
* console output that may echo a secret line is redacted BEFORE it can
  reach a summary or an error (:func:`_redact`);
* the ``delete system phone-home`` line the blob carries syntax-errors on
  vJunos-switch (no such statement) — it is a no-op and is SKIPPED.

Seams (module-level, monkeypatched by the test suite; the root conftest
socket fence stays untouched):

* :func:`ssh_exec` — the read-only ``ps`` console-port discovery
  (delegates to ``eve_start.ssh_exec``; ports change every boot, so they
  are re-read every run and never cached);
* :func:`open_console` — the telnet session (the IAC-aware in-repo
  :class:`pipeline.telnet_console.TelnetConsole`), full interface
  ``send_line`` / ``send_text`` / ``read_until`` / ``read_until_any`` /
  ``close``.

Dry run (zero calls, byte-identical across runs): writes
``vex-adopt-plan.json`` only.  Execute writes the same plan plus
``vex-adopt-execute.json`` after the live work.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..ctx import BuildContext
from . import StageIO, StageResult
from .console_plan import is_long_line
from .eve_start import _PORT_RE
from .mist_site import (
    PURGE_COMMANDS,
    _find_site,
    _inventory_rows,
    _mac12,
    _org_path,
    _site_rows,
)

STAGE = "vex_console_apply"

#: Mist inventory rows for the virtual EX (``model`` value, live-verified).
VEX_MODEL = "vJUNOS"
#: Device id pattern for the top-level device PUT (PR #99: the org-scoped
#: form 404s) — ``00000000-0000-0000-1000-<mac12>``.
DEVICE_ID_PREFIX = "00000000-0000-0000-1000-"


def _out_dir(io: Any) -> Path:
    """Return the artifact directory, including for narrow test doubles."""
    return Path(getattr(io, "out_dir", "."))


def _generation_evidence(ctx: BuildContext, io: Any) -> dict[str, Any]:
    from . import eve_lab

    return eve_lab.vex_node_evidence(ctx, _out_dir(io))


def _read_adoption_proof(ctx: BuildContext, io: Any,
                         generation: dict[str, Any], *, site_id: str,
                         mac: str) -> dict[str, Any] | None:
    """Return a valid site proof, or ``None`` so the console can re-prove it."""
    from .eve_lab import adoption_proof_path

    path = adoption_proof_path(ctx, _out_dir(io))
    try:
        proof = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if proof.get("trunk_neighbours") != generation["trunk_neighbours"]:
        return None
    expected = {
        "site_id": site_id,
        "mist_device_id": mac,
        "node_id": generation["node_id"],
        "node_uuid": generation["node_uuid"],
        "node_firstmac": generation["node_firstmac"],
    }
    conflicts = {name: {"expected": value, "observed": proof.get(name)}
                 for name, value in expected.items()
                 if str(proof.get(name) or "").casefold()
                 != str(value).casefold()}
    if conflicts:
        return None
    return proof


def _write_adoption_proof(ctx: BuildContext, io: Any,
                          generation: dict[str, Any], *, site_id: str,
                          mac: str) -> dict[str, Any]:
    """Record the exact EVE generation and Mist identity just converged."""
    from .eve_lab import adoption_proof_path

    proof = {
        "site": ctx.code,
        "site_id": site_id,
        "mist_device_id": mac,
        "node_id": generation["node_id"],
        "node_uuid": generation["node_uuid"],
        "node_firstmac": generation["node_firstmac"],
        "trunk_neighbours": generation["trunk_neighbours"],
        "lab_source": generation["source"],
        "lab_observed_at": generation["observed_at"],
        "proved_at": datetime.now(timezone.utc).isoformat(),
    }
    path = adoption_proof_path(ctx, _out_dir(io))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    return proof


def _reprove_from_console(ctx: BuildContext, io: Any,
                          generation: dict[str, Any], *, site_id: str,
                          mac: str) -> dict[str, Any]:
    """Read committed identity and recreate a missing/stale site proof."""
    from . import eve_lab

    try:
        host, _user, _key = eve_lab._ssh_env()
        observed = _drive_console(
            ctx, host, _discover_port(ctx), None).get("device_id")
    except Exception as exc:
        raise ValueError(
            "adoption-proof evidence refused: vEX console unreadable "
            f"({type(exc).__name__}: {_redact(str(exc))[:160]}); zero writes"
        ) from None
    if not observed or observed.casefold() != mac.casefold():
        raise ValueError(
            "adoption-proof evidence refused: console device-id differs; "
            f"expected {mac}, observed {observed or '<missing>'}; zero writes"
        )
    return _write_adoption_proof(
        ctx, io, generation, site_id=site_id, mac=mac)

# ----------------------------------------------------------- console model
#: Live constants (ORO1 vEX, 2026-12-09): telnet on the EVE host, the
#: ``root`` lab login, prompt landmarks ``root@<site>-vEX>`` / ``#``.
CONSOLE_USER = "root"
CONSOLE_PASSWORD = "root"
LOGIN_PROMPT = "login:"
PASSWORD_PROMPT = "Password:"
#: [Live 2026-12-12, cold ALP1] bounded console-open retries: a freshly
#: started vEX accepts the telnet connection while its tty is still silent
#: or mid-boot, and open:cli then starves for the whole read budget.
CONSOLE_OPEN_ATTEMPTS = 3
CONSOLE_OPEN_RETRY_S = 20.0

PROMPT_SHELL = ">"
PROMPT_CONF = "#"
CONSOLE_READ_TIMEOUT_S = 90.0

#: [Live 2026-12-13, TST2/TST3] the vJunos tty has THREE contexts and only
#: one of them accepts ``set``/``commit``::
#:
#:     root@:~ #          the FreeBSD SHELL  (set = bash builtin, silent no-op)
#:     root@<host> >      operational mode
#:     root@<host>#       configuration mode
#:
#: Matching the character ``#`` conflates the first with the third, so a
#: stage that "waited for #" happily pasted a whole preconfig into bash,
#: reported ``commit ok``, and left the box unconfigured — the site built,
#: the EC-Vs registered, and the vEX never phoned home.  Mode is decided
#: from the LAST prompt line only, and the shell is recognised by ``:~``.
MODE_SHELL = "shell"
MODE_OPERATIONAL = "operational"
MODE_CONFIG = "config"
MODE_PROMPT_TIMEOUT_S = 120.0


def prompt_mode(text: str) -> str | None:
    """The tty context named by the LAST prompt line in *text*, if any.

    Four shapes, because a vJunos with NO hostname drops the host part::

        root@:~ #        shell (hostname unset)
        root@host:~ #    shell
        root>            operational, hostname unset   <-- live TST3 prompt
        root#            configuration, hostname unset
        root@host>       operational
        root@host#       configuration

    The shell is the only context whose prompt carries ``:~``.
    """
    last = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("root@") or stripped.startswith("root>") \
                or stripped.startswith("root#"):
            last = stripped
    if not last:
        return None
    if ":~" in last:
        return MODE_SHELL
    if last.endswith("#"):
        return MODE_CONFIG
    if last.endswith(">"):
        return MODE_OPERATIONAL
    return None


def _enter_mode(session: Any, want: str, *, host: str, port: Any,
                step: str) -> str:
    """Drive the tty into *want*, one documented transition at a time.

    shell -> operational (``cli``) -> configuration (``configure``); the
    reverse for ``exit``.  Each hop is re-read from the prompt TAIL, so a
    transition that silently failed is not mistaken for success.
    """
    deadline = time.monotonic() + MODE_PROMPT_TIMEOUT_S
    seen = ""
    nudges = 0
    # a prompt is printed ONCE: the login read already consumed it, so ask
    # the tty for a fresh one before deciding what mode it is in.
    session.send_line("")
    time.sleep(SETTLE_SHORT_S)
    while time.monotonic() < deadline:
        seen += session.drain(1.0)
        mode = prompt_mode(seen)
        if mode == want:
            return seen
        if mode is None:
            # a silent tty gets ONE re-nudge, never a stream of bare CRs
            if nudges == 0:
                session.send_line("")
                time.sleep(SETTLE_SHORT_S)
            nudges += 1
            if nudges > 3:
                break
            continue
        if mode == MODE_SHELL and want != MODE_SHELL:
            # `cli` bridges shell -> operational; harmless if already there
            session.send_line("cli")
            time.sleep(SETTLE_SHORT_S)
            nudges += 1
        elif want == MODE_SHELL and mode in (MODE_CONFIG, MODE_OPERATIONAL):
            session.send_line("exit")
            time.sleep(SETTLE_SHORT_S)
        elif mode == MODE_OPERATIONAL and want == MODE_CONFIG:
            session.send_line("configure")
            time.sleep(SETTLE_SHORT_S)
        if nudges > 4:
            break
    raise ValueError(
        f"console at {host}:{port} never reached {want} mode during "
        f"{step} (last prompt seen: {prompt_mode(seen)!r}; tail: "
        f"{_redact(seen[-160:])!r})"
    )

#: [Live 2026-12-10, runs 5f7bbcbe/558f420b] login-phase reads must ride
#: the getty's own windows: a corpse tty can sit in "Login attempt timed
#: out after 120 seconds" before it resets to a fresh prompt.
LOGIN_READ_TIMEOUT_S = 180.0
LOGIN_ATTEMPTS = 2

#: Burst typing (live-calibrated): the encrypted-password / ssh-rsa /
#: outbound-ssh secret lines are LONG — 12 chars per 0.5 s, then a settle
#: before anything else is sent (the vJunos parser corrupts the command
#: that immediately follows a long key).
#:
#: [Live 2026-12-13, TST3] the ceiling was 80 and a 74-char READ-BACK line
#: came back mangled ("| display set" echoed as "| displayset" with
#: backspaces, then "syntax error"), so the parser's real limit is lower
#: than the old constant assumed.  56 keeps every pragma-carrying line
#: inside the burst path; nothing about correctness depends on typing fast.
BURST_CHARS = 12
BURST_DELAY_S = 0.5
LONG_LINE_CHARS = 56
SETTLE_SHORT_S = 2.0
SETTLE_LONG_S = 4.0
SETTLE_COMMIT_S = 8.0

#: Inventory polls (``connected`` flips within ~2 min / one redial cycle;
#: a cold phone-home after commit can take longer).
POLL_INTERVAL_S = 15.0
POLL_BUDGET_S = 300.0
COLD_ROW_POLL_BUDGET_S = 600.0

#: The qemu_wrapper ps line (``-t <node name> … -C <port>``), re-read
#: every run — console ports change on every boot (pitfalls #3).
_PS_NAME_RE = re.compile(r"-t\s+(\S+)")

#: A blob line the vJunos-switch parser rejects (skipped, never sent).
PHONE_HOME_MARK = "phone-home"

#: Reply markers that mean a console line was rejected.  Purge deletes are
#: tolerated as no-ops on a clean box (their replies are never inspected);
#: blob set-lines and commits ARE gated on this.
_REJECT_RE = re.compile(
    r"syntax error|error:|\binvalid\b|unknown (?:command|statement)",
    re.IGNORECASE,
)
#: [Live 2026-12-10, run 5ffaedd8] a BLANK vEX runs Junos
#: auto-image-upgrade: fxp0's DHCP client loop (the lab's shared-bridge
#: DHCP answers with no file-server info) spams the console mid-paste
#: with reject-LOOKING words ("Invalid config", "OFFER REJECTED") that
#: are log noise, not console replies.  The spam dies at commit (the
#: silence delete below), so the paste must survive it.
_AUTOIMAGE_NOISE_RE = re.compile(
    r"Auto Image Upgrade|autoinstallation|DHCP (?:OFFER|REQUEST|ACK|NAK"
    r"|DISCOVER|SOLICIT)|OFFER REJECT|No File Server Information",
    re.IGNORECASE,
)


def _gate_reply(reply: str) -> str:
    """Strip auto-image-upgrade console noise before reject-gating."""
    return "\n".join(
        line for line in reply.splitlines()
        if not _AUTOIMAGE_NOISE_RE.search(line)
    )
#: A line whose TEXT carries credential material — dropped from any
#: captured console string before it can reach a record or a summary.
_SECRET_LINE_RE = re.compile(
    r"password|secret|ssh-rsa|ssh-ecdsa|device-id", re.IGNORECASE
)
#: Any long token-shaped run (key material, hashes) inside a kept line.
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")


# ------------------------------------------------------------- plan (pure)
def _plan(ctx: BuildContext) -> dict[str, Any]:
    """The dry-run adopt plan — context-derived, zero network."""
    return {
        "site": ctx.code,
        "target": ctx.vex_hostname,
        "lane": "preconfig_ztp only (wizard lane keeps its golden run)",
        "identity": ("VJUNOS inventory row matched by MAC/model/site — "
                     "never by hostname before the rename"),
        "fast_path": {
            "when": ("a VJUNOS row is assigned to this site, named "
                     f"{ctx.vex_hostname} (casefold) and connected"),
            "writes": 0,
            "calls": ["GET /orgs/{org}/sites", "GET /orgs/{org}/inventory"],
        },
        "converge": {
            "when": "a VJUNOS row for this site is unnamed and/or unconnected",
            "writes": [
                f"PUT /sites/<SITE_ID>/devices/{DEVICE_ID_PREFIX}<mac12> "
                '({"name": <vex_hostname>})  — TOP-LEVEL path; the org-scoped '
                "form 404s (PR #99)",
            ],
            "poll": {"interval_s": POLL_INTERVAL_S,
                     "budget_s": POLL_BUDGET_S,
                     "wait_for": "name == vex_hostname AND connected"},
            "never": "re-purge or re-adopt an already-connected vEX; steal a "
                     "row assigned to another site",
        },
        "cold_path": {
            "when": "no site switch and no committed Mist identity on the exact console",
            "blob": {
                "method": "GET",
                "path": f"/orgs/{ctx.mist_org_id}/ocdevices/outbound_ssh_cmd",
                "response_shape": {"cmd": "<set/delete lines>"},
                "per_generation": True,
                "secret": "lines live in locals + the telnet stream ONLY — "
                          "never an artifact, never a log line, never a "
                          "ledger body (the ledger records path only)",
                "skip_lines": [f"… {PHONE_HOME_MARK} … (syntax-errors on "
                               "vJunos-switch; no-op)"],
            },
            "console": {
                "host": "EVE_HOST (eve_lab._ssh_env)",
                "port": "ps -eo args | grep qemu_wrapper -> -t {name}-vEX "
                        "-C <port> (re-read every run, never cached)",
                "sequence": [
                    "login root/root (tolerates an already-authenticated "
                    "console)",
                    "configure",
                    f"purge first: {'; '.join(PURGE_COMMANDS)} (per-line "
                    "rejections tolerated as no-ops on a clean box)",
                    "apply the fresh blob lines (long lines burst-typed: "
                    f"{BURST_CHARS} chars / {BURST_DELAY_S}s)",
                    "commit check", "commit",
                ],
            },
            "then": ("poll GET /orgs/{org}/inventory for the console-matched "
                     "VJUNOS row -> assign -> rename -> poll connected"),
        },
        "env_required": ["MIST_TOKEN", "MIST_ORG_ID", "EVE_HOST",
                         "EVE_SSH_USER", "EVE_SSH_KEY"],
    }


# --------------------------------------------------------- execute seams
def ssh_exec(command: str, *, timeout: float = 90.0) -> tuple[int, str, str]:
    """One ssh command on the EVE host — the live seam (tests monkeypatch).

    Delegates to :func:`eve_start.ssh_exec`, so exactly one ssh
    implementation exists in the repo.
    """
    from . import eve_start

    return eve_start.ssh_exec(command, timeout=timeout)


def open_console(host: str, port: int, *, connect_timeout: float = 10.0):
    """Open the vEX telnet console — the live seam (tests monkeypatch).

    Default implementation is the IAC-aware in-repo client
    (:class:`pipeline.telnet_console.TelnetConsole`).
    """
    from ..telnet_console import TelnetConsole

    return TelnetConsole(host, int(port), connect_timeout=connect_timeout)


# ------------------------------------------------------------- redaction
def _redact(text: Any) -> str:
    """Console/error text with every credential-bearing line removed.

    Two layers (the ``ecv_register`` echo-suppression rule, adapted):
    a line mentioning password/secret/key/device-id material is DROPPED
    outright, and any long token-shaped run left in a kept line is blanked.
    Never raises — a redaction failure must never swallow the original
    failure path.
    """
    try:
        kept: list[str] = []
        for raw_line in str(text).splitlines():
            if not raw_line.strip():
                continue
            if _SECRET_LINE_RE.search(raw_line):
                continue
            kept.append(_LONG_TOKEN_RE.sub("<REDACTED>", raw_line))
        return "\n".join(kept)
    except Exception:  # pragma: no cover - defensive
        return "<console output redacted>"


def _console_failure(exc: BaseException, *, host: str, port: Any,
                     step: str = "") -> ValueError:
    """A console ``TimeoutError``/``OSError`` -> a redacted :class:`ValueError`.

    ``TelnetConsole.read_until``'s TimeoutError embeds the raw console tail;
    at blob-apply time that tail can carry an echoed secret line, so it is
    redacted HERE — before it can reach a summary, a ledger error field or
    ``report.json`` — and re-raised as the ValueError ``run()`` maps to a
    failed StageResult.

    [Live 2026-12-10, runs 5f7bbcbe/558f420b] the ``step`` label is
    mandatory at every read call site: a bare "TimeoutError" names
    nothing, and three live failures could only be diagnosed by manual
    console replay.  The step is metadata — no console content.
    """
    tail = _redact(exc) or f"{type(exc).__name__} (console output redacted)"
    step_part = f" [step: {step}] " if step else " "
    return ValueError(
        f"console interaction with the vEX at {host}:{port} failed:"
        f"{step_part}{tail} "
        "— the console tail is redacted before it can reach any record"
    )


# ----------------------------------------------------------- pure helpers
def _is_vex_row(row: dict[str, Any]) -> bool:
    return str(row.get("model") or "").strip().casefold() == VEX_MODEL.casefold()


def _row_name(row: dict[str, Any]) -> str:
    return str(row.get("name") or "").strip()


def _named_for(row: dict[str, Any], ctx: BuildContext) -> bool:
    """The row already carries THIS site's vEX hostname (casefold)."""
    return _row_name(row).casefold() == ctx.vex_hostname.strip().casefold()


def _connected(row: dict[str, Any]) -> bool:
    value = row.get("connected")
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "1"}
    return bool(value)


def _require_mac(row: dict[str, Any]) -> str:
    mac = _mac12(row.get("mac"))
    if not mac:
        raise ValueError(
            "a vJUNOS inventory row carries no readable MAC "
            f"(model={row.get('model')!r}, name={row.get('name')!r}) — "
            "the assign/rename address the box BY MAC and this stage never "
            "guesses one"
        )
    return mac


def _blob_lines(payload: Any) -> list[str]:
    """The fresh outbound-ssh blob as console lines (secret stays local).

    Loud refusal on an unreadable shape — sending a half-read blob to the
    console would be worse than not adopting at all.  The
    ``delete system phone-home`` line is SKIPPED (it syntax-errors on
    vJunos-switch and is a no-op).
    """
    if not isinstance(payload, dict):
        raise ValueError(
            "GET /orgs/{org}/ocdevices/outbound_ssh_cmd answered an "
            f"unusable shape ({type(payload).__name__}) — refusing to drive "
            "a console from an unreadable blob (values never recorded)"
        )
    cmd = payload.get("cmd")
    if not isinstance(cmd, str) or not cmd.strip():
        raise ValueError(
            "GET /orgs/{org}/ocdevices/outbound_ssh_cmd carries no 'cmd' "
            f"string (keys: {sorted(payload)}) — no fresh stanza to apply "
            "(values never recorded)"
        )
    lines: list[str] = []
    for raw in cmd.splitlines():
        line = raw.strip()
        if not line:
            continue
        if PHONE_HOME_MARK in line:
            continue
        lines.append(line)
    if not lines:
        raise ValueError(
            "the fresh outbound-ssh blob contained no applicable lines "
            "(only blanks / the phone-home no-op) — refusing to purge the "
            "box with nothing to apply (values never recorded)"
        )
    return lines


def _is_long_line(line: str) -> bool:
    return is_long_line(line) or len(line) > LONG_LINE_CHARS


# ------------------------------------------------------------- polling
def _poll_ready(io: StageIO, ctx: BuildContext, site_id: str, mac: str,
                *, budget: float, interval: float) -> tuple[dict[str, Any], int]:
    """Poll inventory until the box is named for this site AND connected.

    Budget/expiry are parameters so gate tests can pin them to 0 — the
    sleeps are REAL seconds in tests (the suite's rule).
    """
    attempts = 0
    deadline = time.monotonic() + budget
    last: dict[str, Any] | None = None
    while True:
        attempts += 1
        rows = _inventory_rows(
            io.call(STAGE, "mist", "GET", _org_path(ctx, "/inventory")))
        last = next((r for r in rows
                     if _mac12(r.get("mac")) == mac), None)
        if (last is not None and _is_vex_row(last)
                and str(last.get("site_id") or "") == site_id
                and _named_for(last, ctx) and _connected(last)):
            return last, attempts
        if time.monotonic() >= deadline:
            break
        time.sleep(interval)
    raise ValueError(
        f"vEX {mac} never became named+connected within {budget:.0f}s "
        f"({attempts} poll(s)) — last readback: "
        f"name={(last or {}).get('name')!r}, connected="
        f"{(last or {}).get('connected')!r}, site_id="
        f"{(last or {}).get('site_id')!r} (a missing row means the box "
        "never phoned home; nothing is renamed or approved blind)"
    )


def _device_id(reply: str, org: str) -> str | None:
    """Return the Mist ID, '' for org-only bootstrap, None for a blank box."""
    if _REJECT_RE.search(_gate_reply(reply)) or "more--" in reply.lower():
        raise ValueError("Mist identity readback rejected or incomplete")
    lines = [line.strip() for line in reply.splitlines()
             if "outbound-ssh" in line and "device-id" in line]
    if not lines:
        if prompt_mode(reply) != MODE_CONFIG:
            raise ValueError("missing or incomplete identity response")
        if "outbound-ssh" in reply or re.search(r"(?m)^\s*set .*device-id", reply):
            raise ValueError("unrecognized Mist identity readback")
        return None
    if len(lines) != 1:
        raise ValueError("ambiguous Mist device identity")
    match = re.fullmatch(
        r'set system services outbound-ssh client \S+ device-id "?([^"\s]+)"?',
        lines[0])
    if not match:
        raise ValueError("malformed Mist device identity")
    if lines[0].count('"') not in (0, 2):
        raise ValueError("incomplete Mist device identity")
    owner, dot, suffix = match[1].partition(".")
    if not org or owner.casefold() != org.casefold():
        raise ValueError("switch belongs to a different Mist organization")
    if not dot:
        return ""
    if not re.fullmatch(r"[0-9a-fA-F]{12}", suffix) or suffix == "000000000000":
        raise ValueError("invalid Mist device ID suffix")
    return suffix.lower()


def _match_switch(rows: list[dict[str, Any]], ctx: BuildContext,
                  site_id: str, mac: str) -> dict[str, Any] | None:
    """The console determines the target. Check ownership on every poll."""
    matches = [r for r in rows if _mac12(r.get("mac")) == mac]
    if not matches:
        return None
    if len(matches) != 1 or not _is_vex_row(matches[0]):
        raise ValueError("duplicate Mist identity or unexpected model")
    row = matches[0]
    if row.get("site_id") and str(row["site_id"]) != site_id:
        raise ValueError("console device already belongs to another site")
    if (_row_name(row) and not _named_for(row, ctx)
            and _mac12(_row_name(row)) != mac):
        raise ValueError("console device has a conflicting name")
    return row


# ------------------------------------------------------------ console work
def _send(session: Any, line: str, *, long_line: bool = False) -> None:
    """One console write, paced the way the live box needs.

    A LONG line is burst-typed (``send_text`` chunks of :data:`BURST_CHARS`
    then the CRLF the bursts withheld) when the client exposes the raw-text
    seam; every other client gets one ``send_line``.  The settle after the
    write is what keeps the vJunos parser from corrupting the next line.
    """
    send_text = getattr(session, "send_text", None)
    if long_line and send_text is not None:
        for start in range(0, len(line), BURST_CHARS):
            send_text(line[start:start + BURST_CHARS])
            time.sleep(BURST_DELAY_S)
        session.send_line("")  # the terminator the bursts withheld
    else:
        session.send_line(line)
    time.sleep(SETTLE_LONG_S if long_line else SETTLE_SHORT_S)


def _expect(session: Any, *, host: str, port: Any, step: str) -> str:
    """Read to the CONFIGURATION prompt, decided from the prompt tail.

    ``step`` is required: the failure summary must name WHICH interaction
    died (runs 5f7bbcbe/558f420b were undiagnosable without it).  The
    old implementation waited for the character ``#``, which the FreeBSD
    shell prompt (``root@:~ #``) also satisfies — so a session that had
    fallen back to the shell looked like a healthy configure session.
    """
    try:
        return _enter_mode(session, MODE_CONFIG, host=host, port=port,
                           step=step)
    except (TimeoutError, OSError) as exc:
        raise _console_failure(exc, host=host, port=port,
                               step=step) from None


def _login(session: Any, *, host: str, port: Any) -> None:
    """Get to a prompt: login root, or adopt an already-open console.

    An idle getty prints its prompt ONCE, so the session is nudged with a
    bare newline first (the ``eve_start``/``ecv_register`` rule).

    [Live 2026-12-10, run 5f7bbcbe] the credential ladder is mandatory:
    a BLANK box's factory root prompts ``Password:`` but accepts only the
    EMPTY password (the stage's legacy ``root``/``root`` pair dies at
    ``Login incorrect`` and the shell wait times out); a box the bringup
    already committed answers with the FLEET password (the
    ``VEX_ROOT_PASSWORD`` env var — the Bitwarden vEX root credential);
    a legacy box may still take ``root``.  A no-password root drops
    straight to the shell — the post-username read must recognize that
    too instead of waiting for a ``Password:`` that never comes.
    """
    candidates: list[str] = []
    fleet_pw = os.environ.get(VEX_ROOT_PASSWORD_ENV, "").strip()
    if fleet_pw:
        candidates.append(fleet_pw)
    candidates.append(CONSOLE_PASSWORD)
    candidates.append("")  # the factory root (no password configured)

    session.send_line("")
    try:
        span = session.read_until_any(
            [LOGIN_PROMPT, PROMPT_SHELL, PROMPT_CONF],
            LOGIN_READ_TIMEOUT_S)
    except (TimeoutError, OSError) as exc:
        raise _console_failure(exc, host=host, port=port,
                               step="login:nudge") from None
    if LOGIN_PROMPT not in span:
        return  # already authenticated (an earlier session's login persists)
    try:
        session.send_line(CONSOLE_USER)
        span = session.read_until_any(
            [PASSWORD_PROMPT, LOGIN_PROMPT, PROMPT_SHELL, PROMPT_CONF],
            LOGIN_READ_TIMEOUT_S)
        if PASSWORD_PROMPT in span:
            for attempt, password in enumerate(candidates):
                session.send_line(password)
                reply = session.read_until_any(
                    [PROMPT_SHELL, PROMPT_CONF, LOGIN_PROMPT],
                    LOGIN_READ_TIMEOUT_S)
                if LOGIN_PROMPT not in reply:
                    return  # a prompt we can drive from
                # rejected: the getty re-prompts for the USERNAME first
                session.send_line(CONSOLE_USER)
                span = session.read_until_any(
                    [PASSWORD_PROMPT, LOGIN_PROMPT, PROMPT_SHELL,
                     PROMPT_CONF],
                    LOGIN_READ_TIMEOUT_S)
                if PASSWORD_PROMPT not in span:
                    if LOGIN_PROMPT in span:
                        raise ValueError(
                            f"console login at {host}:{port} rejected "
                            "the username — the getty re-prompted "
                            "instead of asking for a password"
                        )
                    return  # a no-password root dropped to a prompt
            raise ValueError(
                f"console login at {host}:{port} rejected every root "
                "password candidate (fleet, legacy, factory-empty) — "
                "the box has a root password we do not hold"
            )
    except (TimeoutError, OSError) as exc:
        raise _console_failure(exc, host=host, port=port,
                               step="login:credential-ladder") from None


def _discover_port(ctx: BuildContext) -> int:
    """The vEX console port from ``ps`` — re-read every run, never cached."""
    status, out, err = ssh_exec("ps -eo args | grep qemu_wrapper | "
                                "grep -v grep")
    if status != 0:
        raise ValueError(
            f"ps console-port probe failed (exit {status}) on the EVE host: "
            f"{_redact(err or out)}"
        )
    ports = set()
    for line in out.splitlines():
        name_match = _PS_NAME_RE.search(line)
        port_match = _PORT_RE.search(line)
        if not name_match or not port_match:
            continue
        name = name_match.group(1)
        if name.casefold() == ctx.vex_hostname.casefold():
            ports.add(int(port_match.group(1)))
    if len(ports) == 1:
        return next(iter(ports))
    if ports:
        raise ValueError(
            f"multiple running consoles for the exact vEX name "
            f"{ctx.vex_hostname!r}: distinct ports {sorted(ports)}"
        )
    raise ValueError(
        f"no running qemu_wrapper console line matches the vEX node "
        f"({ctx.name}-vEX, site {ctx.name!r}) in ps — the node is not "
        "running: run eve_start first (console ports are re-read from ps "
        "every run and never cached)"
    )


#: [Live 2026-12-10, run 3f194d55 — the Sunnyvale recipe] the
#: auto-image-upgrade squatter kills the vEX's mgmt path: the chassis
#: statement keeps its own DHCP client on fxp0 holding a lease with NO
#: default route, starving the interface-level client whose lease
#: carries the route.  Deleting BOTH statements in the purge session
#: (committed first) frees fxp0 — verified live: the Access-internal
#: default route appeared within seconds of the commit.
AUTOIMG_SILENCE_COMMANDS: list[str] = [
    "delete chassis auto-image-upgrade",
    "delete system autoinstallation",
]


#: [Live 2026-12-10, runs 98611c5b/3f194d55 — the Sunnyvale recipe] a
#: blank vJunos-switch runs under the ``system commit factory-settings``
#: marker: the FIRST manual edit drops the marker, and every commit then
#: demands the mandatory ``system root-authentication`` — the blob
#: never carries it, so the paste's commits fail invisibly unless the
#: bringup sets it.  The fleet root-auth hash (the Bitwarden vEX root
#: credential) rides the CT ``.env``; value never recorded.
VEX_ROOT_AUTH_HASH_ENV = "VEX_ROOT_AUTH_HASH"
#: The fleet root PLAINTEXT (optional): a box the bringup already
#: committed answers the console login with this password.  Absent ->
#: the ladder degrades to legacy/root + the factory-empty password.
VEX_ROOT_PASSWORD_ENV = "VEX_ROOT_PASSWORD"


def _root_auth_hash(env: dict[str, str] | None = None) -> str:
    """The fleet vEX root-authentication hash from env — execute only."""
    from ..http import ConfigMissingError

    source = os.environ if env is None else env
    value = source.get(VEX_ROOT_AUTH_HASH_ENV, "").strip()
    if not value:
        raise ConfigMissingError("vex", [VEX_ROOT_AUTH_HASH_ENV])
    return value


def _drive_console(ctx: BuildContext, host: str, port: int,
                   blob_lines: list[str] | None) -> dict[str, Any]:
    """The verified Spring/Sunnyvale recipe, session by session.

    Only the COLD path reaches here: an already-connected vEX is never
    re-purged (rule 4).  Every captured string is redacted before it
    can leave this function.

    [Live 2026-12-10, run 3f194d55] the single-session paste is NOT
    survivable on a blank vEX: the vJunos parser corrupts whatever
    follows a long key line, the final commit is swallowed as
    continuation garbage, and the telnet close abandons the edit
    buffer uncommitted — the box looks driven while the committed
    config has NO blob at all.  The runbook recipe is mandatory:

    1. purge session: stale Mist stanza + the auto-image silence
       deletes, COMMITTED immediately (the routing fix must land
       before anything needs the network);
    2. short blob lines in one fresh session + commit;
    3. EACH long line in its OWN fresh session, staged LAST
       (the parser rule), + commit;
    every session exits the CLI cleanly so no edit buffer is left
    dangling for the next telnet connection.
    """
    sessions: list[dict[str, Any]] = []

    def _commit_gated(session: Any) -> str:
        _send(session, "commit check")
        reply = _expect(session, host=host, port=port, step="commit check")
        if _REJECT_RE.search(_gate_reply(reply)):
            raise ValueError(
                "commit check FAILED on the vEX console: "
                f"{_redact(reply)[:300]}")
        _send(session, "commit")
        reply = _expect(session, host=host, port=port, step="commit")
        if _REJECT_RE.search(_gate_reply(reply)):
            raise ValueError(
                "commit FAILED on the vEX console: "
                f"{_redact(reply)[:300]}")
        return reply

    def _open_session() -> Any:
        # [Live 2026-12-12, cold ALP1] a factory vEX that has just been
        # started answers its telnet port but its tty can stay silent for
        # the whole 90 s read (mid-boot / a stale tty from the previous
        # session), failing the whole stage on session #1.  Sessions are
        # cheap and stateless until `configure` — reconnect FRESH and
        # retry a bounded number of times before failing.
        last: Exception | None = None
        for attempt in range(1, CONSOLE_OPEN_ATTEMPTS + 1):
            try:
                return _open_session_once()
            except ValueError as exc:
                # ONLY a console that never reached the prompt is transient:
                # a login refusal (bad credential, unreachable host) is a
                # real answer and must fail fast, never burn the retry budget.
                if "open:" not in str(exc) or "rejected" in str(exc):
                    raise
                last = exc
                if attempt >= CONSOLE_OPEN_ATTEMPTS:
                    raise
                time.sleep(CONSOLE_OPEN_RETRY_S)
        raise last if last is not None else RuntimeError(
            "vex_console_apply: no console session could be opened")

    def _open_session_once() -> Any:
        sess = open_console(host, int(port))
        try:
            _login(sess, host=host, port=port)
            # [Live 2026-12-10, run 70d2a62e] a FRESH login lands at the csh
            # SHELL ("root@:~ # "), not the Junos CLI — `configure` there is
            # "Command not found" and the open:configure read starves.  `cli`
            # bridges shell -> CLI; at an already-open CLI it is a harmless
            # unknown command that re-prints the prompt.  The runbook's own
            # sessions always crossed this bridge; the driver never did, and
            # every prior "success" had adopted a tty already inside the CLI.
            _send(sess, "cli")
            # [Live 2026-12-13, TST2/TST3] bridge shell -> CLI -> configure
            # and DEMAND the configuration prompt before anything else is
            # typed.  The previous code read until the character '#' and
            # accepted the shell prompt "root@:~ #", so unconfigured boxes
            # were pasted into bash for hours without a single error.
            _enter_mode(sess, MODE_CONFIG, host=host, port=port,
                        step="open:configure")
            return sess
        except BaseException:
            # never leak a socket per retry attempt
            try:
                sess.close()
            except Exception:  # pragma: no cover - best-effort
                pass
            raise

    def _close_session(sess: Any) -> None:
        # exit configure (nothing uncommitted after a gated commit) and
        # the CLI itself — never leave a dangling edit buffer.  Each hop
        # is verified against the prompt it must land on: expecting the
        # CONFIG prompt after an `exit` is how a close used to loop.
        for want in (MODE_OPERATIONAL, MODE_SHELL):
            try:
                _send(sess, "exit")
                _enter_mode(sess, want, host=host, port=port,
                            step=f"close:exit->{want}")
            except (TimeoutError, OSError, ValueError):
                break
        try:
            sess.close()
        except Exception:  # pragma: no cover - best-effort
            pass

    def _read_identity(session: Any) -> str | None:
        # _open_session enters configuration mode. "run" reads active config.
        _send(session, "run show configuration | display set | match device-id",
              long_line=True)
        out = _expect(session, host=host, port=port, step="readback")
        return _device_id(out, ctx.mist_org_id)

    if blob_lines is None:
        probe = _open_session()
        try:
            return {"device_id": _read_identity(probe)}
        finally:
            _close_session(probe)

    applied = 0
    secret_lines = 0
    # loud refusal BEFORE any console connection: a factory-settings box
    # can never commit without root-authentication.
    root_hash = _root_auth_hash()
    try:
        try:
            # ---- session 1: purge + silence + ROOT-AUTH, COMMITTED ----
            session = _open_session()
            for command in PURGE_COMMANDS + AUTOIMG_SILENCE_COMMANDS:
                _send(session, command)
                _expect(session, host=host, port=port,
                        step=f"purge:{command[:32]}")
            # the mandatory-statement fix (factory-settings marker drop):
            # one secret-shaped line, burst-sent, value never recorded.
            _send(session,
                  f'set system root-authentication encrypted-password '
                  f'"{root_hash}"',
                  long_line=True)
            _expect(session, host=host, port=port,
                    step="purge:root-authentication (value redacted)")
            _commit_gated(session)
            _close_session(session)
            sessions.append({
                "session": "purge+silence",
                "commands": len(PURGE_COMMANDS) + len(AUTOIMG_SILENCE_COMMANDS),
                "committed": True,
            })
            # ---- session 2: the SHORT blob lines ---------------------
            short_lines = [line for line in blob_lines
                           if not (_is_long_line(line)
                                   or _SECRET_LINE_RE.search(line))]
            long_lines = [line for line in blob_lines
                          if _is_long_line(line)
                          or _SECRET_LINE_RE.search(line)]
            if short_lines:
                session = _open_session()
                for line in short_lines:
                    _send(session, line)
                    reply = _expect(session, host=host, port=port,
                                    step=f"blob-short:line "
                                         f"{applied + 1}/{len(blob_lines)}")
                    if _REJECT_RE.search(_gate_reply(reply)):
                        raise ValueError(
                            f"the vEX console rejected blob line "
                            f"{applied + 1}/{len(blob_lines)} "
                            f"({len(line)} chars, content redacted): "
                            f"{_redact(reply)[:200]}"
                        )
                    applied += 1
                _commit_gated(session)
                _close_session(session)
                sessions.append({"session": "blob-short",
                                 "commands": len(short_lines),
                                 "committed": True})
            # ---- sessions 3..N: EACH long line alone, staged LAST -----
            for line in long_lines:
                secret_lines += 1 if _SECRET_LINE_RE.search(line) else 0
                session = _open_session()
                _send(session, line, long_line=True)
                reply = _expect(session, host=host, port=port,
                                step=f"blob-long:line "
                                     f"{applied + 1}/{len(blob_lines)}")
                if _REJECT_RE.search(_gate_reply(reply)):
                    raise ValueError(
                        f"the vEX console rejected blob line "
                        f"{applied + 1}/{len(blob_lines)} "
                        f"({len(line)} chars, content redacted): "
                        f"{_redact(reply)[:200]}"
                    )
                applied += 1
                _commit_gated(session)
                _close_session(session)
                sessions.append({"session": "blob-long",
                                 "commands": 1, "committed": True})
            time.sleep(SETTLE_COMMIT_S)
            # the commit must PROVE itself before the stage reports success
            verifier = _open_session()
            try:
                identity = _read_identity(verifier)
                if identity is None:
                    raise ValueError("committed configuration has no outbound-ssh client")
            finally:
                _close_session(verifier)
            return {
                "console": f"{host}:{port}",
                "purged": len(PURGE_COMMANDS) + len(AUTOIMG_SILENCE_COMMANDS),
                "blob_lines": len(blob_lines),
                "blob_lines_applied": applied,
                "secret_lines": secret_lines,
                "committed": True,
                "config_readback": True,
                "device_id": identity,
                "sessions": sessions,
                "note": ("blob line TEXTS never recorded — counts only "
                         "(per-generation secret); long lines ride their "
                         "own fresh sessions (the vJunos parser rule)"),
            }
        except (TimeoutError, OSError) as exc:
            raise _console_failure(exc, host=host, port=port,
                                   step="driver:unlabeled") from None
    finally:
        pass


# ------------------------------------------------------------- mutations
def _ensure_root_ssh(io: StageIO, ctx: BuildContext, host: str,
                     port: int) -> dict[str, Any]:
    """Make the vEX answer SSH as ``root`` with the fleet password.

    [Greg 2026-12-13: "sounds like you didn't set the password in the
    template or something"] he was right.  ``_drive_console`` sets
    ``root-authentication`` only on the COLD path; a box Mist has already
    adopted never passes through it, so root has no password and SSH
    answers ``AuthenticationException`` — which also keeps the box out of
    the Junos MCP.

    Uses a prompt-agnostic read (``>`` operational or ``#`` config) instead
    of ``_expect``, which only matches the config prompt and times out on
    every operational command.  Idempotent: skips when the fleet hash is
    already the configured root authentication.
    """
    import re as _re

    root_hash = _root_auth_hash()
    session = open_console(host, port)

    def _drain(wait: float = 2.5, timeout: float = 25.0) -> str:
        time.sleep(wait)
        buf, deadline = "", time.time() + timeout
        while time.time() < deadline:
            try:
                buf += session._recv_some()
            except Exception:  # noqa: BLE001 - transport closed
                break
            if _re.search(r"[>#]\s*$", buf) and len(buf) > 10:
                break
            time.sleep(0.3)
        return buf

    def _run(command: str, wait: float = 2.5) -> str:
        session.send_line(command)
        return _drain(wait)

    try:
        _drain(1.0, 5.0)  # settle whatever the port already holds
        _run("cli", 3.0)                     # no-op when already in the CLI
        _run("set cli screen-length 0", 2.0)  # kill the pager
        current = _run("show configuration system root-authentication | display set", 3.0)
        have_hash = root_hash in current
        # `ssh root-login` is a SEPARATE knob: a box can carry the right hash
        # and still refuse root over SSH (the factory default is deny on
        # recent Junos).  Always ensure it, even when the hash is present.
        _run("configure", 2.0)
        if not have_hash:
            # the hash line is SECRET-SHAPED (long, $6$...): it must go
            # through the stage's long-line sender or the vJunos parser
            # corrupts it and the commit silently drops the statement
            _send(session,
                  f'set system root-authentication encrypted-password "{root_hash}"',
                  long_line=True)
            _drain(5.0, 30.0)
        _run("set system services ssh root-login allow", 2.0)
        gate = _run("commit check", 5.0)
        if _REJECT_RE.search(_gate_reply(gate)):
            raise ValueError(
                f"commit check FAILED while setting root-authentication: "
                f"{_redact(gate)[:300]}")
        _run("commit", 12.0)
        time.sleep(2.0)
        verify = _run("show configuration system root-authentication | display set", 4.0)
        if root_hash not in verify:
            raise ValueError("root-authentication did not stick after commit")
        return {"root_ssh": "already set (root-login allowed)" if have_hash else "set"}
    finally:
        try:
            _run("exit", 1.5)
        except Exception:  # pragma: no cover - best-effort
            pass
        try:
            session.close()
        except Exception:  # pragma: no cover - best-effort
            pass


def _assign(io: StageIO, ctx: BuildContext, site_id: str, mac: str) -> None:
    io.call(STAGE, "mist", "PUT", _org_path(ctx, "/inventory"),
            json={"op": "assign", "site_id": site_id, "macs": [mac],
                  "disable_auto_config": True})


def _rename(io: StageIO, ctx: BuildContext, site_id: str, mac: str) -> None:
    io.call(STAGE, "mist", "PUT",
            f"/sites/{site_id}/devices/{DEVICE_ID_PREFIX}{mac}",
            json={"name": ctx.vex_hostname})


def _ensure_managed(io: StageIO, ctx: BuildContext, site_id: str,
                    mac: str) -> bool:
    """PUT ``managed=true`` + the per-port usage bindings when needed.

    [Live 2026-12-10] a vJUNOS switch stays UNMANAGED — adopted,
    connected, but carrying NO Mist-pushed config — until the
    per-device ``managed`` flag flips true.  The complete zero-touch
    recipe, proven live on Orono: the SITE-level network-template
    binding (``networktemplate_id`` — mist_switch_template owns that)
    PLUS this flag; the box then takes ``by mist via netconf`` commits
    within seconds.

    [Live 2026-12-10, Greg's show-interfaces check] managed=true alone
    still leaves ``show interfaces`` empty: Mist renders PER-PORT
    config only from the device's ``port_config`` usage bindings
    (``{port: {usage: <name>}}`` — the usages the org template
    defines).  This stage ensures both: managed flag AND the
    PORT_BINDINGS from mist_switch_template, merged onto (never
    clobbering) any existing per-port rows.  GET first, PUT only on a
    difference (idempotent skip).
    """
    from .mist_switch_template import PORT_BINDINGS
    detail = io.call(STAGE, "mist", "GET",
                     f"/sites/{site_id}/devices/{DEVICE_ID_PREFIX}{mac}")
    if not isinstance(detail, dict):
        raise ValueError(
            f"GET /sites/{site_id}/devices/{DEVICE_ID_PREFIX}{mac} "
            "returned a non-dict row — refusing to PUT managed blind"
        )
    wanted_ports: dict[str, dict[str, Any]] = {}
    for binding in PORT_BINDINGS:
        usage = (binding["usage"] if binding["usage"] != "access"
                else f"access-{ctx.code.lower()}")
        for port in binding["ports"]:
            wanted_ports[port] = {"usage": usage}
    current_ports = detail.get("port_config")
    current_ports = current_ports if isinstance(current_ports, dict) \
        else {}
    merged_ports = dict(current_ports)
    merged_ports.update(wanted_ports)
    body: dict[str, Any] = {}
    if detail.get("managed") is not True:
        body["managed"] = True
    if merged_ports != current_ports:
        body["port_config"] = merged_ports
    if not body:
        return False
    io.call(STAGE, "mist", "PUT",
            f"/sites/{site_id}/devices/{DEVICE_ID_PREFIX}{mac}",
            json=body)
    return True


# -------------------------------------------------------------- execute
def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Live converge (two GETs on the happy re-run path, writes only when
    the box actually needs them).

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded)
    or :class:`ValueError` (legible refusal / loud failure diagnostics).
    """
    # This is intentionally first: a stale/miswired lab generation refuses
    # before provider reads, console work, and (most importantly) all writes.
    generation = _generation_evidence(ctx, io)
    sites = _site_rows(io.call(STAGE, "mist", "GET", _org_path(ctx, "/sites")))
    site = _find_site(sites, ctx.name)
    if site is None or not site.get("id"):
        seen = ", ".join(sorted({str(r.get("name") or "<no name>")
                                 for r in sites})) or "<empty>"
        raise ValueError(
            f"no Mist site named {ctx.name!r} in GET /orgs/{{org}}/sites "
            f"(names seen: {seen}) — mist_site must land before this stage "
            "adopts the vEX into it"
        )
    site_id = str(site["id"])

    rows = _inventory_rows(
        io.call(STAGE, "mist", "GET", _org_path(ctx, "/inventory")))
    vex_rows = [row for row in rows if _is_vex_row(row)]
    base: dict[str, Any] = {
        "site": ctx.code, "site_id": site_id, "model": VEX_MODEL,
        "target": ctx.vex_hostname, "writes": [],
    }

    assigned = [row for row in vex_rows
                if str(row.get("site_id") or "") == site_id]
    if assigned:
        if len(assigned) != 1:
            raise ValueError("multiple vEX devices assigned to the target site")
        row = assigned[0]
        mac = _require_mac(row)
        _match_switch(rows, ctx, site_id, mac)
        if not _named_for(row, ctx):
            # A previous run may have stopped between assignment and rename.
            from . import eve_lab
            host, _, _ = eve_lab._ssh_env()
            probe = _drive_console(ctx, host, _discover_port(ctx), None)
            if probe["device_id"] != mac:
                raise ValueError("assigned vEX differs from console identity")
        if _named_for(row, ctx) and _connected(row):
            proof = _read_adoption_proof(
                ctx, io, generation, site_id=site_id, mac=mac)
            if proof is None:
                proof = _reprove_from_console(
                    ctx, io, generation, site_id=site_id, mac=mac)
            if _ensure_managed(io, ctx, site_id, mac):
                return {
                    **base, "mode": "fast-path", "mac": mac,
                    "writes": ["managed"],
                    "vex": {"name": _row_name(row), "connected": True,
                            "site_id": str(row.get("site_id") or "")},
                    "adoption_proof": proof,
                    "note": ("the row was named+connected but UNMANAGED "
                             "— the managed flag flipped (config push "
                             "begins)"),
                }
            skip = {
                **base, "mode": "fast-path", "mac": mac,
                "vex": {"name": _row_name(row), "connected": True,
                        "site_id": str(row.get("site_id") or "")},
                "adoption_proof": proof,
                "skip_reason": (
                    "vEX already assigned, named, connected AND managed "
                    "— zero writes (the normal re-run)"),
            }
            # [2026-12-13] root-authentication is set on the COLD path only,
            # so an adopted box never gets it and SSH (and therefore the
            # Junos MCP) cannot log in.  Ensure it here, best-effort.
            try:
                from . import eve_lab  # lazy: same host the cold path uses

                host, _user, _key = eve_lab._ssh_env()
                port = _discover_port(ctx)
                ensured = _ensure_root_ssh(io, ctx, host, port)
                skip["root_ssh"] = ensured.get("root_ssh")
            except Exception as exc:  # never fail the build on this
                skip["root_ssh"] = (
                    f"skipped ({type(exc).__name__}: {_redact(str(exc))[:160]})")
            return skip
        # Converge: assign is already done for this row; rename and/or poll.
        detail = {**base, "mode": "converge", "mac": mac}
        if not _named_for(row, ctx):
            _rename(io, ctx, site_id, mac)
            detail["writes"].append("rename")
        ready, attempts = _poll_ready(
            io, ctx, site_id, mac,
            budget=POLL_BUDGET_S, interval=POLL_INTERVAL_S)
        detail["poll_attempts"] = attempts
        if _ensure_managed(io, ctx, site_id, mac):
            detail["writes"].append("managed")
        detail["vex"] = {"name": _row_name(ready), "connected": True,
                         "site_id": str(ready.get("site_id") or "")}
        detail["adoption_proof"] = _write_adoption_proof(
            ctx, io, generation, site_id=site_id, mac=mac)
        # [2026-12-13] same root-auth gap as the fast path: a converged box
        # never visits _drive_console, so SSH/MCP login needs this ensure.
        try:
            from . import eve_lab  # lazy: same host the cold path uses

            host, _user, _key = eve_lab._ssh_env()
            detail["root_ssh"] = _ensure_root_ssh(
                io, ctx, host, _discover_port(ctx)).get("root_ssh")
        except Exception as exc:  # never fail the build on this
            detail["root_ssh"] = (
                f"skipped ({type(exc).__name__}: {_redact(str(exc))[:160]})")
        return detail

    # [Live 2026-12-10, run 9a98d59d] the refusal must catch the STEAL
    # case only: a vJUNOS row NAMED FOR THIS SITE but assigned to
    # another site — evidence this lab's own box was adopted elsewhere.
    # Foreign rows named for OTHER sites are other labs' boxes: they
    # must NOT block the cold-adopt of OUR EVE node (the original
    # any-foreign refusal would have made every site after the first
    # unbuildable).
    stolen = [row for row in vex_rows
              if str(row.get("site_id") or "") and _named_for(row, ctx)]
    if stolen:
        owners = sorted({str(row.get("site_id")) for row in stolen})
        raise ValueError(
            f"this site's {VEX_MODEL} inventory row(s) are named for "
            f"{ctx.vex_hostname!r} but assigned to other site(s) {owners} — "
            "the stage never steals a row that looks like this lab's own "
            "box adopted elsewhere (unassign it first if it really is)"
        )

    from . import eve_lab
    host, _user, _key_path = eve_lab._ssh_env()
    port = _discover_port(ctx)
    identity = _drive_console(ctx, host, port, None)["device_id"]
    detail = {**base, "mode": "claim"}
    if identity is None:
        blob = io.call(STAGE, "mist", "GET",
                       _org_path(ctx, "/ocdevices/outbound_ssh_cmd"))
        if _discover_port(ctx) != port:
            raise ValueError("vEX console changed before bootstrap")
        console = _drive_console(ctx, host, port, _blob_lines(blob))
        del blob
        identity = console["device_id"]
        detail.update(mode="cold-adopt", console=console)

    deadline = time.monotonic() + COLD_ROW_POLL_BUDGET_S
    attempts = 0
    while True:
        attempts += 1
        if identity:
            rows = _inventory_rows(
                io.call(STAGE, "mist", "GET", _org_path(ctx, "/inventory")))
            if any(_is_vex_row(r) and str(r.get("site_id") or "") == site_id
                   and _mac12(r.get("mac")) != identity for r in rows):
                raise ValueError("another vEX appeared at the target site")
            row = _match_switch(rows, ctx, site_id, identity)
            if row is not None:
                break
        if time.monotonic() >= deadline:
            raise ValueError("no verified console device ID matching Mist inventory; "
                             "no switch assigned")
        time.sleep(POLL_INTERVAL_S)
        if not identity:
            if _discover_port(ctx) != port:
                raise ValueError("vEX console changed during adoption")
            identity = _drive_console(ctx, host, port, None)["device_id"]

    mac = _require_mac(row)
    detail.update(mac=mac, row_poll_attempts=attempts)
    if not row.get("site_id"):
        _assign(io, ctx, site_id, mac)
        detail["writes"].append("assign")
    _rename(io, ctx, site_id, mac)
    detail["writes"].append("rename")
    ready, ready_attempts = _poll_ready(
        io, ctx, site_id, mac,
        budget=POLL_BUDGET_S, interval=POLL_INTERVAL_S)
    detail["poll_attempts"] = ready_attempts
    if _ensure_managed(io, ctx, site_id, mac):
        detail["writes"].append("managed")
    detail["vex"] = {"name": _row_name(ready), "connected": True,
                     "site_id": str(ready.get("site_id") or "")}
    detail["adoption_proof"] = _write_adoption_proof(
        ctx, io, generation, site_id=site_id, mac=mac)
    return detail


# ------------------------------------------------------------- reporting
def _summary(detail: dict[str, Any]) -> str:
    mode = detail.get("mode")
    if mode == "fast-path":
        return (f"vEX {detail['vex']['name']!r} already assigned, named and "
                "connected — zero writes (fast path)")
    parts = [f"vEX converged via {mode}: mac {detail['mac']}"]
    console = detail.get("console")
    if console:
        parts.append(
            f"console {console['console']}: {console['purged']} purge "
            f"delete(s), {console['blob_lines_applied']}/{console['blob_lines']}"
            " fresh blob line(s) applied (text withheld), commit ok")
    parts.append(f"writes: {', '.join(detail['writes']) or 'none'}")
    parts.append(f"named+connected after {detail.get('poll_attempts', 0)} "
                 "poll(s)")
    return "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write ``vex-adopt-plan.json`` (+ ``vex-adopt-execute.json`` live)."""
    if not ctx.manifest.get("mist_onboarding", True):
        return StageResult(STAGE, True, [], "mist_onboarding=false — stage "
                           "skipped")
    artifacts = [io.write_json("vex-adopt-plan.json", _plan(ctx))]
    dry_summary = (
        f"vEX adopt plan for {ctx.vex_hostname}: fast path = already "
        "assigned+named+connected (zero writes); cold path fetches the "
        "per-generation blob and drives the console (secrets never "
        "recorded)")
    if io.dry_run:
        return StageResult(STAGE, True, artifacts, dry_summary)

    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded the failed attempt in the ledger; the
        # mapped (redacted) error text rides the summary, plan stays put.
        return StageResult(STAGE, False, artifacts,
                           f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("vex-adopt-execute.json", detail))
    from .eve_lab import ADOPTION_PROOF_ARTIFACT
    if (io.out_dir / ADOPTION_PROOF_ARTIFACT).is_file():
        artifacts.append(ADOPTION_PROOF_ARTIFACT)
    return StageResult(STAGE, True, artifacts, _summary(detail))
