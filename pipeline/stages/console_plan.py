"""Stage 6 — console runbooks (artifact only; the driver is out of scope).

Emits exact command sequences for the EVE serial console as JSON: the
19-command vEX Junos base config, the purge-first Mist adoption sessions with
fresh-blob staging, and the ECV Cloud-Portal registration — with per-instance
quoting pitfalls and char-by-char rate notes.

Provenance:
- 19-command vEX base shape — ``spr1/spring-vex-apply1.raw`` (configure,
  delete auto-image-upgrade, host-name, ssh, LAB-CORE 254 + site vlan,
  ge-0/0/0 trunk, ge-0/0/1 members all, ge-0/0/2/3/4 access+members,
  ge-0/0/9 native-vlan-id 254 + members all, commit check) plus the
  ``set system time-zone UTC`` / ``set system commit synchronize`` lines from
  ``sunnyvale-lab/junos_adopt_mist.py`` — 19 commands total.
- Mist adoption sessions — ``junos_stage_mist_outbound.py`` (device-id
  quoting: ``"<org_id>.<mac12>"``), ``junos_stage_mist_login.py`` (ssh-rsa
  line staged with a longer wait), and the verified Spring recipe: purge
  first, ~25 chars/sec short lines, each LONG line in its own fresh session,
  commit in another fresh session (the vJunos parser corrupts the command
  immediately following a long key).
- ECV registration — ``sunnyvale-lab/ecv_register.py`` (login -> enable ->
  configure terminal -> ``system registration <key> "<account>"`` ->
  write memory).  Secrets are placeholders: never printed, never written.
- Rate model — ``junos_adopt_mist.py`` ``wait = max(1.5, min(8, len/150))``
  scaled to the verified 25 cps console rate; waits are derived, not guessed.
"""
from __future__ import annotations

import math
from typing import Any

from ..ctx import BuildContext
from . import StageIO, StageResult

STAGE = "console_plan"

#: Verified console typing rate for short set-lines (chars/second).
SHORT_LINE_CPS = 25
#: Long key lines: same rate, but ALWAYS alone in a fresh session.
LONG_LINE_CPS = 25

#: Substrings that mark a blob line as LONG (own session, staged last).
LONG_LINE_MARKERS: tuple[str, ...] = (
    "encrypted-password",
    "ssh-rsa",
    "ssh-ecdsa",
    " outbound-ssh client mist secret ",
)


def wait_seconds(command: str, cps: int = SHORT_LINE_CPS) -> float:
    """Char-by-char wait: type at *cps* chars/sec plus 1s for the echo."""
    return round(math.ceil(len(command) / cps) + 1, 1)


def is_long_line(command: str) -> bool:
    return any(marker in command for marker in LONG_LINE_MARKERS)


def vex_base_commands(ctx: BuildContext) -> list[str]:
    """The 19-command vEX base config (hostname/VLANs/trunk-access/native)."""
    code = ctx.code
    vlan = ctx.lan_vlan
    return [
        "configure",
        "delete chassis auto-image-upgrade",
        f"set system host-name {ctx.vex_hostname}",
        "set system services ssh",
        "set system time-zone UTC",
        "set system commit synchronize",
        "set vlans LAB-CORE vlan-id 254",
        f"set vlans {code} vlan-id {vlan}",
        # [Live 2026-12-13, ALP1] BOTH EC-facing ports must be TRUNK with
        # members.  ge-0/0/0 previously got interface-mode trunk with NO
        # members (Junos ELS: a trunk with no members carries NOTHING) and
        # ge-0/0/1 got members-all with no mode (stayed an access port in
        # VLAN 1).  Result: the EC-Vs' tagged lan0.<vlan> frames died at the
        # switch, the ALP1 VLAN learned zero MACs, and the LAN-side DHCP
        # server looked "not configured" — it was unreachable.  With both
        # ports trunked + members all, a VPC on the access ports leased
        # 192.168.228.100 from the dhcpHA pair.
        "set interfaces ge-0/0/0 unit 0 family ethernet-switching "
        "interface-mode trunk",
        "set interfaces ge-0/0/0 unit 0 family ethernet-switching "
        "vlan members all",
        "set interfaces ge-0/0/1 unit 0 family ethernet-switching "
        "interface-mode trunk",
        "set interfaces ge-0/0/1 unit 0 family ethernet-switching "
        "vlan members all",
        "set interfaces ge-0/0/2 unit 0 family ethernet-switching "
        "interface-mode access",
        f"set interfaces ge-0/0/2 unit 0 family ethernet-switching "
        f"vlan members {code}",
        f"set interfaces ge-0/0/3 unit 0 family ethernet-switching "
        f"vlan members {code}",
        "set interfaces ge-0/0/4 unit 0 family ethernet-switching "
        "interface-mode access",
        f"set interfaces ge-0/0/4 unit 0 family ethernet-switching "
        f"vlan members {code}",
        "set interfaces ge-0/0/9 native-vlan-id 254",
        "set interfaces ge-0/0/9 unit 0 family ethernet-switching "
        "vlan members all",
        "commit check",
        "commit",
    ]


def mist_blob_steps(ctx: BuildContext) -> list[dict[str, Any]]:
    """The 10 fresh outbound-ssh blob lines with long/short classification.

    Line texts mirror ``mist-outbound-ssh.json`` (the response shape of
    ``GET /orgs/{org}/ocdevices/outbound_ssh_cmd``); secret values are
    placeholders because the blob is fetched fresh per box at build time.
    """
    org = ctx.mist_org_id
    lines: list[tuple[str, bool]] = [
        ("set system services ssh protocol-version v2", False),
        ("set system authentication-order password", False),
        ("set system login user mist class super-user", False),
        ("set system login user mist authentication encrypted-password "
         "<ENCRYPTED_PASSWORD>", True),
        ("set system login user mist authentication ssh-rsa "
         f'"ssh-rsa <SSH_PUBLIC_KEY> mist@{org}"', True),
        (f'set system services outbound-ssh client mist device-id '
         f'"{org}.<VEX_MAC12>"', False),
        ("set system services outbound-ssh client mist secret "
         "<OUTBOUND_SSH_SECRET>", True),
        ("set system services outbound-ssh client mist services netconf "
         "keep-alive retry 12 timeout 5", False),
        ("set system services outbound-ssh client mist "
         "oc-term-staging.mistsys.net port 2200 timeout 60 retry 1000", False),
        ("delete system phone-home", False),
    ]
    steps: list[dict[str, Any]] = []
    for position, (line, _long) in enumerate(lines, start=1):
        long_line = is_long_line(line)
        steps.append({
            "blob_line": position,
            "command": line,
            "long": long_line,
            "own_session": long_line,
            "staged_last": long_line,
            "wait_seconds": wait_seconds(line, LONG_LINE_CPS if long_line else SHORT_LINE_CPS),
        })
    return steps


def mist_blob_sessions(ctx: BuildContext) -> list[dict[str, Any]]:
    """Session plan for the fresh blob: short lines together, long alone."""
    steps = mist_blob_steps(ctx)
    short = [s for s in steps if not s["long"]]
    longs = [s for s in steps if s["long"]]
    sessions: list[dict[str, Any]] = [{
        "session": "blob-short",
        "fresh_session": True,
        "rate_cps": SHORT_LINE_CPS,
        "commands": [
            {"command": s["command"], "wait_seconds": s["wait_seconds"]}
            for s in short
        ],
        "note": "all short lines in ONE session, ~25 chars/sec",
    }]
    for index, step in enumerate(longs, start=1):
        sessions.append({
            "session": f"blob-long-{index}",
            "fresh_session": True,
            "separate_session": True,
            "staged_last": True,
            "rate_cps": LONG_LINE_CPS,
            "commands": [
                {"command": step["command"], "wait_seconds": step["wait_seconds"]}
            ],
            "note": "LONG key line alone in its own fresh session — the vJunos "
                    "parser corrupts the command immediately following a long key",
        })
    return sessions


def ecv_registration_session(appliance_hostname: str) -> dict[str, Any]:
    """ECV console registration runbook (ecv_register.py sequence)."""
    commands = [
        {"command": "<await login prompt>", "wait_seconds": 1.0},
        {"command": "admin", "wait_seconds": 1.0, "note": "default lab login"},
        {"command": "enable", "wait_seconds": 1.0},
        {"command": "configure terminal", "wait_seconds": 1.0},
        {
            "command": 'system registration <CLOUD_PORTAL_ACCOUNT_KEY> '
                       '"<CLOUD_PORTAL_ACCOUNT>"',
            "wait_seconds": 10.0,
            "secret": True,
            "note": "key never printed; echo redacted to [REDACTED]",
        },
        {"command": "write memory", "wait_seconds": 10.0},
    ]
    return {
        "target": appliance_hostname,
        "session": "ecv-registration",
        "fresh_session": True,
        "commands": commands,
    }


def build_runbook(ctx: BuildContext) -> dict[str, Any]:
    """The full console runbook document for this site."""
    base_commands = vex_base_commands(ctx)
    quoting_pitfalls = [
        'outbound-ssh device-id must be double-quoted with the per-box MAC: '
        'set system services outbound-ssh client mist device-id '
        '"<org_id>.<mac12>" (junos_stage_mist_outbound.py rewrite rule)',
        'ssh-rsa/ssh-ecdsa keys: key material AND comment live inside ONE '
        'pair of double quotes: set system login user mist authentication '
        'ssh-rsa "ssh-rsa <KEY> mist@<org_id>"',
        "encrypted-password / secret lines: never echo, never log, never "
        "print — send char-by-char and verify only the exit status",
        "any syntax error / unknown command -> rollback 0 immediately "
        "(junos_adopt_mist.py failure path)",
        "long lines (ssh-rsa, ssh-ecdsa, encrypted-password, secret) must be "
        "the LAST command of their own fresh session; the vJunos parser "
        "corrupts whatever line follows a long key",
        "commit in yet another fresh session after all set-lines applied",
    ]
    sessions: list[dict[str, Any]] = [
        {
            "session": "vex-base",
            "target": ctx.vex_hostname,
            "fresh_session": True,
            "rate_cps": SHORT_LINE_CPS,
            "command_count": len(base_commands),
            "commands": [
                {"command": cmd, "wait_seconds": wait_seconds(cmd)}
                for cmd in base_commands
            ],
            # Explicit fallback label (issue #20): the API path is the
            # mist_switch_template stage; this 19-command console session
            # stays the manual fallback and is never removed.  Annotated
            # ONLY in the preconfig_ztp lane so the default wizard run
            # stays byte-identical to pre-branch output (review MAJOR-1).
            **(
                {"label": "fallback", "fallback_for": "mist_switch_template",
                 "note": "19-command vEX base config (spring-vex-apply1.raw + "
                         "junos_adopt_mist.py); explicit fallback for the "
                         "mist-switch-template API path (issue #20)"}
                if getattr(ctx, "lane", "wizard") == "preconfig_ztp"
                else {"note": "19-command vEX base config (spring-vex-apply1"
                              ".raw + junos_adopt_mist.py)"}
            ),
        },
        {
            "session": "vex-mist-purge",
            "target": ctx.vex_hostname,
            "fresh_session": True,
            "rate_cps": SHORT_LINE_CPS,
            "commands": [
                {"command": cmd, "wait_seconds": wait_seconds(cmd)}
                for cmd in [
                    "delete system services outbound-ssh client mist",
                    "delete system login user mist",
                    "delete system authentication-order password",
                ]
            ],
            "note": "purge-FIRST — run before any fresh blob line",
        },
        *mist_blob_sessions(ctx),
        {
            "session": "vex-mist-commit",
            "target": ctx.vex_hostname,
            "fresh_session": True,
            "rate_cps": SHORT_LINE_CPS,
            "commands": [
                {"command": "commit check", "wait_seconds": 20.0},
                {"command": "commit", "wait_seconds": 40.0},
            ],
            "note": "fresh session — 'configuration check succeeds' then "
                    "'commit complete' required (junos_adopt_mist.py)",
        },
    ]
    if not ctx.is_standalone:
        sessions.append({
            **ecv_registration_session(ctx.hostnames["ec01"]),
            "target": ctx.hostnames["ec01"],
        })
        sessions.append({
            **ecv_registration_session(ctx.hostnames["ec02"]),
            "target": ctx.hostnames["ec02"],
        })
    else:
        sessions.append({
            **ecv_registration_session(ctx.hostnames["ec01"]),
            "target": ctx.hostnames["ec01"],
        })
    return {
        "site": ctx.code,
        "rate_model": {
            "short_line_cps": SHORT_LINE_CPS,
            "long_line_cps": LONG_LINE_CPS,
            "wait_formula": "ceil(len(command) / cps) + 1 second",
            "note": "verified ~25 chars/sec on the Spring vEX console; "
                    "long key lines get the same rate but their own session",
        },
        "quoting_pitfalls": quoting_pitfalls,
        "fresh_blob_fetch": {
            "method": "GET",
            "path": f"/orgs/{ctx.mist_org_id}/ocdevices/outbound_ssh_cmd",
            "headers": {"Authorization": "Token <MIST_TOKEN>"},
            "per_generation": True,
        },
        "fresh_blob_rule": "fetch GET /orgs/{org}/ocdevices/outbound_ssh_cmd "
                           "per box at build time; never reuse a stanza "
                           "(60s peer-close redial loop, verified on Spring)",
        "sessions": sessions,
    }


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write ``console-runbook.json`` (execute mode: runbook only)."""
    runbook = build_runbook(ctx)
    artifact = io.write_json("console-runbook.json", runbook)
    long_sessions = sum(
        1 for session in runbook["sessions"] if session.get("separate_session")
    )
    summary = (
        f"{len(runbook['sessions'])} console session(s); "
        f"{long_sessions} long-line session(s) staged last"
    )
    if not io.dry_run:
        # Plan stage 8 (issue #33): execute mode still runs, records
        # calls: [] (the chunk-2 plumbing leaves the stage call-less and
        # as_dict omits an empty list) and the summary says so — console
        # sessions are never HTTP-dispatchable.
        summary += "; runbook only — no live calls"
    return StageResult(STAGE, True, [artifact], summary)
