"""Stage 3 — ecv_register: scripted EC-V console registration + discovery
poll (issue #33 real-world follow-up, EC-V activation 2/2; authoritative
spec ``ecv-activation-spec.md`` §1.2, calls R1-R10).

The stage that turns a booted-but-anonymous EC-V into a discovered
Orchestrator row: it registers each appliance on its console with the
Cloud Portal account key/name plus the derived ``CODE-EC0n`` site TAG,
then polls ``GET /appliance/discovered`` **and**
``GET /appliance/approved`` every iteration until a row carrying that
tag appears in EITHER list (a box auto-applied and approved between
registration and the poll leaves discovered entirely — ORO1
2026-12-11, see the false-negative note below).  ``orch_group``
approves BY TAG — this stage is what puts the
tag in front of it.

Provenance (live-verified read-only probes, 2026-12-07 — spec §0):

- ``GET {orch}/gms/rest/spPortal/config`` carries the Cloud Portal
  registration credentials: ``registration.key`` (Account Key, 32 ch)
  and ``registration.account`` (Account Name, 25 ch), plus
  ``registration.group`` (probe 2).  The response body is NEVER
  recorded, printed, or written (the ledger records method + path
  only); the values live in locals and the key is immediately set
  into ``os.environ["CLOUD_PORTAL_ACCOUNT_KEY"]`` so the existing
  ``scrub()`` blanks it in every downstream string (spec R1).
- The TAG mechanism (spec §0.1, RESOLVED — Greg, verbatim: "The tag
  is set on the appliance"): the ECOS console registration's Site
  argument becomes the discovered row's ``applianceInfo.site``
  (live-verified on approved rows: Pittsgrove2 / Orlando1 / yoder,
  probe 4; the Orchestrator exposes NO write that sets it, probe 10).
  The registration line is therefore positional and the tag rides
  LAST: ``system registration <KEY> "<Account Name>" <group> <TAG>``
  — key FIRST, quoted account name second (pitfalls #21).
- Console ports are per-start and change every boot — re-read from
  ``ps -eo args | grep qemu_wrapper`` every run, never cached
  (pitfalls #3, probe 16); the ps line carries ``-t <node name> ...
  -C <port>``.
- A console sits at a FreeBSD-style ``<hostname> login:`` prompt
  (probe 11).  A FACTORY EC-V accepts ``admin``/``admin`` until
  enrollment (pitfalls #21); on rejection the stage stops after two
  attempts with a loud refusal — it never guesses credentials.
- ``GET /appliance/discovered`` both reads AND triggers a server-side
  discovery refresh before returning (probe 1) — a read with a
  documented side effect, acceptable at the 15 s poll cadence.
- [Live 2026-12-11, ORO1 build 66cfa922 — FALSE NEGATIVE] the poll
  must check the APPROVED list too: ec01 was registered, auto-applied
  and APPROVED out of ``/appliance/discovered`` BEFORE the poll began
  (apply 19:16:26, poll 19:18:28-19:28:28) and a discovery-only poll
  burned its whole budget reporting "never discovered" for a box that
  was already approved; ec02, still in discovered, matched fine.  A tag
  found in EITHER list counts.
- ``show system registration`` ECHOES the account key (pitfalls #21):
  its output is redacted before anything is recorded, and only
  booleans are ever written (spec R8).

Echo suppression is MANDATORY (spec §2.3, pitfalls #18): the
registration line is built in-process, sent, and every echoed line
containing ``system registration`` is dropped from captured output
before anything is logged — whitespace-normalized, never exact-match —
and any >=16-char alnum token is redacted outright.

Idempotency (spec §4): a discovery row already carrying the tag means
ZERO console writes (the console is never opened for that appliance);
a console that already shows the expected tag skips the registration
line (``already_registered: true``) ONLY when the Orchestrator also
holds a row carrying the tag — a console tag with NO Orchestrator row
is a STALE registration (the row was deleted underneath; the appliance
re-phones-home tagless under a fresh nePk) and the stage takes the
clear path instead of skipping.  A console showing a DIFFERENT
tag takes the documented clear path — ``no system registration`` —
then re-sets (empty-string args are rejected by ECOS, so the line
builder omits trailing empty tokens and the stage refuses loudly
when the group token is empty: the tag rides positionally after it).

Seams (the ``eve_lab.ssh_connect`` pattern — module-level,
monkeypatched by the test suite; the root conftest socket fence stays
untouched and no test ever opens a socket):

- :func:`ssh_exec` — the read-only ``ps`` port discovery (delegates
  to :func:`eve_start.ssh_exec`, one ssh implementation in the repo).
- :func:`open_console` — the telnet console session (default: the
  IAC-aware in-repo :class:`pipeline.telnet_console.TelnetConsole`).
- R1/R9 ride :meth:`StageIO.call` -> the shared
  ``pipeline.http.urllib_transport`` seam.

Calibration caveat (spec §0.1, first live run): the tag mechanism is
the operator-confirmed hypothesis; the FIRST LIVE RUN is the
end-to-end calibration — if a discovered row's ``applianceInfo.site``
does not equal the derived tag, the stage STOPS and reports the
observed non-secret fields instead of approving (approval is
``orch_group``'s job anyway; a hostname-matched row with a different
site is reported as a calibration failure, never matched as success).

Dry run (zero calls, byte-identical across runs): writes
``out/ecv-register-plan.json`` — the registration plan derived from
the context alone (tags, console sequence, poll budgets, calibration
caveat).  Execute writes the same plan plus
``out/ecv-register-execute.json`` after the live work.
"""
from __future__ import annotations

import json
import math
import os
import re
import tempfile
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Sequence

from ..ctx import (
    TRADITIONAL_HA_CLUSTER_PROFILE, Appliance, BuildContext,
)
from app import storage

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult
from .eve_start import _NAME_RE
from .orch_deploy import _MAC_RE

if TYPE_CHECKING:  # pragma: no cover - annotation-only, keeps dry-run light
    from ..http import CallLedger as CallLedgerLike

STAGE = "ecv_register"
MANUAL_RECOVERY_MESSAGE = (
    "The row was left untouched. Manual recovery: confirm in the Orchestrator "
    "whether this discovered row is a stale pre-assignment row owned by this "
    "site instance; if it is, deny or remove that discovered row and rerun the "
    "build. If it belongs to another site or ownership is uncertain, leave it "
    "untouched and resolve the tag/identity collision before rerunning."
)

#: Discovery poll (spec §3): 15 s cadence, 10 min TOTAL budget shared by
#: every appliance still pending.  Each GET triggers a server-side
#: discovery refresh (documented side effect — probe 1).
DISCOVERY_POLL_INTERVAL_S = 15.0
DISCOVERY_POLL_BUDGET_S = 600.0

#: Per-read console timeout (paced, short waits — the console is
#: already booted; eve_start proved it sits at a login prompt).
CONSOLE_READ_TIMEOUT_S = 20.0
#: A fresh EC-V can take longer to respond after login input.
LOGIN_RESPONSE_TIMEOUT_S = 60.0
#: Paced writes (spec R5: "short, paced writes").
CONSOLE_PACE_S = 1.0

#: Console landmarks.  CALIBRATED LIVE 2026-12-08 on EC-V 9.6.4.1
#: (consoles 57113/36539, runs 144711Z-1650Z + direct probes):
#: - factory admin/admin lands at the OPERATOR prompt
#:   ``silverpeak-xxxxxx > ``;
#: - ``enable`` (no password on factory) escalates to the PRIVILEGED
#:   prompt ``silverpeak-xxxxxx #``;
#: - ``configure terminal`` exists ONLY at privileged, entering
#:   ``...(config) #`` — at operator it is Unrecognized;
#: - ``show system registration`` exists ONLY at privileged and
#:   prints tab-separated fields (``Appliance Site Name:\t<site>``);
#: - a console may ALSO attach already-authenticated (an earlier
#:   session's login persists on the guest tty): the login path
#:   adopts that state instead of dying on a missing ``login:``.
LOGIN_PROMPT = "login:"
PASSWORD_PROMPT = "Password:"
#: The operator prompt landmark (live: "silverpeak-9dff98 > ").
PROMPT_OP = "> "
#: Configure-mode landmarks, including the compact form on older consoles.
PROMPT_CONF = "(config) #"
PROMPT_CONF_COMPACT = "(config)#"
#: The privileged prompt landmark also occurs at the end of PROMPT_CONF,
#: so configure-mode detection must take precedence.
PROMPT_PRIV = " #"
#: Every console read is bounded by whichever prompt the console is
#: at (operator, configure, or privileged).
READ_PROMPTS = [PROMPT_OP, PROMPT_CONF, PROMPT_CONF_COMPACT, PROMPT_PRIV]

#: [2026-12-08 live evidence] The show's Appliance Site field settles
#: only AFTER the appliance completes its portal handshake — both live
#: writes stuck, both immediate verifies (~2s later) false-negatived,
#: and a probe minutes later showed the tag set on both boxes.  The
#: verify therefore RETRIES within this budget before refusing.
REGISTRATION_SETTLE_BUDGET_S = 300.0
REGISTRATION_SETTLE_INTERVAL_S = 15.0

#: Credential doctrine (pitfalls #21): a fresh EC-V accepts admin/admin
#: UNTIL enrollment.  Post-enrollment the console password is UNKNOWABLE by
#: design (the Orchestrator-held tree value is not a usable console secret),
#: so enrolled boxes must never be opened on console.  Cold-path rejection
#: stops after two factory attempts — never guess another credential.
CONSOLE_USER = "admin"
CONSOLE_PASSWORD = "admin"
#: The factory-credential ladder's own bound (AC7, UNCHANGED): a
#: rejection is retried ONCE, then the stage stops loudly.  A wrong
#: password is NEVER retried by :data:`LOGIN_ATTEMPTS` below — no
#: third attempt, no guessing, no other credential.
FACTORY_ATTEMPTS = 2

#: [LIVE — run 7ec22e73, 2026-12-13 00:46:02] bounded retry for the
#: TRANSIENT no-prompt class only.  mac_assign PASSED end to end (both
#: boxes: 4 writes, rebooted, verified) and ecv_register opened the
#: SAME port 22 s later — right inside the box's post-reboot console
#: transition (getty re-init / a second config-boot), where the console
#: printed build/version text instead of a prompt and every prompt read
#: timed out.  The box was probed stable at ``login:`` minutes later,
#: so this is a transient console STATE, never a payload bug and never
#: a credential verdict: each attempt re-opens the console FRESH and
#: waits this long between attempts so a booting box can progress.
LOGIN_ATTEMPTS = 4
LOGIN_RETRY_INTERVAL_S = 5.0

#: A fresh EC-V reports serial 000000000000 until the Cloud Portal
#: assigns one at registration — such a row is SEEN but never usable
#: as success (spec R9; serial-matching would collapse every appliance
#: onto the first discovered row).
ZERO_SERIAL = "000000000000"

#: Echo suppression (spec §2.3, pitfalls #18): whitespace-normalized,
#: never exact-match — "  system   registration  …" must drop too.
_ECHO_LINE_RE = re.compile(r"system\s+registration", re.IGNORECASE)
#: Any >=16-char alnum token (an account key is 32 ch alnum, probe 2).
_ALNUM16_RE = re.compile(r"[A-Za-z0-9]{16,}")

#: The qemu_wrapper ps line: ``… -t <node name> … -C <port>`` (probe 16).
_PS_NAME_RE = re.compile(r"-t\s+(\S+)")
_PORT_RE = re.compile(r"-C\s+(\d+)")

#: ECOS rejects empty-string arguments (``Unrecognized command ""``);
#: trailing empty tokens are omitted, never sent as ``""`` (spec §1.2
#: group/site note).  The tag rides positionally AFTER the group, so
#: an empty group with a needed tag is a loud refusal, not a guess.
_UNRECOGNIZED_RE = re.compile(r"unrecognized", re.IGNORECASE)


# ------------------------------------------------------------- plan (pure)
def _registration_plan(ctx: BuildContext, tags: dict[str, str]) -> dict[str, Any]:
    """The dry-run registration plan — context-derived, zero network,
    deterministic bytes."""
    return {
        "site": ctx.code,
        "appliances": list(ctx.appliances),
        "expected_tags": dict(tags),
        "tag_source": ("manifest appliance_tags override > CODE-EC0n "
                       "default (shared BuildContext.expected_tags)"),
        "account_config": {
            "path": "/spPortal/config",
            "note": ("fetched in-process only — registration.key / "
                     "registration.account never recorded, printed, or "
                     "written; CLOUD_PORTAL_ACCOUNT_KEY is set into the "
                     "environment right after the fetch so scrub() blanks "
                     "it in every downstream string"),
        },
        "console_sequence": [
            "login admin (factory admin/admin; 2 attempts max, then a "
            "loud refusal — no guessing)",
            "show system registration (pre-check: skip every write when "
            "the expected tag is already set)",
            "configure terminal",
            'system registration <CLOUD_PORTAL_ACCOUNT_KEY> '
            '"<CLOUD_PORTAL_ACCOUNT>" <group> <TAG>',
            "write memory",
            "show system registration (verify — output redacted, "
            "booleans only)",
        ],
        "echo_suppression": ("every echoed line containing 'system "
                             "registration' is dropped before anything is "
                             "logged (whitespace-normalized); >=16-char "
                             "alnum tokens redacted; show output is never "
                             "recorded verbatim"),
        "console_port_discovery": (
            "ps -eo args | grep qemu_wrapper -> -t <name> -C <port> "
            "(re-read every run, never cached — ports change every start)"
        ),
        "discovery_poll": {
            "path": "/appliance/discovered",
            "match": ("applianceInfo.site == TAG (case-insensitive) AND "
                      "serial != 000000000000 — a zero-serial row is seen "
                      "but never treated as success; a hostname-matched "
                      "row with a different site is a CALIBRATION stop, "
                      "never a match"),
            "interval_s": DISCOVERY_POLL_INTERVAL_S,
            "budget_s": DISCOVERY_POLL_BUDGET_S,
            "side_effect": ("every GET triggers a server-side discovery "
                            "refresh before returning (read with a "
                            "documented side effect)"),
        },
        "calibration": ("the tag mechanism (registration Site arg -> "
                        "applianceInfo.site) is the operator-confirmed "
                        "hypothesis; the FIRST LIVE RUN is the end-to-end "
                        "calibration — if a discovered row's "
                        "applianceInfo.site != the derived tag, STOP and "
                        "report instead of approving"),
        "env_required": ["ORCH_HOST", "ORCH_API_KEY", "EVE_HOST",
                         "EVE_SSH_USER", "EVE_SSH_KEY"],
    }


# ----------------------------------------------------- redaction (pure)
def redact_console_text(text: str) -> str:
    """Echo suppression for captured console output (spec §2.3, R6/R8).

    Whitespace-normalized BEFORE matching (pitfalls #18): every line
    containing ``system registration`` (in any spacing) is dropped,
    then any >=16-char alnum token is blanked — the account key (32 ch
    alnum, probe 2) can never survive a capture.  Never raises.
    """
    kept: list[str] = []
    for raw_line in str(text).splitlines():
        line = " ".join(raw_line.split())
        if not line or _ECHO_LINE_RE.search(line):
            continue
        kept.append(_ALNUM16_RE.sub("<REDACTED>", line))
    return "\n".join(kept)


def registration_line(key: str, account: str, group: str, tag: str) -> str:
    """The ECOS registration command — key FIRST, quoted account second,
    then the positional group + site TAG (pitfalls #21, spec R6).

    ECOS rejects empty-string arguments, so trailing empty tokens are
    omitted rather than sent as ``""``.  The tag rides positionally
    AFTER the group: a needed tag with an empty group cannot be
    expressed safely and raises instead of guessing.

    Every token is stripped and a whitespace-only token normalizes to
    empty, so a portal that answers ``" "`` for the group can never
    emit a whitespace token into the command line.
    """
    key = key.strip()
    account = account.strip()
    group = group.strip()
    tag = tag.strip()
    args = [key, f'"{account}"']
    if group:
        args.append(group)
    if tag:
        if not group:
            raise ValueError(
                "cannot build the registration line: the Site TAG rides "
                "positionally after the group argument, but the Cloud "
                "Portal group is empty (ECOS rejects \"\" arguments, so "
                "omitting the group would put the TAG in the group "
                "position) — set the Cloud Portal group first"
            )
        args.append(tag)
    return "system registration " + " ".join(args)


def _registration_state(show_text: str, tag: str) -> tuple[bool, bool, str | None]:
    """Booleans from (already redacted) ``show system registration``
    output — the ONLY thing ever recorded from it (spec R8).

    Returns ``(registered, tag_matches, observed_tag)``:

    - ``tag_matches`` — the expected TAG appears in the output;
    - ``registered`` — a registration exists at all: the show output
      echoes the account key, which survives only as the ``<REDACTED>``
      placeholder after redaction;
    - ``observed_tag`` — ANY non-empty site value the output names.
      A different tag feeds the wrong-tag clear path; the SAME tag
      feeds the STALE clear path ([ALP1 fc9e9697, 2026-12-10]: a
      console tag with no Orchestrator row is re-registered —
      ``no system registration`` before the re-set).

    Live shape (2026-12-08, EC-V 9.6.4.1): the show prints tab-separated
    fields — ``Appliance Site Name:\\t<site>`` — read at the privileged
    prompt; the readings tolerate both that and label-colon styles.
    """
    redacted = redact_console_text(show_text)
    lowered = redacted.lower()
    tag_matches = tag.strip().lower() in lowered
    registered = tag_matches or "<redacted>" in lowered
    observed: str | None = None
    match = re.search(r"site(?:\s+name)?\s*[:=][ \t]*(\S+)", lowered)
    if match:
        value = match.group(1)
        if value:
            observed = value.upper()
    return registered, tag_matches, observed


# ------------------------------------------------------------ row matching
def _row_site(row: dict[str, Any]) -> str:
    info = row.get("applianceInfo")
    return str((info or {}).get("site") or "").strip() if isinstance(info, dict) else ""


def _normalized_tag(tag: Any) -> str:
    return str(tag or "").strip().upper()


def _captured_identities(ctx: BuildContext, tag: str) -> list[dict[str, Any]]:
    normalized = _normalized_tag(tag)
    return [identity
            for key, identities in ctx.mac_assigned_identities.items()
            if _normalized_tag(key) == normalized
            for identity in identities
            if identity.get("mac_change_confirmed", True) is True]


def _row_hostname(row: dict[str, Any]) -> str:
    info = row.get("applianceInfo")
    return str((info or {}).get("hostname") or "").strip() if isinstance(info, dict) else ""


def _row_serial(row: dict[str, Any]) -> str:
    info = row.get("applianceInfo")
    return str((info or {}).get("serial") or "").strip() if isinstance(info, dict) else ""


InstanceBoundary = tuple[Path, str, float, dict[str, Any]]


def _read_instance_boundary(ctx: BuildContext) -> InstanceBoundary | None:
    """Read the immutable saved-site creation boundary, if one exists."""
    manifest_path = getattr(ctx, "manifest_path", None)
    if manifest_path is None:
        return None
    sidecar = Path(manifest_path).parent / ".instances" / f"{ctx.code}.json"
    try:
        with sidecar.open(encoding="utf-8") as handle:
            record = json.load(handle)
    except FileNotFoundError:
        manifest = Path(manifest_path)
        if manifest.parent.name == "sites" and manifest.name == f"{ctx.code}.json":
            raise ValueError(f"missing site instance sidecar {sidecar}")
        return None
    except OSError as exc:
        raise ValueError(
            f"site instance sidecar {sidecar} is unreadable: {exc}") from exc
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError(
            f"site instance sidecar {sidecar} has invalid JSON or encoding: "
            f"{exc}") from exc

    if not isinstance(record, dict):
        raise ValueError(
            f"site instance sidecar {sidecar} must contain a JSON object")
    if not isinstance(record.get("instance_id"), str) or not record["instance_id"].strip():
        raise ValueError(
            f"site instance sidecar {sidecar} is missing a string instance_id")
    created_utc = record.get("created_utc")
    if not isinstance(created_utc, str):
        raise ValueError(
            f"site instance sidecar {sidecar} is missing string created_utc")
    try:
        created = datetime.fromisoformat(
            created_utc.replace("Z", "+00:00"))
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        created_epoch = created.timestamp()
        if not math.isfinite(created_epoch):
            raise ValueError("created_utc does not resolve to a finite timestamp")
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(
            f"site instance sidecar {sidecar} has unparseable "
            f"created_utc {created_utc!r}: {exc}") from exc
    return sidecar, created_utc, created_epoch, record


def _saved_recovery_boundary(ctx: BuildContext) -> InstanceBoundary | None:
    manifest = getattr(ctx, "manifest_path", None)
    if (manifest is None or Path(manifest).parent.name != "sites"
            or Path(manifest).name != f"{ctx.code}.json"):
        return None
    return _read_instance_boundary(ctx)


def _recovery_journal(record: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    journal = record.get("mac_assignment_recovery", {})
    if not isinstance(journal, dict):
        raise ValueError("invalid mac_assignment_recovery in site instance sidecar")
    for tag, identities in journal.items():
        if (not isinstance(tag, str) or not tag.strip()
                or not isinstance(identities, list) or not identities):
            raise ValueError("invalid mac_assignment_recovery entry in site instance sidecar")
        for identity in identities:
            if (not isinstance(identity, dict)
                    or set(identity) - {"id", "serial", "portalObjectId",
                                        "mac_change_confirmed"}
                    or not isinstance(identity.get("id"), str)
                    or not isinstance(identity.get("serial"), str)
                    or not identity["serial"].strip()
                    or ("portalObjectId" in identity
                        and not isinstance(identity["portalObjectId"], str))
                    or ("mac_change_confirmed" in identity
                        and not isinstance(identity["mac_change_confirmed"], bool))):
                raise ValueError("invalid mac_assignment_recovery identity in site instance sidecar")
    return journal


def _recovery_confirmed_at(record: dict[str, Any]) -> dict[str, float]:
    boundaries = record.get("mac_assignment_recovery_confirmed_at", {})
    if not isinstance(boundaries, dict):
        raise ValueError("invalid mac_assignment_recovery_confirmed_at in site instance sidecar")
    for tag, timestamp in boundaries.items():
        if (not isinstance(tag, str) or not tag.strip()
                or tag != _normalized_tag(tag)
                or isinstance(timestamp, bool)
                or not isinstance(timestamp, (int, float))
                or not math.isfinite(timestamp) or timestamp <= 0):
            raise ValueError("invalid mac_assignment_recovery_confirmed_at entry in site instance sidecar")
    return boundaries


def _unverified_mac_assignments(record: dict[str, Any]) -> dict[str, str]:
    markers = record.get("mac_assignment_unverified", {})
    if not isinstance(markers, dict) or any(
            not isinstance(tag, str) or not tag or tag != _normalized_tag(tag)
            or value not in ("pending", "confirmed")
            for tag, value in markers.items()):
        raise ValueError("invalid mac_assignment_unverified in site instance sidecar")
    return markers


def _pending_mac_assignments(record: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    pending = record.get("mac_assignment_pending", {})
    if not isinstance(pending, dict):
        raise ValueError("invalid mac_assignment_pending in site instance sidecar")
    for tag, identities in pending.items():
        if (not isinstance(tag, str) or not tag or tag != _normalized_tag(tag)
                or not isinstance(identities, list)):
            raise ValueError("invalid mac_assignment_pending entry in site instance sidecar")
        if identities:
            _recovery_journal({"mac_assignment_recovery": {tag: identities}})
            if any("mac_change_confirmed" in identity for identity in identities):
                raise ValueError("invalid mac_assignment_pending identity in site instance sidecar")
    return pending


def _mac_assignment_mappings(record: dict[str, Any], field: str) -> dict[str, dict[str, str]]:
    mappings = record.get(field, {})
    if not isinstance(mappings, dict):
        raise ValueError(f"invalid {field} in site instance sidecar")
    for tag, mapping in mappings.items():
        if (not isinstance(tag, str) or not tag or tag != _normalized_tag(tag)
                or not isinstance(mapping, dict) or not mapping
                or any(not isinstance(name, str) or not name or name != name.strip()
                       or not isinstance(mac, str) or not _MAC_RE.fullmatch(mac)
                       for name, mac in mapping.items())):
            raise ValueError(f"invalid {field} entry in site instance sidecar")
    return mappings


def _write_instance_record(ctx: BuildContext, path: Path,
                           record: dict[str, Any]) -> None:
    snap = getattr(ctx, "writeback_snapshot", None)
    manifest = getattr(ctx, "manifest_path", None)
    guarded = (snap is not None and manifest is not None
               and Path(manifest).parent.name == "sites"
               and Path(manifest).name == f"{snap.code}.json"
               and Path(manifest).resolve() == snap.path
               and path.resolve() == snap.root / "sites" / ".instances" / f"{snap.code}.json")
    with storage.guard(snap.root, snap.code) if guarded else nullcontext():
        if guarded:
            current = storage.Snapshot.read(snap.path, snap.code)
            if current.manifest != snap.manifest:
                raise storage.SiteConflict(
                    f"concurrent manifest change for site {snap.code}")
            if current.instance != snap.instance:
                raise storage.SiteConflict(
                    f"concurrent instance-sidecar change for site {snap.code}")
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                             prefix=f".{path.name}.", delete=False) as handle:
                tmp_path = Path(handle.name)
                json.dump(record, handle, indent=2, sort_keys=True)
                handle.write("\n")
            tmp_path.replace(path)
        except OSError as exc:
            raise ValueError(f"cannot write site instance sidecar {path}: {exc}") from exc
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        if guarded:
            try:
                ctx.writeback_snapshot = storage.Snapshot.read(snap.path, snap.code)
            except (OSError, ValueError) as exc:
                raise ValueError(
                    f"site instance sidecar {path} was written but cannot refresh "
                    f"manifest writeback snapshot: {exc}") from exc


def _current_recovery_boundary(
        ctx: BuildContext, boundary: InstanceBoundary | None) -> InstanceBoundary | None:
    manifest = getattr(ctx, "manifest_path", None)
    if (manifest is None or Path(manifest).parent.name != "sites"
            or Path(manifest).name != f"{ctx.code}.json"):
        return None
    current = _saved_recovery_boundary(ctx)
    if boundary is not None and (current is None
            or current[3]["instance_id"] != boundary[3]["instance_id"]):
        raise ValueError(f"site instance sidecar {boundary[0]} changed during recovery")
    return current


def load_mac_assignment_evidence(
        ctx: BuildContext, boundary: InstanceBoundary | None = None) -> set[str]:
    current = _current_recovery_boundary(ctx, boundary)
    if current is None:
        return set()
    journal = _recovery_journal(current[3])
    _recovery_confirmed_at(current[3])
    ctx.mac_assignment_unverified_tags.update(_unverified_mac_assignments(current[3]))
    ctx.mac_assignment_pending = _pending_mac_assignments(current[3])
    ctx.mac_assignment_intended = _mac_assignment_mappings(current[3], "mac_assignment_intended")
    ctx.mac_assignment_durable = _mac_assignment_mappings(current[3], "mac_assignment_durable")
    confirmed_tags: set[str] = set()
    for tag, identities in journal.items():
        for identity in identities:
            if identity.get("mac_change_confirmed") is True:
                captured = {key: value for key, value in identity.items()
                            if key != "mac_change_confirmed"}
                existing = ctx.mac_assigned_identities.setdefault(tag, [])
                if captured not in existing:
                    existing.append(captured)
                ctx.mac_assigned_tags.add(tag)
                confirmed_tags.add(_normalized_tag(tag))
    return confirmed_tags


def start_mac_assignment(ctx: BuildContext, tag: str,
                         identities: list[dict[str, Any]],
                         boundary: InstanceBoundary | None = None, *,
                         intended: dict[str, str]) -> None:
    normalized = _normalized_tag(tag)
    _mac_assignment_mappings({"mac_assignment_intended": {normalized: intended}},
                             "mac_assignment_intended")
    current = _current_recovery_boundary(ctx, boundary)
    if current is None:
        is_new = normalized not in ctx.mac_assignment_pending
        ctx.mac_assignment_pending.setdefault(normalized, [dict(i) for i in identities])
        ctx.mac_assignment_intended[normalized] = dict(intended)
        ctx.mac_assignment_durable.pop(normalized, None)
        if is_new and not identities:
            mark_mac_assignment_unverified(ctx, tag, boundary, confirmed=False)
        return
    path, _created, _epoch, record = current
    pending = _pending_mac_assignments(record)
    journal = _recovery_journal(record)
    _recovery_confirmed_at(record)
    intended_mappings = _mac_assignment_mappings(record, "mac_assignment_intended")
    durable = _mac_assignment_mappings(record, "mac_assignment_durable")
    if normalized not in pending and identities:
        merged = list(journal.get(tag, []))
        for identity in identities:
            if "mac_change_confirmed" in identity:
                raise ValueError("confirmation is not permitted in pre-write evidence")
            if not any({key: value for key, value in entry.items()
                        if key != "mac_change_confirmed"} == identity for entry in merged):
                merged.append(dict(identity))
        journal[tag] = merged
        record["mac_assignment_recovery"] = journal
        _recovery_journal(record)
    elif normalized not in pending:
        markers = _unverified_mac_assignments(record)
        if markers.get(normalized) != "confirmed":
            markers[normalized] = "pending"
        record["mac_assignment_unverified"] = markers
    pending.setdefault(normalized, [dict(identity) for identity in identities])
    record["mac_assignment_pending"] = pending
    intended_mappings[normalized] = dict(intended)
    record["mac_assignment_intended"] = intended_mappings
    durable.pop(normalized, None)
    if durable:
        record["mac_assignment_durable"] = durable
    else:
        record.pop("mac_assignment_durable", None)
    _pending_mac_assignments(record)
    _write_instance_record(ctx, path, record)
    ctx.mac_assignment_pending = pending
    ctx.mac_assignment_intended = intended_mappings
    ctx.mac_assignment_durable = durable
    if not identities and normalized in _unverified_mac_assignments(record):
        ctx.mac_assignment_unverified_tags[normalized] = record["mac_assignment_unverified"][normalized]


def mark_mac_assignment_durable(ctx: BuildContext, tag: str,
                                macs: dict[str, str],
                                boundary: InstanceBoundary | None = None) -> None:
    normalized = _normalized_tag(tag)
    _mac_assignment_mappings({"mac_assignment_durable": {normalized: macs}},
                             "mac_assignment_durable")
    current = _current_recovery_boundary(ctx, boundary)
    pending = (_pending_mac_assignments(current[3]) if current is not None
               else ctx.mac_assignment_pending)
    if normalized not in pending:
        raise ValueError(f"missing pending MAC assignment for tag {normalized}")
    if current is not None:
        path, _created, _epoch, record = current
        durable = _mac_assignment_mappings(record, "mac_assignment_durable")
        durable[normalized] = dict(macs)
        record["mac_assignment_durable"] = durable
        _write_instance_record(ctx, path, record)
        ctx.mac_assignment_durable = durable
    else:
        ctx.mac_assignment_durable[normalized] = dict(macs)


def finish_mac_assignment(ctx: BuildContext, tag: str,
                          boundary: InstanceBoundary | None = None) -> None:
    normalized = _normalized_tag(tag)
    current = _current_recovery_boundary(ctx, boundary)
    pending = (_pending_mac_assignments(current[3]) if current is not None
               else ctx.mac_assignment_pending)
    if normalized not in pending:
        raise ValueError(f"missing pending MAC assignment for tag {normalized}")
    identities = pending[normalized]
    if current is not None:
        path, _created, _epoch, record = current
        journal = _recovery_journal(record)
        boundaries = _recovery_confirmed_at(record)
        if identities:
            for identity in identities:
                matches = [entry for key, entries in journal.items()
                           if _normalized_tag(key) == normalized
                           for entry in entries
                           if {k: v for k, v in entry.items()
                               if k != "mac_change_confirmed"} == identity]
                if not matches:
                    raise ValueError(f"missing pending MAC assignment evidence for tag {normalized}")
                for entry in matches:
                    entry["mac_change_confirmed"] = True
            confirmed_at = time.time()
            if not math.isfinite(confirmed_at) or confirmed_at <= 0:
                raise ValueError("invalid MAC assignment confirmation time")
            boundaries[normalized] = confirmed_at
            record["mac_assignment_recovery_confirmed_at"] = boundaries
        else:
            markers = _unverified_mac_assignments(record)
            markers[normalized] = "confirmed"
            record["mac_assignment_unverified"] = markers
        del pending[normalized]
        if pending:
            record["mac_assignment_pending"] = pending
        else:
            record.pop("mac_assignment_pending", None)
        for field in ("mac_assignment_intended", "mac_assignment_durable"):
            mappings = _mac_assignment_mappings(record, field)
            mappings.pop(normalized, None)
            if mappings:
                record[field] = mappings
            else:
                record.pop(field, None)
        _write_instance_record(ctx, path, record)
        ctx.mac_assignment_pending = pending
        load_mac_assignment_evidence(ctx, boundary)
    else:
        del pending[normalized]
        ctx.mac_assignment_intended.pop(normalized, None)
        ctx.mac_assignment_durable.pop(normalized, None)
        if identities:
            ctx.mac_assigned_tags.add(tag)
            existing = ctx.mac_assigned_identities.setdefault(tag, [])
            for identity in identities:
                if identity not in existing:
                    existing.append(dict(identity))
        else:
            ctx.mac_assignment_unverified_tags[normalized] = "confirmed"


def mark_mac_assignment_unverified(
        ctx: BuildContext, tag: str,
        boundary: InstanceBoundary | None = None, *,
        confirmed: bool = True) -> None:
    normalized = _normalized_tag(tag)
    state = "confirmed" if confirmed else "pending"
    current = _current_recovery_boundary(ctx, boundary)
    if current is not None:
        path, _created, _epoch, record = current
        markers = _unverified_mac_assignments(record)
        if markers.get(normalized) == "confirmed":
            state = "confirmed"
        if markers.get(normalized) != state:
            markers[normalized] = state
            record["mac_assignment_unverified"] = markers
            _write_instance_record(ctx, path, record)
    elif ctx.mac_assignment_unverified_tags.get(normalized) == "confirmed":
        state = "confirmed"
    ctx.mac_assignment_unverified_tags[normalized] = state


def persist_mac_assignment_evidence(
        ctx: BuildContext, tag: str, identities: list[dict[str, Any]],
        boundary: InstanceBoundary | None = None) -> None:
    current = _current_recovery_boundary(ctx, boundary)
    if current is None or not identities:
        return
    path, _created, _epoch, record = current
    journal = _recovery_journal(record)
    _recovery_confirmed_at(record)
    merged = list(journal.get(tag, []))
    for identity in identities:
        if "mac_change_confirmed" in identity:
            raise ValueError("confirmation is not permitted in pre-write evidence")
        if not any({key: value for key, value in entry.items()
                    if key != "mac_change_confirmed"} == identity
                   for entry in merged):
            merged.append(dict(identity))
    journal[tag] = merged
    record["mac_assignment_recovery"] = journal
    _recovery_journal(record)
    _write_instance_record(ctx, path, record)


def confirm_mac_assignment_evidence(
        ctx: BuildContext, tag: str,
        boundary: InstanceBoundary | None = None, *,
        identities: list[dict[str, Any]] | None = None) -> None:
    current = _current_recovery_boundary(ctx, boundary)
    if current is None:
        return
    path, _created, _epoch, record = current
    journal = _recovery_journal(record)
    boundaries = _recovery_confirmed_at(record)
    matching = [key for key in journal
                if _normalized_tag(key) == _normalized_tag(tag)]
    if not matching:
        return
    changed = False
    for key in matching:
        for identity in journal[key]:
            captured = {field: value for field, value in identity.items()
                        if field != "mac_change_confirmed"}
            if (identity.get("mac_change_confirmed") is not True
                    and (identities is None or captured in identities)):
                identity["mac_change_confirmed"] = True
                changed = True
    if changed:
        confirmed_at = time.time()
        if not math.isfinite(confirmed_at) or confirmed_at <= 0:
            raise ValueError("invalid MAC assignment confirmation time")
        boundaries[_normalized_tag(tag)] = confirmed_at
        record["mac_assignment_recovery_confirmed_at"] = boundaries
        _write_instance_record(ctx, path, record)
    load_mac_assignment_evidence(ctx, boundary)


def clear_mac_assignment_evidence(
        ctx: BuildContext, tag: str,
        boundary: InstanceBoundary | None = None, *,
        confirmed_only: bool = False) -> None:
    current = _current_recovery_boundary(ctx, boundary)
    if current is None:
        return
    path, _created, _epoch, record = current
    journal = _recovery_journal(record)
    boundaries = _recovery_confirmed_at(record)
    matching_keys = [key for key in journal
                     if _normalized_tag(key) == _normalized_tag(tag)]
    if not matching_keys:
        return
    for key in matching_keys:
        if confirmed_only:
            journal[key] = [identity for identity in journal[key]
                            if identity.get("mac_change_confirmed") is not True]
            if journal[key]:
                continue
        del journal[key]
    if journal:
        record["mac_assignment_recovery"] = journal
    else:
        record.pop("mac_assignment_recovery", None)
    if not any(identity.get("mac_change_confirmed") is True
               for key, identities in journal.items()
               if _normalized_tag(key) == _normalized_tag(tag)
               for identity in identities):
        boundaries.pop(_normalized_tag(tag), None)
    if boundaries:
        record["mac_assignment_recovery_confirmed_at"] = boundaries
    else:
        record.pop("mac_assignment_recovery_confirmed_at", None)
    _write_instance_record(ctx, path, record)


def _normalized_identity(value: Any) -> str:
    return str(value or "").strip().casefold()


def _valid_serial(value: Any) -> bool:
    serial = _normalized_identity(value)
    return bool(serial and serial.strip("0"))


def _pinned_devices(ctx: BuildContext, record: dict[str, Any]
                    ) -> dict[str, list[dict[str, Any]]]:
    pins: dict[str, list[dict[str, Any]]] = {}
    precise = record.get("instance_devices")
    if precise is not None:
        if not isinstance(precise, dict):
            raise ValueError("invalid instance_devices in site instance sidecar")
        for appliance, pin in precise.items():
            if not isinstance(pin, dict):
                raise ValueError(f"invalid pinned device for {appliance}")
            pins.setdefault(str(appliance).lower(), []).append(pin)
    deployed = record.get("deployed_devices")
    if deployed is not None:
        if not isinstance(deployed, list):
            raise ValueError("invalid deployed_devices in site instance sidecar")
        for device in deployed:
            if not isinstance(device, (list, tuple)) or len(device) < 3:
                raise ValueError("invalid deployed device in site instance sidecar")
            ne_pk, serial, hostname = device[:3]
            pins.setdefault("", [])
            for appliance in ctx.appliances:
                if _normalized_identity(hostname) == _normalized_identity(
                        ctx.hostnames[appliance]):
                    pin = {"serial": serial}
                    if _normalized_identity(ne_pk):
                        pin["nePk"] = ne_pk
                    pins.setdefault(appliance, []).append(pin)
    return pins


def _recorded_appliance_identities(
        payload: dict[str, Any], appliance: Appliance
        ) -> list[dict[str, Any]]:
    """Read only explicitly named per-appliance identity from build data."""
    found: list[dict[str, Any]] = []
    identity_keys = ("identity", "device_identity", "deviceIdentity",
                     "applianceInfo")

    def add(value: Any) -> None:
        if not isinstance(value, dict):
            return
        identity = dict(value)
        for key in identity_keys:
            nested = value.get(key)
            if isinstance(nested, dict):
                identity = {**nested, **identity}
                break
        if any(key in identity for key in ("serial", "nePk", "portalObjectId")):
            found.append(identity)

    def add_named(value: Any) -> None:
        if isinstance(value, list):
            for entry in value:
                if (isinstance(entry, dict)
                        and str(entry.get("appliance", entry.get("name", "")))
                        .casefold() == appliance.casefold()):
                    add(entry)
        elif isinstance(value, dict):
            entry = value.get(appliance)
            if entry is None:
                entry = next((item for key, item in value.items()
                              if str(key).casefold() == appliance.casefold()),
                             None)
            add(entry)

    add_named(payload.get("appliances"))
    for key in ("instance_devices", "appliance_identities",
                "device_identities", "devices"):
        add_named(payload.get(key))
    for key in identity_keys:
        value = payload.get(key)
        if isinstance(value, dict) and any(
                str(name).casefold() == appliance.casefold()
                for name in value):
            add_named(value)
    return found


def _ecv_execute_artifact_paths(record: dict[str, Any],
                                out_dir: Path) -> list[Path]:
    """Resolve the EC-V execute artifact paths actually recorded by a build."""
    raw_paths: list[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                if isinstance(item, str):
                    if Path(item).name == "ecv-register-execute.json":
                        raw_paths.append(item)
                elif isinstance(item, dict):
                    collect(item.get("artifacts"))
        elif isinstance(value, dict):
            collect(value.get("artifacts"))

    collect(record.get("artifacts"))
    stages = record.get("stages")
    if isinstance(stages, list):
        for stage in stages:
            if (isinstance(stage, dict)
                    and stage.get("name") == STAGE):
                collect(stage.get("artifacts"))

    paths: list[Path] = []
    for raw in raw_paths:
        path = Path(raw)
        resolved = path if path.is_absolute() else out_dir / path
        if resolved not in paths:
            paths.append(resolved)
    return paths


def _legacy_build_identity(ctx: BuildContext, instance_id: str,
                           appliance: Appliance, *,
                           require_artifact_identity: bool = False
                           ) -> tuple[dict[str, Any] | None, str]:
    """Recover an appliance identity only from successful builds of this instance."""
    manifest_path = getattr(ctx, "manifest_path", None)
    if manifest_path is None:
        return None, "saved build directory is unavailable"
    builds = Path(manifest_path).parent.parent / "builds"
    identities: list[dict[str, Any]] = []
    found_record = False
    for path in builds.glob("*.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            continue
        if (not isinstance(record, dict) or record.get("code") != ctx.code
                or record.get("site_instance_id") != instance_id
                or record.get("status") != "ok"):
            continue
        found_record = True
        raw_out_dir = record.get("out_dir")
        if not isinstance(raw_out_dir, str) or not raw_out_dir.strip():
            return None, "successful build record has no recorded output directory"
        out_dir = Path(raw_out_dir)
        if not out_dir.is_absolute():
            out_dir = builds.parent / out_dir
        artifact_paths = _ecv_execute_artifact_paths(record, out_dir)
        if not artifact_paths:
            return None, "successful build record has no recorded EC-V execute artifact"
        record_identities: list[dict[str, Any]] = []
        artifact_identities: list[dict[str, Any]] = []
        for artifact_path in artifact_paths:
            try:
                artifact = json.loads(
                    artifact_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, UnicodeError):
                return None, "recorded EC-V execute artifact is unreadable"
            if not isinstance(artifact, dict):
                return None, "recorded EC-V execute artifact is invalid"
            artifact_identities.extend(
                _recorded_appliance_identities(artifact, appliance))
            record_identities.extend(
                _recorded_appliance_identities(record, appliance))
        if require_artifact_identity and not any(
                _valid_serial(identity.get("serial"))
                for identity in artifact_identities):
            return None, f"build artifact has no valid identity for {appliance}"
        record_identities.extend(artifact_identities)
        if not record_identities:
            return None, f"build artifact has no identity for {appliance}"
        valid = [identity for identity in record_identities
                 if _valid_serial(identity.get("serial"))]
        if not valid:
            return None, f"build artifact has no valid non-zero serial for {appliance}"
        identities.extend(record_identities if require_artifact_identity else valid)

    if not found_record:
        return None, "no successful build record exists for this site instance"
    if not identities:
        return None, f"build artifacts have no valid identity for {appliance}"

    merged: dict[str, Any] = {}
    for key in ("serial", "nePk", "portalObjectId"):
        values = {_normalized_identity(identity.get(key))
                  for identity in identities
                  if _normalized_identity(identity.get(key))}
        if len(values) > 1:
            return None, "successful same-instance builds contain conflicting device identities"
        if values:
            merged[key] = next(iter(values))
    if not _valid_serial(merged.get("serial")):
        return None, f"build artifact has no valid non-zero serial for {appliance}"
    return merged, ""


def _matches_legacy_build_identity(row: dict[str, Any],
                                   identity: dict[str, Any]) -> bool:
    serial = _row_serial(row)
    if (not _valid_serial(serial)
            or _normalized_identity(serial)
            != _normalized_identity(identity.get("serial"))):
        return False
    return all(
        not _normalized_identity(identity.get(key))
        or _normalized_identity(row.get(key))
        == _normalized_identity(identity[key])
        for key in ("nePk", "portalObjectId"))


def _corroborates_pre_assignment_row(
        ctx: BuildContext, appliance: Appliance, row: dict[str, Any],
        boundary: InstanceBoundary | None) -> bool:
    current = _current_recovery_boundary(ctx, boundary)
    if current is None:
        return False
    try:
        pins = _pinned_devices(ctx, current[3]).get(appliance, [])
    except ValueError:
        return False
    if any(not _valid_serial(pin.get("serial"))
           or not _matches_legacy_build_identity(row, pin) for pin in pins):
        return False
    identity, error = _legacy_build_identity(
        ctx, current[3]["instance_id"], appliance,
        require_artifact_identity=True)
    if identity is not None:
        return _matches_legacy_build_identity(row, identity)
    return bool(pins) and error == "no successful build record exists for this site instance"


def _pin_instance_devices(ctx: BuildContext, boundary: InstanceBoundary | None,
                          rows: dict[str, dict[str, Any]]) -> None:
    if boundary is None:
        return
    path, _created, _epoch, original = boundary
    current_boundary = _read_instance_boundary(ctx)
    if current_boundary is None or current_boundary[3]["instance_id"] != original["instance_id"]:
        raise ValueError(f"site instance sidecar {path} changed during registration")
    record = current_boundary[3]
    existing = record.get("instance_devices", {})
    if not isinstance(existing, dict):
        raise ValueError(f"site instance sidecar {path} has invalid instance_devices")
    devices = dict(existing)
    for appliance, row in rows.items():
        serial = _row_serial(row)
        if not _valid_serial(serial):
            raise ValueError(f"cannot pin missing or zero serial for {appliance} in {path}")
        pin = devices.get(appliance, {})
        if not isinstance(pin, dict):
            raise ValueError(f"invalid pinned device for {appliance} in {path}")
        values = {"serial": serial}
        values.update({key: row[key] for key in ("nePk", "portalObjectId")
                       if row.get(key) is not None and str(row[key]).strip()})
        merged = dict(pin)
        for key, value in values.items():
            if (key in merged and _normalized_identity(merged[key])
                    and _normalized_identity(merged[key]) != _normalized_identity(value)):
                raise ValueError(f"conflicting pinned {key} for {appliance} in {path}")
            if not _normalized_identity(merged.get(key)):
                merged[key] = value
        devices[appliance] = merged
    markers = dict(_unverified_mac_assignments(record))
    for appliance in rows:
        tag = _normalized_tag(ctx.expected_tags[appliance])
        if markers.get(tag) == "confirmed":
            del markers[tag]
    markers_changed = markers != _unverified_mac_assignments(record)
    if devices == existing and not markers_changed:
        return
    record["instance_devices"] = devices
    if markers_changed:
        if markers:
            record["mac_assignment_unverified"] = markers
        else:
            record.pop("mac_assignment_unverified", None)
    _write_instance_record(ctx, path, record)
    if markers_changed:
        ctx.mac_assignment_unverified_tags.clear()
        ctx.mac_assignment_unverified_tags.update(markers)


def _matches_captured_identity(row: dict[str, Any], captured: dict[str, Any]) -> bool:
    return (row.get("id") is not None
            and _normalized_identity(row["id"]) == _normalized_identity(captured.get("id"))
            and bool(_row_serial(row))
            and _normalized_identity(_row_serial(row))
            == _normalized_identity(captured.get("serial"))
            and _normalized_identity(row.get("portalObjectId"))
            == _normalized_identity(captured.get("portalObjectId")))


def _matches_pin(row: dict[str, Any], pin: dict[str, Any]) -> bool:
    serial = _normalized_identity(_row_serial(row))
    return (_valid_serial(serial)
            and serial == _normalized_identity(pin.get("serial"))
            and all(key not in row or key not in pin
                    or _normalized_identity(row[key]) == _normalized_identity(pin[key])
                    for key in ("nePk", "portalObjectId")))


def _row_at_or_after_boundary(row_epoch: float | None, boundary: float) -> bool:
    # An integral timestamp may have been truncated by the source.
    return (row_epoch is not None
            and (row_epoch > boundary
                 or (row_epoch == boundary and not row_epoch.is_integer())))


def _row_discovery_timestamp(row: dict[str, Any]) -> tuple[float | None, str]:
    row_epoch: float | None = None
    raw_timestamp: Any = None
    for candidate in (row.get("discoveredTime"), row.get("approvedTime")):
        if candidate is None:
            continue
        if raw_timestamp is None:
            raw_timestamp = candidate
        if not isinstance(candidate, (int, float, str)) or \
                isinstance(candidate, bool):
            continue
        try:
            parsed = float(candidate)
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(parsed) and parsed > 0:
            row_epoch = parsed
            raw_timestamp = candidate
            break
    row_timestamp = "missing"
    if row_epoch is not None:
        try:
            row_timestamp = datetime.fromtimestamp(
                row_epoch, timezone.utc).isoformat().replace("+00:00", "Z")
        except (OverflowError, OSError, ValueError):
            row_epoch = None
            row_timestamp = f"unparseable ({raw_timestamp!r})"
    elif raw_timestamp is not None:
        row_timestamp = f"unparseable ({raw_timestamp!r})"
    return row_epoch, row_timestamp


def _check_row_instance_ownership(
        ctx: BuildContext, appliance: Appliance, tag: str,
        row: dict[str, Any],
        boundary: InstanceBoundary | None, *, freshly_registered: bool = False,
        fresh_registration_started: float | None = None,
        current_build_stale_cleanup: bool = False) -> None:
    """Refuse adopting a tag-matched row not proven to belong to this site."""
    if boundary is None:
        if not current_build_stale_cleanup:
            return
        created_utc, created_epoch, record = "unknown (unsaved site)", None, {}
    else:
        _sidecar, created_utc, created_epoch, record = boundary
    row_epoch, row_timestamp = _row_discovery_timestamp(row)

    identifiers = []
    if row.get("id") is not None:
        identifiers.append(f"id {row['id']}")
    serial = _row_serial(row)
    if serial:
        identifiers.append(f"serial {serial}")
    identity = f" ({', '.join(identifiers)})" if identifiers else ""
    appliance_name = ctx.hostnames.get(appliance, appliance)
    prefix = (f"Ownership refusal for appliance {appliance_name} expected tag "
        f"{tag}{identity}: row timestamp {row_timestamp}; site instance "
        f"created_utc {created_utc}. This pre-existing appliance row ")
    if created_epoch is not None and (
            not _row_at_or_after_boundary(row_epoch, created_epoch)):
        reason = "predates or lacks ownership for the current site instance"
        if freshly_registered and row_epoch is None:
            reason += " and lacks a valid timestamp for the current registration attempt"
        raise ValueError(prefix + reason + "; refusing adoption.")

    pins = _pinned_devices(ctx, record)
    appliance_pins = pins.get(appliance, [])
    if appliance_pins:
        if not any(_matches_pin(row, pin) for pin in appliance_pins):
            raise ValueError(prefix + "does not match the pinned device identity; refusing adoption.")
    if current_build_stale_cleanup and (
            not appliance_pins or _captured_identities(ctx, tag)):
        if (row.get("id") is None or not serial
                or not any(_matches_captured_identity(row, captured)
                           for captured in _captured_identities(ctx, tag))):
            raise ValueError(
                prefix + "has missing or mismatched mac_assign pre-assignment "
                "identity evidence; refusing stale cleanup. "
                + MANUAL_RECOVERY_MESSAGE)
    elif not appliance_pins and freshly_registered:
        if (fresh_registration_started is None
                or not math.isfinite(fresh_registration_started)
                or fresh_registration_started <= 0):
            raise ValueError(prefix + "has no valid current registration attempt boundary; refusing adoption.")
        if not _row_at_or_after_boundary(row_epoch, fresh_registration_started):
            raise ValueError(prefix + "predates or lacks a valid timestamp for the current registration attempt; refusing adoption.")
    elif not appliance_pins and not current_build_stale_cleanup:
        identity, evidence_error = _legacy_build_identity(
            ctx, record["instance_id"], appliance)
        if identity is None:
            raise ValueError(
                prefix + "has no durable device identity proven by a "
                f"successful same-instance build ({evidence_error}); "
                "refusing adoption. Use explicit ownership migration.")
        if not _matches_legacy_build_identity(row, identity):
            raise ValueError(
                prefix + "does not match the device identity recorded by a "
                "successful same-instance build; refusing adoption. Use "
                "explicit ownership migration.")


def _row_identity(row: dict[str, Any]) -> tuple[str, str, str]:
    return (_normalized_identity(row.get("id")),
            _normalized_identity(_row_serial(row)),
            _normalized_identity(row.get("portalObjectId")))


def _unique_tag_row(rows: list[dict[str, Any]], tag: str, *,
                    pins: list[dict[str, Any]],
                    captured: list[dict[str, Any]], zero_serial: bool
                    ) -> dict[str, Any] | None:
    want = _normalized_tag(tag)
    identities: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        if (want and _normalized_tag(_row_site(row)) == want
                and (_row_serial(row) == ZERO_SERIAL) == zero_serial):
            identities.setdefault(_row_identity(row), []).append(row)
    if not zero_serial and any(_valid_serial(key[1]) for key in identities):
        identities = {key: group for key, group in identities.items()
                      if _valid_serial(key[1])}
    if not identities:
        return None

    def proven(row: dict[str, Any]) -> bool:
        if any(_matches_captured_identity(row, identity) for identity in captured):
            return True
        if not zero_serial:
            return any(_matches_pin(row, pin) for pin in pins)
        return any(
            any(_normalized_identity(pin.get(key))
                and _normalized_identity(pin.get(key)) == _normalized_identity(row.get(key))
                for key in ("nePk", "portalObjectId"))
            and all(key not in row or key not in pin
                    or _normalized_identity(row[key]) == _normalized_identity(pin[key])
                    for key in ("nePk", "portalObjectId"))
            for pin in pins)

    if len(identities) == 1:
        group = next(iter(identities.values()))
    else:
        matches = [group for group in identities.values() if any(map(proven, group))]
        if len(matches) != 1:
            raise ValueError(f"Ownership refusal for tag {tag}: ambiguous same-tag "
                             "device identities; refusing adoption or modification.")
        group = matches[0]
    proven_rows = [row for row in group if proven(row)]
    return min(proven_rows or group, key=lambda row: json.dumps(row, sort_keys=True))


def match_discovered_row(rows: list[dict[str, Any]], tag: str, *,
                         pins: list[dict[str, Any]] | None = None,
                         captured: list[dict[str, Any]] | None = None
                         ) -> dict[str, Any] | None:
    """The row whose ``applianceInfo.site`` equals *tag* (case-insensitive).

    NEVER a zero-serial row, NEVER order, NEVER a bare hostname match: a
    fresh EC-V reports serial ``000000000000`` until the portal assigns
    one, and a hostname-matched row whose site differs is the CALIBRATION
    stop (reported, never matched — spec R9 + the calibration caveat).
    """
    return _unique_tag_row(rows, tag, pins=pins or [], captured=captured or [],
                           zero_serial=False)


def _zero_serial_row(rows: list[dict[str, Any]], tag: str, *,
                     pins: list[dict[str, Any]] | None = None,
                     captured: list[dict[str, Any]] | None = None
                     ) -> dict[str, Any] | None:
    """A row carrying OUR tag whose portal serial is still ``000000000000``."""
    return _unique_tag_row(rows, tag, pins=pins or [], captured=captured or [],
                           zero_serial=True)


def _tree_row_proves_identity(ctx: BuildContext,
                              tree_rows: list[dict[str, Any]],
                              appliance: Appliance
                              ) -> tuple[dict[str, Any] | None, str]:
    """The appliance-tree row that PROVES this appliance is ours.

    Requires all three, never fewer: the tree row's site code is this
    site's code, its ``hostName`` is this appliance's rendered hostname,
    and it carries a REAL (non-zero) serial.  A hostname alone, a planned
    nePk (a guess) or another site's row never corroborates anything.

    [Live 2026-12-14, CYC7] a freshly built EC-V pair produced one
    approved row with a real serial and one whose ``applianceInfo.serial``
    stayed ``000000000000`` for the whole run while the box was enrolled,
    fully applied and carrying ``00-1B-BC-46-33-AD`` on the tree — the
    discovery poll's zero-serial guard then failed an otherwise complete
    registration.  The portal row's serial is a POPULATION LAG, not an
    identity gap: the identity a zero-serial row carries is its site tag,
    and the tree is the second plane that can confirm it.
    """
    code = str(getattr(ctx, "code", "") or "").strip().upper()
    want_host = ctx.hostnames[appliance].strip().lower()
    matches = []
    for row in tree_rows:
        if _tree_field(row, "site").upper() != code:
            continue
        if _tree_field(row, "hostName", "hostname").lower() != want_host:
            continue
        serial = _tree_field(row, "serial")
        if serial and serial != ZERO_SERIAL:
            matches.append((row, serial))
    identities = {(_normalized_identity(row.get("nePk")),
                   _normalized_identity(row.get("portalObjectId")),
                   _normalized_identity(serial)) for row, serial in matches}
    if len(identities) > 1:
        raise ValueError(f"Ownership refusal for appliance {appliance}: "
                         "ambiguous appliance-tree identities; refusing corroboration.")
    if matches:
        return min(matches, key=lambda match: json.dumps(match[0], sort_keys=True))
    return None, ""


def _corroborate_zero_serial(io: "StageIO",  # noqa: F821
                             ctx: BuildContext, appliance: Appliance,
                             tag: str, rows: list[dict[str, Any]],
                             cache: dict[str, Any],
                             boundary: InstanceBoundary | None, *,
                             freshly_registered: bool = False,
                             fresh_registration_started: float | None = None
                             ) -> tuple[dict[str, Any] | None, str]:
    """Accept a zero-serial row carrying OUR tag ONLY on tree corroboration.

    The zero-serial guard stays: a row whose serial the portal never
    populated is not evidence on its own (that guard caught a portal-shaped
    phantom row, and a tag-matched row with no tree row still fails the
    poll loudly).  What changes is that a SECOND independent read — the
    appliance tree, matched by our site code AND our rendered hostname —
    can supply the identity the portal row is missing, and then the row's
    serial is taken from the tree instead of the placeholder.

    The tree read happens ONLY when such a row exists, so the healthy
    call sequence (every row already carrying a serial) is unchanged.
    """
    from . import orch_group

    pins = _pinned_devices(ctx, boundary[3] if boundary else {}).get(appliance, [])
    row = _zero_serial_row(rows, tag, pins=pins,
                           captured=_captured_identities(ctx, tag))
    if row is None:
        return None, ""
    if "tree" not in cache:
        cache["tree"] = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance"))
    proof, serial = _tree_row_proves_identity(ctx, cache["tree"], appliance)
    if proof is None:
        return None, ""
    corroborated = dict(row)
    info = dict(corroborated.get("applianceInfo") or {})
    info["serial"] = serial
    corroborated["applianceInfo"] = info
    _check_row_instance_ownership(ctx, appliance, tag, corroborated, boundary,
                                  freshly_registered=freshly_registered,
                                  fresh_registration_started=fresh_registration_started)
    return corroborated, "zero-serial-row+tree"


#: A real Orchestrator nePk: ``<n>.NE`` (probe log: GET /deployment?nePk=19.NE).
_NE_PK_RE = re.compile(r"^\d+\.NE$")


def _tree_ne_pk(tree_rows: list[dict[str, Any]],
                discovery_row: dict[str, Any],
                manifest_hostname: str) -> str | None:
    """The appliance's REAL nePk: join the approved/discovery row to the
    ``GET /appliance`` tree by HOSTNAME (factory first, manifest second
    — mirrors orch_deploy's reconciliation calibration: tree rows carry
    ``nePk`` + ``hostName``; discovery-era rows carry the tag but no
    nePk)."""
    candidates = [_row_hostname(discovery_row), manifest_hostname]
    for name in candidates:
        want = (name or "").strip().upper()
        if not want:
            continue
        for row in tree_rows:
            hn = str(row.get("hostName") or row.get("hostname")
                     or "").strip()
            if hn.upper() == want:
                for key in ("nePk", "id"):
                    value = row.get(key)
                    if isinstance(value, str) and _NE_PK_RE.match(value):
                        return value
    return None


def _appliance_live(io: "StageIO", ne_pk: str) -> bool:  # noqa: F821
    """True ONLY when the proxied deployment read succeeds — the read
    traverses the appliance's live control tunnel, so it is the one
    liveness signal that cannot be stale row metadata.

    [ALP1 41ef838b, 2026-12-10 — live calibration] an approved row
    carrying the tag can be a GHOST: the box behind it was wiped,
    re-imaged, or deleted (row '44'/site ALP1-EC01 vs a factory-fresh
    EC-V; ``reachabilityStatus`` stays 1 on the dead row, ``comment``
    marks healthy rows too).  The ghost answers this probe with
    ``500 PortalWebSocketException`` (or a 4xx); a live box answers
    ``200`` with its deployment scalars.
    """
    try:
        io.call(STAGE, "orch", "GET",
                f"/appliance/rest?nePk={ne_pk}&url=deployment",
                timeout=60.0, retries=0)
        return True
    except Exception:
        return False


def _observed_fields(rows: list[dict[str, Any]], tags: list[str],
                     hostnames: list[str]) -> list[dict[str, Any]]:
    """Non-secret observed row fields for failure diagnostics (spec §3:
    the mechanism question must self-diagnose — site/hostname/serial/
    model are reported, never a secret).  Prefers rows whose hostname
    matches an expected appliance name, then rows carrying any pending
    tag shape (a zero-serial row included: seen but not usable)."""
    lowered_names = {name.lower() for name in hostnames if name}
    wanted = {tag.strip().upper() for tag in tags if tag}
    picked: list[dict[str, Any]] = []
    for row in rows:
        info = row.get("applianceInfo") or {}
        entry = {
            "site": _row_site(row) or None,
            "hostname": _row_hostname(row) or None,
            "serial": _row_serial(row) or None,
            "model": (str(info.get("model")).strip()
                      if isinstance(info, dict) and info.get("model") else None),
            "hostname_match": _row_hostname(row).lower() in lowered_names,
            "zero_serial": _row_serial(row) == ZERO_SERIAL,
        }
        if (entry["hostname_match"]
                or (entry["site"] or "").upper() in wanted
                or entry["zero_serial"]):
            picked.append(entry)
    if not picked:
        picked = [{"site": None, "hostname": None, "serial": None,
                   "model": None, "hostname_match": False,
                   "zero_serial": False}]
    return picked


# --------------------------------------------------------- execute seams
def ssh_exec(command: str, *, timeout: float = 90.0) -> tuple[int, str, str]:
    """One ssh command on the EVE host — the live seam (tests monkeypatch).

    Delegates to :func:`eve_start.ssh_exec` (which reuses the
    ``eve_lab`` transport env + :func:`eve_lab.ssh_connect`), so exactly
    one ssh implementation exists in the repo.
    """
    from . import eve_start

    return eve_start.ssh_exec(command, timeout=timeout)


def open_console(host: str, port: int, *, connect_timeout: float = 10.0):
    """Open the node's telnet console — the live seam (tests monkeypatch).

    Default implementation is the IAC-aware in-repo client shared with
    ``eve_start`` (:class:`pipeline.telnet_console.TelnetConsole`) — the
    IAC rules exist exactly once (see that module's docstring).
    """
    from ..telnet_console import TelnetConsole

    return TelnetConsole(host, int(port), connect_timeout=connect_timeout)


def _portal_config(io: StageIO) -> tuple[str, str, str]:
    """R1 — Cloud Portal account config, in-process ONLY.

    ``GET /spPortal/config`` through the shared ledger (the record
    carries method + path only — response bodies are never recorded).
    The key and account name go straight into locals; the key is
    immediately set into ``os.environ["CLOUD_PORTAL_ACCOUNT_KEY"]`` so
    the existing ``scrub()`` blanks it in every downstream string.
    The response dict itself never leaves this function.
    """
    config = io.call(STAGE, "orch", "GET", "/spPortal/config")
    if not isinstance(config, dict):
        raise ValueError(
            "GET /spPortal/config answered an unusable shape "
            f"({type(config).__name__}) — cannot register without the "
            "Cloud Portal account key/name (values never recorded)"
        )
    registration = config.get("registration")
    if not isinstance(registration, dict):
        raise ValueError(
            "GET /spPortal/config carries no 'registration' object — "
            "cannot register without the Cloud Portal account key/name "
            "(values never recorded)"
        )
    key = str(registration.get("key") or "").strip()
    account = str(registration.get("account") or "").strip()
    group = str(registration.get("group") or "").strip()
    if not key or not account:
        missing = [name for name, value in (("registration.key", key),
                                            ("registration.account", account))
                   if not value]
        raise ValueError(
            "Cloud Portal account config unusable: "
            + ", ".join(missing)
            + " missing from GET /spPortal/config — refusing to register "
            "with a guessed credential (values never recorded)"
        )
    if not group:
        # Fail FAST, before any console is opened: the Site TAG rides
        # positionally after the group argument (pitfalls #21) and ECOS
        # rejects empty-string arguments, so an empty group makes a
        # tagged registration inexpressible — never guess a value.
        raise ValueError(
            "Cloud Portal account config carries an empty "
            "registration.group — the Site TAG rides positionally after "
            "the group argument and ECOS rejects \"\" arguments, so a "
            "tagged registration cannot be built without it (set the "
            "Cloud Portal group first; values never recorded)"
        )
    # The key becomes scrub-covered the moment it lands in env (spec R1).
    os.environ["CLOUD_PORTAL_ACCOUNT_KEY"] = key
    del config, registration  # the body never leaves this function
    return key, account, group


# -------------------------------------------------------------- execute
#: [Greg 2026-12-11, preconfig-only lane] the convergence gate after
#: registration: wait for the orch's autoApply to finish applying the
#: staged preconfig row, then prove the box carries the manifest's own
#: identity.  Budget / cadence follow the discovery-poll rhythm.
PRECONFIG_GATE_BUDGET_S = 1800.0
PRECONFIG_GATE_INTERVAL_S = 15.0
#: How long a staged box may remain visibly discovered but unapproved
#: before the convergence gate takes over from the starved autoApply queue.
APPROVE_NUDGE_BUDGET_S = 120.0
#: Additional absolute wait after the convergence budget for an orch apply
#: that is demonstrably still running (taskstatus 1, start set, no end).
APPLY_FINISH_WAIT_S = 1800.0
#: Error handling for the ECOS activation gap (live ORO1, 2026-12-13): the
#: staged YAML's applianceInfo.softwareVersion does make the orch run an
#: "Appliance Upgrade" task, but its follow-on reboot posts
#: next_partition=false, so a box that installed the image still boots the
#: OLD bank and the tree keeps reporting the old release.  When that
#: happens the stage posts the box's own reboot with next_partition=true
#: (the same /appliance/rest passthrough orch_deploy uses) and waits.
ACTIVATION_WAIT_S = 900.0
ACTIVATION_POLL_S = 30.0
#: The per-partition readback 500s / returns non-JSON while a box is
#: rebooting (live 55.NE mid-switch, orch state 4) — settle it instead of
#: reporting "no partition carries the build", which sends the diagnosis
#: at the wrong bug.
BANKS_READ_ATTEMPTS = 6
BANKS_READ_INTERVAL_S = 20.0


def _release_of(io: Any, ne_pk: str) -> str:
    """``releaseWithoutPrefix`` from ``GET /systemInfo?nePk=…`` (the
    authoritative box-side release the upgrade stage also trusts)."""
    payload = io.call(STAGE, "orch", "GET", "/systemInfo",
                      params={"nePk": ne_pk})
    if isinstance(payload, list):
        payload = payload[0] if payload else {}
    if isinstance(payload, dict):
        for key in ("releaseWithoutPrefix", "release"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.replace("ECOS", "").strip()
    return ""


def _banks(io: Any, ne_pk: str) -> list[dict[str, Any]]:
    """Per-partition software readback from the orchestrator.

    ``GET /appliancesSoftwareVersions?nePk=…&cached=false`` returns one
    row per partition: ``partition``, ``build_version``, ``active``,
    ``next_boot``, ``fallback_boot``.  This is what distinguishes "the
    YAML never installed the image" from "installed but boots the old
    bank" — live ORO1 56.NE showed p2 = 9.7.2.1_110353 with
    ``next_boot: False`` while p1 = 9.6.4.1_107377 was active.
    """
    last = ""
    for attempt in range(BANKS_READ_ATTEMPTS):
        if attempt:
            time.sleep(BANKS_READ_INTERVAL_S)
        try:
            payload = io.call(STAGE, "orch", "GET",
                              "/appliancesSoftwareVersions",
                              params={"nePk": ne_pk, "cached": "false"})
        except Exception as exc:  # noqa: BLE001 - a rebooting box answers crap
            last = f"{type(exc).__name__}: {exc}"[:120]
            continue
        rows = payload if isinstance(payload, list) else \
            (payload or {}).get("data") if isinstance(payload, dict) else []
        rows = [row for row in (rows or []) if isinstance(row, dict)]
        if rows:
            return rows
        last = "empty partition readback"
    raise ValueError(
        f"partition readback for {ne_pk} was unreadable after "
        f"{BANKS_READ_ATTEMPTS} attempts ({last}) — the box is probably "
        f"mid-reboot; re-run once it settles"
    )


def _activate_installed_image(io: Any, appliance: Appliance, ne_pk: str,
                              target: str) -> tuple[str, bool]:
    """Boot the bank the orch just installed, then wait for *target*.

    The preconfig apply's own reboot carries ``next_partition: false`` —
    live-proven on ORO1 rows 62/63, where the orch logged "Upgraded
    Appliance" while both boxes kept reporting ECOS 9.6.4.1 after the
    reboot.  This is *error handling*, not the upgrade path: the YAML
    stages the version and the orch installs it; only the bank switch is
    posted here.
    """
    io.call(STAGE, "orch", "POST", "/appliance/rest",
            params={"nePk": ne_pk, "url": "re" + "boot"},
            json={
                "clear_nm": "false", "delay": 0,
                "next_partition": "true", "reboot_type": "Normal",
                "save_db": "false",
                "applyBeforeReboot": {"hostname": ""},
            },
            timeout=300.0)
    attempts = max(1, int(ACTIVATION_WAIT_S // ACTIVATION_POLL_S))
    observed = ""
    for _ in range(attempts):
        time.sleep(ACTIVATION_POLL_S)
        try:
            observed = _release_of(io, ne_pk)
        except Exception:  # noqa: BLE001 - the box is mid-reboot
            continue
        if observed == target:
            return observed, True
    return observed, False


def _staged_preconfig_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize ``GET /gms/appliance/preconfiguration`` to row dicts.

    NOTE (live): the route's ``id=N`` query param does NOT filter — the
    stage always reads the whole list and filters CLIENT-SIDE by row id
    (or by the row's name/tag for the per-appliance match).  Both the
    bare list and the enveloped / id-keyed shapes are tolerated so an
    unexpected live envelope degrades legibly instead of crashing.
    """
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if isinstance(payload, dict):
        for key in ("preconfigurations", "rows", "data", "appliances"):
            inner = payload.get(key)
            if isinstance(inner, list):
                return [row for row in inner if isinstance(row, dict)]
        # id-keyed map: carry the key as the row id
        out: list[dict[str, Any]] = []
        for key, value in payload.items():
            if isinstance(value, dict) and value.get("id") is None:
                out.append(dict(value, id=key))
            elif isinstance(value, dict):
                out.append(value)
        return out
    return []


#: ``"<n>.NE"`` — the orchestrator's appliance key shape.
_NE_PK_RE = re.compile(r"^\d+\.[A-Z]{2}$")


#: Version reconciliation verdicts.
VERSION_CONVERGED = "converged"            # running the pin
VERSION_ACTIVE_PARTITION = "active-partition"  # already bank-switched
VERSION_STANDBY = "standby"                # installed, needs a switch
VERSION_MISSING = "missing"                # not installed anywhere


def version_verdict(observed: str, pin: str,
                    banks: list[dict[str, Any]]) -> tuple[str, dict[str, Any] | None]:
    """Reconcile the tree's reported build with the manifest pin.

    [FRM1 cold build 2026-12-13] a box can be on the pin while the
    appliance tree still reports the old build: the partition carrying the
    pin is ACTIVE.  Treating that as "not installed" failed a correct
    build and printed a partition table contradicting its own message.  The
    partition readback is the authoritative evidence; the tree is
    bookkeeping.

    Returns ``(verdict, partition_row)`` — the row is the partition the
    verdict is about, or ``None``.
    """
    if observed and observed == pin:
        return VERSION_CONVERGED, None
    for row in banks:
        if str(row.get("build_version") or "") != pin:
            continue
        if row.get("active"):
            return VERSION_ACTIVE_PARTITION, row
    for row in banks:
        if str(row.get("build_version") or "") == pin and not row.get("active"):
            return VERSION_STANDBY, row
    return VERSION_MISSING, None


def _staged_row_ne_pk(row: dict[str, Any]) -> str:
    """The staged row's nePk (empty until the apply lands).

    [Live 2026-12-13, TST1 fresh build] a FINISHED row
    (``taskstatus=2, completionstatus=True``) carried ``nePk: None`` at
    the top level while every ``result[]`` entry named the appliance
    (``"nePk": "57.NE"``) — so the convergence gate read an empty nePk,
    declared the row unconverged and burned its whole 30-minute budget
    on an appliance that had already upgraded, joined the group and taken
    its VRRP address.  Read the apply's own per-task evidence as a
    fallback, last entry first.
    """
    for key in ("nepk", "nePk", "ne_pk"):
        value = row.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    for entry in reversed(row.get("result") or []):
        if not isinstance(entry, dict):
            continue
        for key in ("nePk", "nepk", "ne_pk"):
            value = entry.get(key)
            if value is not None and _NE_PK_RE.match(str(value).strip()):
                return str(value).strip()
    return ""


def _match_staged_row(rows: list[dict[str, Any]], hostname: str,
                      tag: str, ne_pk: str) -> dict[str, Any] | None:
    """The staged preconfig row for ONE appliance.

    nePk first (authoritative once the apply has landed), then the row's
    own ``name``/``tag`` — preconfig_ztp stages the row with
    ``name = <manifest hostname>`` and ``tag = <CODE-EC0n>``, so the
    match never depends on list order.
    """
    if ne_pk:
        for row in rows:
            if _staged_row_ne_pk(row) == ne_pk:
                return row
    want_host = hostname.strip().lower()
    want_tag = tag.strip().upper()
    for row in rows:
        name = str(row.get("name") or row.get("preconfigName")
                   or row.get("preconfig_name") or "").strip().lower()
        row_tag = str(row.get("tag") or "").strip().upper()
        if (want_host and name == want_host) or (want_tag and row_tag == want_tag):
            return row
    return None


def _tree_row_by_ne_pk(tree_rows: list[dict[str, Any]],
                       ne_pk: str) -> dict[str, Any] | None:
    for row in tree_rows:
        for key in ("nePk", "nepk", "ne_pk"):
            if str(row.get(key) or "").strip() == ne_pk:
                return row
    return None


def _tree_field(row: dict[str, Any], *keys: str) -> str:
    """A field from a ``GET /appliance`` row, top-level first then under
    ``applianceInfo`` (both spellings seen live)."""
    info = row.get("applianceInfo")
    info = info if isinstance(info, dict) else {}
    for key in keys:
        for source in (row, info):
            value = source.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
    return ""


def _ensure_traditional_ha_cluster_profile(
        ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Read-gated, idempotent site mapping for the Traditional-HA profile."""
    expected = TRADITIONAL_HA_CLUSTER_PROFILE
    profiles_payload = io.call(STAGE, "orch", "GET", "/cluster/profiles")
    if isinstance(profiles_payload, list):
        profiles = profiles_payload
    elif (isinstance(profiles_payload, dict)
          and isinstance(profiles_payload.get("profiles"), list)):
        profiles = profiles_payload["profiles"]
    else:
        profiles = []
    names = [str(row.get("name") or "") for row in profiles
             if isinstance(row, dict) and row.get("name")]
    profile = next((row for row in profiles
                    if isinstance(row, dict)
                    and row.get("name") == expected
                    and row.get("isEdgeHaProfile") is not True), None)
    if profile is None or not str(profile.get("id") or "").strip():
        raise ValueError(
            f"expected cluster profile {expected!r} with a readable id; "
            f"observed profile names: {names or '<none/unreadable>'}")
    profile_id = str(profile["id"]).strip()

    def snapshot_mapping(payload: Any) -> dict[str, list[Any]]:
        if not isinstance(payload, dict):
            raise ValueError(
                "unreadable GET /cluster/profileMapping; observed mapping "
                f"type {type(payload).__name__}")
        snapshot: dict[str, list[Any]] = {}
        for key, sites in payload.items():
            if not isinstance(sites, list):
                raise ValueError(
                    f"unreadable site list for profile {str(key)!r} in "
                    f"GET /cluster/profileMapping; observed "
                    f"{type(sites).__name__}")
            snapshot[str(key)] = list(sites)
        return snapshot

    def reject_conflicts(mapping_snapshot: dict[str, list[Any]]) -> None:
        for other_profile_id, other_sites in mapping_snapshot.items():
            if (other_profile_id != profile_id
                    and ctx.code in [str(site) for site in other_sites]):
                raise ValueError(
                    f"site {ctx.code!r} is already mapped to conflicting "
                    f"cluster profile {other_profile_id!r}; refusing to move "
                    f"it to {profile_id!r}")

    mapping = io.call(STAGE, "orch", "GET", "/cluster/profileMapping")
    initial_mapping = snapshot_mapping(mapping)
    reject_conflicts(initial_mapping)
    sites = initial_mapping.get(profile_id, [])
    if ctx.code in [str(site) for site in sites]:
        return {"name": expected, "profile_id": profile_id,
                "mapped": False, "site": ctx.code}

    latest_mapping = io.call(STAGE, "orch", "GET",
                             "/cluster/profileMapping")
    before_put_mapping = snapshot_mapping(latest_mapping)
    reject_conflicts(before_put_mapping)
    latest_sites = before_put_mapping.get(profile_id, [])
    if ctx.code in [str(site) for site in latest_sites]:
        return {"name": expected, "profile_id": profile_id,
                "mapped": False, "site": ctx.code}

    # This endpoint merges mappings and moves only the sites in the request.
    io.call(STAGE, "orch", "PUT", "/cluster/profileMapping",
            json={profile_id: [ctx.code]})
    readback = io.call(STAGE, "orch", "GET", "/cluster/profileMapping")
    observed_mapping = snapshot_mapping(readback)
    for previous_mapping in (initial_mapping, before_put_mapping):
        for existing_profile_id, existing_sites in previous_mapping.items():
            if existing_profile_id not in observed_mapping:
                raise ValueError(
                    f"Traditional-HA profile mapping readback dropped profile "
                    f"{existing_profile_id!r}")
            remaining = list(observed_mapping[existing_profile_id])
            for existing_site in existing_sites:
                for index, observed_site in enumerate(remaining):
                    if observed_site == existing_site:
                        del remaining[index]
                        break
                else:
                    raise ValueError(
                        f"Traditional-HA profile mapping readback dropped site "
                        f"{existing_site!r} from profile "
                        f"{existing_profile_id!r}")
    observed_sites = observed_mapping.get(profile_id)
    if not isinstance(observed_sites, list) or ctx.code not in [
            str(site) for site in observed_sites]:
        raise ValueError(
            f"Traditional-HA profile mapping readback for profile "
            f"{profile_id!r} did not include site {ctx.code!r}; observed "
            f"mapping for that profile: {observed_sites!r}")
    return {"name": expected, "profile_id": profile_id,
            "mapped": True, "site": ctx.code}


def _preconfig_convergence_gate(ctx: BuildContext, io: StageIO,
                                tags: dict[str, str]) -> dict[str, Any]:
    """[Greg 2026-12-11] wait for the staged preconfig to converge, then
    prove every box carries the manifest's identity.

    Why the gate exists — the starvation evidence (live 2026-12-12,
    runs 8563ac09 / b2b029be, ORO1): discovery landed AFTER the gate's
    first run expired, with the tags in ``applianceInfo.site``; both rows
    remained ``approved:false`` through 117+ discovered-list nudges over
    30 minutes.  The proven manual recovery was discovery ids 53/54 ->
    transient-safe approve -> default-hostname tree nePks 41.NE/42.NE ->
    apply 200 -> staged ``taskstatus`` 1 then 2.  Every iteration still
    RE-READS discovery, staged rows, approved rows and the appliance tree
    before any fallback write.

    Run b2b029be supplied the in-flight exception: at 03:17:58 the gate
    expired on ``taskstatus=1 completionstatus=False nepk='41.NE'`` even
    though the apply started at 03:15:01 and still had ``endtime=0``.
    Such a row keeps polling past the main budget, bounded absolutely by
    :data:`APPLY_FINISH_WAIT_S`; a finished unhealthy row fails with its
    endtime/result instead of masquerading as a stuck discovery.

    PASS per appliance: its staged row shows ``taskstatus == 2`` AND
    ``completionstatus == true`` AND a non-empty ``nepk``, and that nePk
    is in the approved list.  Then the readbacks are asserted and a miss
    FAILS NAMING THE BOX AND THE FIELD.

    Re-run/idempotency contract: the first-iteration converged fast path
    writes nothing; a box already in the approved list is never approved
    again, and a staged row at taskstatus >= 1 is never re-applied.  Only
    a continuously visible, tagged, unapproved discovery past
    :data:`APPROVE_NUDGE_BUDGET_S` is explicitly approved, and only its
    still-unapplied row is explicitly applied.  Budget expiry fails with
    the lagging box and its row taskstatus named.
    """
    from . import orch_group

    deadline = time.monotonic() + PRECONFIG_GATE_BUDGET_S
    attempts = 0
    unapproved_since: dict[Appliance, float] = {}
    explicitly_approved: set[Appliance] = set()
    explicitly_applied_rows: set[str] = set()
    detail: dict[str, Any] = {
        "budget_s": PRECONFIG_GATE_BUDGET_S,
        "interval_s": PRECONFIG_GATE_INTERVAL_S,
        "apply_finish_wait_s": APPLY_FINISH_WAIT_S,
        "nudge": ("every iteration re-GETs /appliance/discovered — the "
                  "read that drains the orch's autoApply queue (one "
                  "staged row per refresh; ORO1 2026-12-11: row 30 "
                  "applied 15:46:19 on the next read, row 31 never "
                  "attempted until a manual apply)"),
        "appliances": [],
        "fast_path": False,
    }
    while True:
        attempts += 1
        # 1) the nudge read (documented side effect: drains autoApply)
        discovered_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/discovered"))
        # 2) the staged rows (whole list — id=N does NOT filter)
        staged = _staged_preconfig_rows(
            io.call(STAGE, "orch", "GET", "/gms/appliance/preconfiguration"))
        # 3) the approved list (the autoApply approves in one motion)
        approved_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/approved"))
        # 4) the appliance tree (hostname / site / IP / version readbacks)
        tree = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance"))
        # [live run 2387dce, 2026-12-12 04:23:11Z] approved-list
        # rows have no nePk/hostName/site fields; enrollment identity lives
        # on the appliance tree.  The approved list remains authoritative
        # for the tag-based already-approved gate above/below, while this set
        # proves the staged row's applied nePk is an enrolled appliance.
        approved_ne = {
            ne_pk for tree_row in tree
            if (ne_pk := _tree_field(tree_row, "nePk", "nepk", "ne_pk"))
        }

        # Decide every fallback from the four readbacks above.  Group-tree
        # lookup is itself a final read gate and occurs only when an approve
        # has actually starved long enough to need a write.
        now = time.monotonic()
        approve_candidates: list[tuple[Appliance, dict[str, Any]]] = []
        staged_by_appliance: dict[Appliance, dict[str, Any] | None] = {}
        for appliance in ctx.appliances:
            hostname = ctx.hostnames[appliance]
            tag = tags[appliance]
            approved_row = orch_group._match_discovered(approved_rows, tag)
            discovered_row = orch_group.select_row(
                discovered_rows, tag,
                planned_hostname=ctx.hostnames[appliance])
            row = _match_staged_row(staged, hostname, tag, "")
            staged_by_appliance[appliance] = row
            if approved_row is not None or appliance in explicitly_approved:
                unapproved_since.pop(appliance, None)
            elif row is not None and discovered_row is not None:
                first_seen = unapproved_since.setdefault(appliance, now)
                if now - first_seen >= APPROVE_NUDGE_BUDGET_S:
                    approve_candidates.append((appliance, discovered_row))
            else:
                unapproved_since.pop(appliance, None)

        if approve_candidates:
            group_tree = io.call(STAGE, "orch", "GET", "/gms/group")
            group_node = orch_group._find_group(
                group_tree, ctx.title, orch_group.GROUP_PARENT_ID)
            if group_node is None:
                raise ValueError(
                    f"preconfig convergence fallback cannot approve: group "
                    f"{ctx.title!r} is absent from the group tree readback"
                )
            group_id = str(group_node.get("id"))
            site = ctx.manifest.get("site") or {}
            for appliance, discovered_row in approve_candidates:
                discovery_id = discovered_row.get("id")
                if discovery_id is None:
                    raise ValueError(
                        f"preconfig convergence fallback cannot approve "
                        f"{appliance}: tagged discovered row has no id"
                    )
                orch_group._approve_with_settle(
                    io, appliance, tags[appliance], discovery_id, group_id,
                    site.get("lat"), site.get("lng"),
                    planned_hostname=ctx.hostnames[appliance],
                    resolve=lambda: orch_group._discovered_rows(io.call(
                        STAGE, "orch", "GET", "/appliance/discovered")))
                explicitly_approved.add(appliance)

        # Approval may have happened above, but nePk is deliberately never
        # trusted from its response (live approve replies/list rows can omit
        # it).  Join the appliance tree by the box's current/default hostname.
        for appliance in ctx.appliances:
            row = staged_by_appliance[appliance]
            if row is None or appliance not in explicitly_approved and \
                    orch_group._match_discovered(approved_rows,
                                                 tags[appliance]) is None:
                continue
            taskstatus = row.get("taskstatus")
            try:
                apply_started = float(taskstatus) >= 1
            except (TypeError, ValueError):
                apply_started = False
            row_id = str(row.get("id"))
            if apply_started or row_id in explicitly_applied_rows:
                continue
            identity_row = (orch_group._match_discovered(
                approved_rows, tags[appliance]) or
                orch_group._match_discovered(discovered_rows,
                                             tags[appliance]))
            current_hostname = _tree_field(
                identity_row or {}, "hostName", "hostname")
            lookup_names = {current_hostname.lower(),
                            ctx.hostnames[appliance].lower()} - {""}
            ne_pk = ""
            for tree_row in tree:
                if _tree_field(tree_row, "hostName", "hostname").lower() \
                        in lookup_names:
                    ne_pk = _tree_field(tree_row, "nePk", "nepk", "ne_pk")
                    if ne_pk:
                        break
            if not ne_pk:
                continue
            io.call(
                STAGE, "orch", "POST",
                "/gms/appliance/preconfiguration/apply",
                params={"preconfigId": row.get("id"), "nePk": ne_pk},
                timeout=300.0,
            )
            explicitly_applied_rows.add(row_id)

        lagging: list[str] = []
        in_flight: list[tuple[Appliance, str, dict[str, Any]]] = []
        finished_unhealthy: list[tuple[Appliance, str, dict[str, Any]]] = []
        converged: dict[Appliance, dict[str, Any]] = {}
        for appliance in ctx.appliances:
            hostname = ctx.hostnames[appliance]
            tag = tags[appliance]
            approved_row = orch_group._match_discovered(approved_rows, tag)
            ne_pk = ""
            if approved_row is not None:
                for key in ("nePk", "nepk", "ne_pk"):
                    value = approved_row.get(key)
                    if value is not None and str(value).strip():
                        ne_pk = str(value).strip()
            if not ne_pk:
                # [live shape] approved rows may carry no nePk — join it
                # from the appliance tree by hostname, exactly as
                # orch_deploy's reconcile does.
                for tree_row in tree:
                    if _tree_field(tree_row, "hostName",
                                   "hostname").lower() == hostname.lower():
                        ne_pk = _tree_field(tree_row, "nePk", "nepk",
                                            "ne_pk")
                        break
            row = _match_staged_row(staged, hostname, tag, ne_pk)
            if row is None:
                lagging.append(
                    f"{appliance} ({hostname}): no staged preconfig row "
                    f"matched by nePk/name/tag (staged rows: "
                    f"{len(staged)})"
                )
                continue
            taskstatus = row.get("taskstatus")
            completion = row.get("completionstatus")
            row_ne = _staged_row_ne_pk(row)
            if taskstatus != 2 or completion is not True or not row_ne:
                starttime = row.get("starttime")
                endtime = row.get("endtime")
                start_is_set = starttime not in (None, 0, "0", "")
                end_is_set = endtime not in (None, 0, "0", "")
                if taskstatus == 1 and start_is_set and not end_is_set:
                    in_flight.append((appliance, hostname, row))
                elif end_is_set:
                    finished_unhealthy.append((appliance, hostname, row))
                lagging.append(
                    f"{appliance} ({hostname}): staged row "
                    f"{row.get('id')!r} taskstatus={taskstatus!r} "
                    f"completionstatus={completion!r} "
                    f"nepk={row_ne or '<empty>'!r}"
                )
                continue
            if row_ne not in approved_ne:
                lagging.append(
                    f"{appliance} ({hostname}): staged row applied nePk "
                    f"{row_ne} is not in the approved list yet"
                )
                continue
            converged[appliance] = {
                "appliance": appliance,
                "hostname": hostname,
                "nePk": row_ne,
                "staged_row_id": row.get("id"),
                "taskstatus": taskstatus,
                "completionstatus": completion,
            }
        if not lagging:
            break
        now = time.monotonic()
        if now >= deadline and in_flight:
            elapsed = now - deadline
            if elapsed >= APPLY_FINISH_WAIT_S:
                stuck = "; ".join(
                    f"{appliance} ({hostname}): row {row.get('id')!r} "
                    f"starttime={row.get('starttime')!r} "
                    f"elapsed={elapsed:.1f}s"
                    for appliance, hostname, row in in_flight
                )
                raise ValueError(
                    f"preconfig apply still in-flight "
                    f"{elapsed:.1f}s after the convergence budget "
                    f"(backstop {APPLY_FINISH_WAIT_S:.0f}s) — {stuck}"
                )
        elif now >= deadline and finished_unhealthy:
            unhealthy = "; ".join(
                f"{appliance} ({hostname}): row {row.get('id')!r} "
                f"endtime={row.get('endtime')!r} "
                f"result={row.get('result')!r}"
                for appliance, hostname, row in finished_unhealthy
            )
            raise ValueError(
                "preconfig apply finished but is unhealthy — " + unhealthy
            )
        elif now >= deadline:
            raise ValueError(
                f"preconfig convergence gate expired after "
                f"{PRECONFIG_GATE_BUDGET_S:.0f}s ({attempts} iteration(s)) "
                f"— still lagging: " + "; ".join(lagging)
            )
        time.sleep(PRECONFIG_GATE_INTERVAL_S)

    detail["iterations"] = attempts
    detail["fast_path"] = attempts == 1

    # ---- readbacks: name the box AND the field on any miss -------------
    region_payload = io.call(STAGE, "orch", "GET", "/regions/appliances")
    region_map = region_payload if isinstance(region_payload, dict) else {}
    ecos_pin = str(ctx.manifest.get("ecos_version") or "").strip()
    expected_region = str(ctx.manifest.get("region") or "")
    for appliance in ctx.appliances:
        entry = converged[appliance]
        ne_pk = entry["nePk"]
        hostname = ctx.hostnames[appliance]
        tree_row = _tree_row_by_ne_pk(tree, ne_pk)
        if tree_row is None:
            raise ValueError(
                f"preconfig convergence readback for {appliance} "
                f"({hostname}) [{ne_pk}]: NO row in GET /appliance carries this nePk"
            )
        observed_host = _tree_field(tree_row, "hostName", "hostname")
        if observed_host.lower() != hostname.lower():
            raise ValueError(
                f"preconfig convergence readback for {appliance} "
                f"({hostname}) [{ne_pk}]: hostName == {observed_host!r}, manifest "
                f"expects {hostname!r}"
            )
        observed_site = _tree_field(tree_row, "site")
        if observed_site != ctx.code:
            raise ValueError(
                f"preconfig convergence readback for {appliance} "
                f"({hostname}) [{ne_pk}]: site == {observed_site!r}, manifest expects "
                f"{ctx.code!r}"
            )
        observed_ip = _tree_field(tree_row, "ip", "mgmtIp", "managementIp",
                                  "ipAddress")
        if not observed_ip:
            # [Live 2026-12-13 cold run c501ba59] the preconfig row can be
            # complete while the TREE row still shows ip == '': the
            # orchestrator fills `ip` only after the box finishes the
            # post-upgrade reboot.  Both boxes were already on 9.7.2.1 with
            # DHCP leases (.43/.67) minutes after this check declared
            # "IP is empty".  A missing address is therefore a WARNING here —
            # reachability is asserted by the verify stage, which runs later
            # and fails loudly for a box that never comes back.
            detail.setdefault("warnings", []).append(
                f"{appliance} ({hostname}) [{ne_pk}]: tree ip still empty at "
                f"readback — orchestrator bookkeeping lags the post-upgrade "
                f"reboot; verify stage owns reachability")
        if ecos_pin:
            observed_version = _tree_field(tree_row, "softwareVersion",
                                           "version")
            detail.setdefault("software_versions", {})[appliance] = \
                observed_version
            if observed_version != ecos_pin:
                # [Greg 2026-12-13: "the preconfig yaml should be doing all
                # the work if you push it correctly"] the YAML DOES drive
                # the upgrade — the orch runs "Appliance Upgrade" from
                # applianceInfo.softwareVersion — but its reboot posts
                # next_partition=false, so the box returns on the old bank
                # (live ORO1 rows 62/63: "Upgraded Appliance" recorded
                # while both boxes still reported 9.6.4.1_107377).  Post
                # the bank switch once and re-read the authoritative
                # release; only then is a mismatch a real failure.
                banks = _banks(io, ne_pk)
                detail.setdefault("partitions", {})[appliance] = banks
                verdict, row = version_verdict(observed_version, ecos_pin,
                                               banks)
                if verdict == VERSION_ACTIVE_PARTITION:
                    # the box already switched banks; the tree lags
                    reread = _tree_field(tree_row, "softwareVersion",
                                         "version")
                    detail.setdefault("warnings", []).append(
                        f"{appliance} ({hostname}) [{ne_pk}]: tree reported "
                        f"{observed_version!r} but partition "
                        f"p{row.get('partition')} carries {ecos_pin!r} and is "
                        f"ACTIVE — the box is on the pin and the tree "
                        f"readback lags (re-read: {reread!r})"
                    )
                    detail.setdefault("software_versions", {})[appliance] = (
                        reread or ecos_pin)
                elif verdict == VERSION_MISSING:
                    installed = ", ".join(
                        f"p{r.get('partition')}={r.get('build_version')}"
                        f"{' (active)' if r.get('active') else ''}"
                        for r in banks) or "<no partition readback>"
                    raise ValueError(
                        f"preconfig convergence readback for {appliance} "
                        f"({hostname}) [{ne_pk}]: the box runs "
                        f"{observed_version!r}, not the manifest pin "
                        f"{ecos_pin!r}, and NO partition carries that build "
                        f"({installed}) — the staged YAML's upgrade never "
                        f"installed it. Check the ECOS image/portal access; "
                        f"appliance_upgrade (OPT_IN) is the manual recovery."
                    )
                else:
                    standby = row
                    release, landed = _activate_installed_image(
                        io, appliance, ne_pk, ecos_pin)
                    detail.setdefault("activation", {})[appliance] = {
                        "target": ecos_pin,
                        "installed_on_partition": standby.get("partition"),
                        "observed": release,
                        "bank_switch": "landed" if landed else "did not land",
                    }
                    if not landed:
                        raise ValueError(
                            f"preconfig convergence readback for {appliance} "
                            f"({hostname}) [{ne_pk}]: {ecos_pin!r} is "
                            f"installed on partition "
                            f"{standby.get('partition')} but the bank switch "
                            f"did not land — the box still reports "
                            f"{release or '<unknown>'}. Re-post the box "
                            f"reboot with next_partition=true, or re-run "
                            f"appliance_upgrade (OPT_IN)."
                        )
                    observed_version = release
        if expected_region:
            region_entry = region_map.get(ne_pk)
            observed_region = ""
            if isinstance(region_entry, dict):
                observed_region = str(region_entry.get("regionName") or "")
            if observed_region != expected_region:
                raise ValueError(
                    f"preconfig convergence readback for {appliance} "
                    f"({hostname}) [{ne_pk}]: GET /regions/appliances regionName == "
                    f"{observed_region!r}, manifest expects "
                    f"{expected_region!r}"
                )
        # ---- ownership identity (decommission evidence) -----------------
        # [Card t_61afb1c0] Decommission proves ownership by matching the
        # RECORDED per-appliance identity against live ``portalObjectId``
        # values.  This stage used to record only the discovery/approved
        # row id (a numeric queue id such as 97), which can never match a
        # live row (``6b1f85aba80fe9787e434b24``) — so every pipeline-built
        # site was refused as "shared group: live group contains
        # appliances not recorded for this site" and could never be
        # decommissioned.  The tree row this readback already proved
        # (hostname + site) carries the real identity; record it HERE, at
        # build time, rather than teaching decommission to guess.
        portal_id = _tree_field(tree_row, "portalObjectId", "portal_object_id")
        if not portal_id:
            raise ValueError(
                f"preconfig convergence readback for {appliance} "
                f"({hostname}) [{ne_pk}]: the appliance tree row carries no "
                f"portalObjectId — decommission ownership evidence cannot be "
                f"recorded, and a site with no recorded portal identity is "
                f"undecommissionable"
            )
        entry["portalObjectId"] = portal_id
        entry["serial"] = _tree_field(tree_row, "serial")
        entry["groupId"] = _tree_field(tree_row, "groupId", "group_id")
        entry["readback"] = {
            "hostName": observed_host,
            "site": observed_site,
            "ip": observed_ip,
            "softwareVersion": (_tree_field(tree_row, "softwareVersion",
                                            "version")
                                if ecos_pin else None),
            "regionName": expected_region,
            "portalObjectId": portal_id,
            "serial": _tree_field(tree_row, "serial"),
        }
        detail["appliances"].append(entry)
    return detail


def _execute(ctx: BuildContext, io: StageIO,
             tags: dict[str, str]) -> dict[str, Any]:
    """Live registration + discovery poll (spec §1.2, R1-R10).

    Call order: EVE ssh env gate (before any connection) -> R1 portal
    config (in-process) -> R9 pre-check discovery read (idempotency
    fast path: a row already carrying the tag means ZERO console
    writes for that appliance) -> R3-R8 console registration per
    pending appliance -> R9 discovery poll until every tag appears.

    Raises :class:`~pipeline.http.ConfigMissingError` (missing env),
    the shared typed HTTP errors, or :class:`ValueError` (legible
    refusal / loud failure diagnostics).  The account key and name
    live in locals only — never a record, artifact, or summary.
    """
    boundary = _read_instance_boundary(ctx)
    journal_tags = load_mac_assignment_evidence(ctx, boundary)
    pending_tags = {_normalized_tag(ctx.expected_tags[appliance])
                    for appliance in ctx.appliances} & ctx.mac_assignment_pending.keys()
    if pending_tags:
        raise ValueError(
            "Ownership refusal: unconfirmed MAC mutation attempt pending save, reboot and "
            f"verification for {', '.join(sorted(pending_tags))}; rows left untouched.")
    from ..http import CallLedger, scrub
    from . import eve_lab, orch_group

    # ---- env gate: EVE ssh transport before ANY connection (E1 style)
    host, _user, _key_path = eve_lab._ssh_env()

    ledger = CallLedger()

    def _adopt(before: int) -> None:
        io.calls.extend(ledger.records[before:])

    def _ssh(command: str, *, timeout: float = 90.0) -> str:
        """One ledger-recorded ssh probe; a nonzero exit refuses loudly."""
        before = len(ledger.records)
        seq = ledger.begin(STAGE, "eve", "ssh-exec", command)
        _adopt(before)
        try:
            status, out, err = ssh_exec(command, timeout=timeout)
        except Exception as exc:
            ledger.finish(seq, status="ssh-error", ok=False, error=scrub(exc))
            raise ValueError(
                f"ssh exec on the EVE host failed: {scrub(exc)}") from exc
        ok = status == 0
        ledger.finish(seq, status=f"exit {status}", ok=ok,
                      error=None if ok else scrub(err or out)[:300])
        if not ok:
            raise ValueError(
                f"ssh command failed (exit {status}) on the EVE host: "
                f"{command} :: {scrub((err or out)[:300])}")
        return out

    # ---- R1: Cloud Portal account config (in-process only) -----------
    key, account, group = _portal_config(io)

    # ---- R9a: retire PRE-ASSIGNMENT discovery rows (Greg 2026-12-12) ----
    # A factory box phones home on its FIRST boot — before mac_assign wrote
    # the ECOS MACs — carrying the site tag and the OLD serial.  The MAC
    # write + reboot re-registers it under a NEW serial, so the old row can
    # never be approved: the orch answers 500 / "Unable to Connect to the
    # appliance null: null: null" and every poll burns its budget on a
    # serial that no longer exists.  Retire exactly those rows: tag in this
    # stage's set AND discovered BEFORE this stage began.  A warm box's row
    # (mac_assign fast-pathed it, so its tag is not in the set) is never
    # touched, and rows from other sites never match the tag.  The tag set
    # selects candidates only; ownership is checked independently before deny.
    retired_rows: dict[str, Any] = {}
    fresh_after = time.time()
    mac_assigned_tags_norm = {
        _normalized_tag(tag) for tag in ctx.mac_assigned_tags
    }
    stale_tags_norm = {_normalized_tag(tags[appliance])
                       for appliance in ctx.appliances
                       if _normalized_tag(ctx.expected_tags[appliance])
                       in mac_assigned_tags_norm}
    appliance_by_tag_norm = {
        _normalized_tag(tags[appliance]): appliance
        for appliance in ctx.appliances
    }

    def _check_unverified_rows(
            *groups: list[dict[str, Any]],
            console_hosts: dict[str, str | None] | None = None) -> None:
        for group in groups:
            for row in group:
                row_tag = orch_group._tag_of(row)
                if (row_tag in ctx.mac_assignment_unverified_tags
                        and row_tag in appliance_by_tag_norm):
                    confirmed = ctx.mac_assignment_unverified_tags[row_tag] == "confirmed"
                    appliance = appliance_by_tag_norm[row_tag]
                    console_host = (console_hosts or {}).get(appliance)
                    row_host = _row_hostname(row).strip().lower()
                    if (confirmed and console_host and row_host
                            and row_host == console_host.strip().lower()):
                        continue
                    event = ("a late pre-assignment row appeared after MAC mutation"
                             if confirmed else
                             "a pre-assignment row appeared after an unconfirmed "
                             "MAC mutation attempt")
                    raise ValueError(
                        f"Ownership refusal for appliance {appliance_by_tag_norm[row_tag]} "
                        f"tag {row_tag}: {event}; its ownership could not be verified. The row "
                        "was left untouched. Operator recovery is needed: verify "
                        "ownership before removing or recovering the row, and resolve the "
                        "mac_assignment_unverified sidecar marker before rerunning.")

    def _check_replacement_ambiguity(*groups: list[dict[str, Any]]) -> None:
        for row_tag in journal_tags & stale_tags_norm:
            appliance = appliance_by_tag_norm[row_tag]
            captured = _captured_identities(ctx, tags[appliance])
            if (not captured or (boundary is not None
                    and _pinned_devices(ctx, boundary[3]).get(appliance))):
                continue
            candidates = [
                [row for row in group if orch_group._tag_of(row) == row_tag
                 and _valid_serial(_row_serial(row))
                 and not any(_matches_captured_identity(row, identity)
                             for identity in captured)]
                for group in groups]
            serials = {_normalized_identity(_row_serial(row))
                       for group in candidates for row in group}
            portal_ids = {_normalized_identity(row.get("portalObjectId"))
                          for group in candidates for row in group
                          if _normalized_identity(row.get("portalObjectId"))}
            distinct_per_group = [
                {(_normalized_identity(row.get("id")),
                  _normalized_identity(_row_serial(row)),
                  _normalized_identity(row.get("portalObjectId")))
                 for row in group}
                for group in candidates]
            if (len(serials) > 1 or len(portal_ids) > 1
                    or any(len(identities) > 1 for identities in distinct_per_group)):
                raise ValueError(
                    f"Ownership refusal for appliance {appliance} tag {row_tag}: "
                    "ambiguous same-tag replacement candidates; refusing adoption.")

    if stale_tags_norm:
        for row_tag in stale_tags_norm:
            appliance = appliance_by_tag_norm[row_tag]
            tag = tags[appliance]
            identities = _captured_identities(ctx, tag)
            distinct = {(identity.get("id"), identity.get("serial"),
                         identity.get("portalObjectId"))
                        for identity in identities}
            if len(distinct) > 1:
                raise ValueError(
                    f"Ownership refusal for appliance {appliance} tag {tag}: "
                    f"ambiguous same-tag confirmed discovery identities "
                    f"({len(distinct)} distinct; IDs and serials redacted); "
                    "refusing stale cleanup. " + MANUAL_RECOVERY_MESSAGE)
        stale_rows = []
        initial_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/discovered"))
        _check_unverified_rows(initial_rows)
        _check_replacement_ambiguity(initial_rows)
        for row_tag in stale_tags_norm:
            appliance = appliance_by_tag_norm[row_tag]
            tag = tags[appliance]
            pins = _pinned_devices(ctx, boundary[3] if boundary else {}).get(appliance, [])
            captured = _captured_identities(ctx, tag)
            row = match_discovered_row(initial_rows, tag, pins=pins, captured=captured)
            if row is None:
                _zero_serial_row(initial_rows, tag, pins=pins, captured=captured)
        journal = _recovery_journal(boundary[3]) if boundary is not None else {}
        for row in initial_rows:
            row_tag = orch_group._tag_of(row)
            if row_tag not in stale_tags_norm:
                continue
            appliance = appliance_by_tag_norm[row_tag]
            tag = tags[appliance]
            discovered_at = row.get("discoveredTime") or 0
            try:
                discovered_at = float(discovered_at)
            except (TypeError, ValueError):
                discovered_at = 0.0
            if (math.isfinite(discovered_at) and discovered_at > 0
                    and discovered_at.is_integer()
                    and discovered_at <= fresh_after < discovered_at + 1):
                raise ValueError(
                    f"Ownership refusal for appliance {appliance} tag {tag}: "
                    "whole-second discovery timestamp is ambiguous relative to "
                    "the stale cleanup cutoff; refusing stale cleanup. "
                    + MANUAL_RECOVERY_MESSAGE)
            if discovered_at >= fresh_after:
                continue  # registered after the reboot: this is the live box
            captured = _captured_identities(ctx, tag)
            matches_captured = any(_matches_captured_identity(row, identity)
                                   for identity in captured)
            if (row_tag in journal_tags and boundary is not None
                    and _pinned_devices(ctx, boundary[3]).get(appliance)
                    and not matches_captured):
                _check_row_instance_ownership(ctx, appliance, tag, row, boundary)
                continue  # replacement was pinned before an interrupted journal clear
            if captured and not matches_captured:
                if any(_matches_captured_identity(row, identity)
                       for key, identities in journal.items()
                       if _normalized_tag(key) == row_tag
                       for identity in identities
                       if identity.get("mac_change_confirmed") is not True):
                    raise ValueError(
                        f"Ownership refusal for appliance {appliance} tag {tag}: "
                        f"pre-existing appliance row has unconfirmed mac_assign "
                        f"pre-assignment identity evidence; site instance created_utc "
                        f"{boundary[1] if boundary else 'unknown'}; "
                        "refusing stale cleanup. " + MANUAL_RECOVERY_MESSAGE)
                continue
            _check_row_instance_ownership(
                ctx, appliance, tag, row, boundary,
                current_build_stale_cleanup=True)
            row_id = row.get("id")
            if row_id is None:
                continue
            if not any(_normalized_tag(existing_tag) == row_tag
                       and _row_identity(existing_row) == _row_identity(row)
                       for existing_tag, _, existing_row in stale_rows):
                stale_rows.append((tag, row_id, row))
        for tag, row_id, row in stale_rows:
            io.call(STAGE, "orch", "POST", "/appliance/discovered/deny",
                    params={"id": row_id})
            retired_rows[tag] = {"id": row_id, "serial": _row_serial(row)}

    # ---- R9 pre-check: discovery rows that already carry the tag ----
    # One GET up front (it triggers a server-side refresh — documented):
    # an appliance already discovered with its tag needs ZERO console
    # writes (spec §4 fast path).
    rows = orch_group._discovered_rows(
        io.call(STAGE, "orch", "GET", "/appliance/discovered"))
    # ---- [Live calibration 2026-12-08] ALSO check the APPROVED list:
    # an appliance that has graduated past discovery (approved into a
    # group by orch_group on an earlier run) NEVER returns to the
    # discovered list — a discovery-only pre-check made every re-run
    # burn its whole poll budget waiting for a row that cannot exist.
    # Approved rows carry the same applianceInfo.site tag carrier
    # (live-verified: ORO1-EC01/EC02 rows with approved: true).
    approved_rows = orch_group._discovered_rows(
        io.call(STAGE, "orch", "GET", "/appliance/approved"))
    _check_unverified_rows(rows, approved_rows)
    _check_replacement_ambiguity(rows, approved_rows)

    def _check_precheck_ownership(appliance: Appliance, tag: str,
                                  row: dict[str, Any]) -> None:
        normalized_tag = _normalized_tag(tag)
        captured = _captured_identities(ctx, tag)
        record = boundary[3] if boundary is not None else {}
        confirmation = _recovery_confirmed_at(record).get(normalized_tag)
        replacement = (normalized_tag in journal_tags and captured
                       and not _pinned_devices(ctx, record).get(appliance)
                       and not any(_matches_captured_identity(row, identity)
                                   for identity in captured))
        if replacement and any(
                _matches_captured_identity(row, identity)
                for key, identities in _recovery_journal(record).items()
                if _normalized_tag(key) == normalized_tag
                for identity in identities
                if identity.get("mac_change_confirmed") is not True):
            raise ValueError(
                f"Ownership refusal for appliance {appliance} tag {tag}: "
                "unconfirmed mac_assign pre-assignment identity evidence; "
                "refusing adoption.")
        if replacement and confirmation is not None:
            _check_row_instance_ownership(
                ctx, appliance, tag, row, boundary, freshly_registered=True,
                fresh_registration_started=confirmation)
        else:
            _check_row_instance_ownership(ctx, appliance, tag, row, boundary)

    def _pin_replacement(appliance: Appliance, row: dict[str, Any],
                         observed: list[dict[str, Any]]) -> None:
        _pin_instance_devices(ctx, boundary, {appliance: row})
        tag = tags[appliance]
        normalized_tag = _normalized_tag(tag)
        captured = _captured_identities(ctx, tag)
        if (normalized_tag in journal_tags
                and not any(_matches_captured_identity(candidate, identity)
                            for candidate in [row, *observed]
                            if orch_group._tag_of(candidate) == normalized_tag
                            for identity in captured)):
            clear_mac_assignment_evidence(ctx, tag, boundary, confirmed_only=True)
            journal_tags.remove(normalized_tag)

    entries: dict[str, dict[str, Any]] = {}
    identity_rows: dict[str, dict[str, Any]] = {}
    pending: list[Appliance] = []
    tree_cache: dict[str, Any] = {}

    def _resolve_rows(appliances: list[Appliance], candidates: list[dict[str, Any]]
                      ) -> dict[str, dict[str, Any] | None]:
        resolved: dict[str, dict[str, Any] | None] = {}
        for appliance in appliances:
            tag = tags[appliance]
            pins = _pinned_devices(ctx, boundary[3] if boundary else {}).get(appliance, [])
            captured = _captured_identities(ctx, tag)
            row = match_discovered_row(candidates, tag, pins=pins, captured=captured)
            if row is None:
                _zero_serial_row(candidates, tag, pins=pins, captured=captured)
            resolved[appliance] = row
        return resolved

    precheck_rows = _resolve_rows(list(ctx.appliances), rows + approved_rows)
    for appliance in ctx.appliances:
        tag = tags[appliance]
        row = precheck_rows[appliance]
        if row is not None and row in rows:
            _check_precheck_ownership(appliance, tag, row)
            identity_rows[appliance] = row
            _pin_replacement(appliance, row, rows + approved_rows)
            entries[appliance] = {
                "appliance": appliance,
                "hostname": ctx.hostnames[appliance],
                "tag": tag,
                "already_registered": True,
                "skip_reason": ("registration verified from orch state "
                                "(site tag present; zero console reads)"),
                "console_port": None,
                "registered": True,
                "tag_matches": True,
                "cleared_previous_tag": None,
                "discovery_id": row.get("id"),
                "serial": _row_serial(row) or None,
                "poll_attempts": 0,
            }
            continue
        if row is not None:
            _check_precheck_ownership(appliance, tag, row)
            identity_rows[appliance] = row
            _pin_replacement(appliance, row, rows + approved_rows)
            entries[appliance] = {
                "appliance": appliance,
                "hostname": ctx.hostnames[appliance],
                "tag": tag,
                "already_registered": True,
                "skip_reason": ("registration verified from orch state "
                                "(site tag present; zero console reads)"),
                "console_port": None,
                "registered": True,
                "tag_matches": True,
                "cleared_previous_tag": None,
                "discovery_id": None,
                "approved_id": row.get("id"),
                "serial": _row_serial(row) or None,
                "poll_attempts": 0,
            }
            continue
        row, provenance = _corroborate_zero_serial(
            io, ctx, appliance, tag, rows + approved_rows, tree_cache,
            boundary)
        if row is not None:
            identity_rows[appliance] = row
            _pin_replacement(appliance, row, rows + approved_rows)
            entries[appliance] = {
                "appliance": appliance,
                "hostname": ctx.hostnames[appliance],
                "tag": tag,
                "already_registered": True,
                "skip_reason": ("registration verified from orch state "
                                "(site tag present; zero console reads; the "
                                "portal row's serial is still 000000000000 — "
                                "identity corroborated by the appliance tree)"),
                "console_port": None,
                "registered": True,
                "tag_matches": True,
                "cleared_previous_tag": None,
                "discovery_id": row.get("id"),
                "serial": _row_serial(row) or None,
                "serial_source": "appliance-tree",
                "matched_on": provenance,
                "poll_attempts": 0,
            }
            continue
        pending.append(appliance)

    # Greg's post-join invariant: tree presence forbids console access even
    # when the expected site tag is missing.  That is inconsistent orch
    # state to repair outside this pre-join registration path, never a reason
    # to guess the unknowable post-enrollment console password.
    if pending:
        if "tree" not in tree_cache:
            tree_cache["tree"] = orch_group._discovered_rows(
                io.call(STAGE, "orch", "GET", "/appliance"))
        tree_rows = tree_cache["tree"]
        enrolled_pending = []
        for appliance in pending:
            if any(orch_group.tree_row_is_ours(ctx, row, appliance)
                   for row in tree_rows):
                enrolled_pending.append(appliance)
        if enrolled_pending:
            names = ", ".join(
                f"{appliance} ({ctx.hostnames[appliance]})"
                for appliance in enrolled_pending)
            raise ValueError(
                f"registration orch-state inconsistency for {names}: box is "
                "enrolled in GET /appliance but the expected site tag is "
                "absent from discovered/approved state — zero console calls "
                "by post-join invariant; repair/reset the orch record"
            )

    # ---- R9b: denied rows wall re-discovery — clear OURS, never others' --
    # [live 2026-12-10, runs 2dd9a7b2/76a3b4d8] deleting site appliances in
    # the orch UI moves still-phoning-home boxes to /appliance/denied, and
    # a denied serial NEVER re-enters discovery — a warm poll, a fresh
    # reboot, and even a console re-registration were all live-proven
    # insufficient while the denied row existed.  The unlock is the orch's
    # own route POST /appliance/rediscoverAppliance?id=<denied row id>
    # (QUERY param, live-calibrated: JSON body forms and every other param
    # name answer 400; the denied row's own id is the operand).  Only rows
    # carrying OUR tags are unlocked — an unrelated denied row (another
    # operator's deny, e.g. a different site) is recorded, never touched.
    denied_cleared: dict[str, Any] = {}
    if pending:
        denied_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/denied"))
        _check_unverified_rows(denied_rows)
        denied_matches = _resolve_rows(list(pending), denied_rows)
        for appliance in list(pending):
            row = denied_matches[appliance]
            if row is None:
                continue
            _check_row_instance_ownership(
                ctx, appliance, tags[appliance], row, boundary)
            deny_id = row.get("id")
            if deny_id is None:
                raise ValueError(
                    f"denied row for {appliance} (tag {tags[appliance]}) "
                    f"carries no id — the rediscoverAppliance unlock needs "
                    f"it; inspect the row in the UI and re-run"
                )
            io.call(STAGE, "orch", "POST", "/appliance/rediscoverAppliance",
                    params={"id": deny_id})
            denied_cleared[appliance] = deny_id

    # ---- R3: console ports, re-read from ps every run ----------------
    console_ports: dict[str, int] = {}
    if pending:
        out = _ssh("ps -eo args | grep qemu_wrapper | grep -v grep")
        for line in out.splitlines():
            name_match = _PS_NAME_RE.search(line)
            port_match = _PORT_RE.search(line)
            if not name_match or not port_match:
                continue
            name = name_match.group(1)
            for appliance in pending:
                role = appliance  # ec01 / ec02
                if (console_ports.get(appliance) is None
                        and _NAME_RE[role].search(name)
                        and ctx.name.lower() in name.lower()):
                    console_ports[appliance] = int(port_match.group(1))
        for appliance in pending:
            if console_ports.get(appliance) is None:
                raise ValueError(
                    f"no running qemu_wrapper console line matches "
                    f"{appliance} (site {ctx.name!r}, expected-tag "
                    f"{tags[appliance]}) in ps — the node is not running: "
                    "run eve_start first (console ports are re-read from "
                    "ps every run and never cached)"
                )

    # ---- R4-R8: console registration per pending appliance -----------
    registration_attempt_at: dict[str, float] = {}
    for appliance in pending:
        registration_attempt_at[appliance] = time.time()
        entries[appliance] = _register_on_console(
            ctx, io, ledger, _adopt, host, console_ports[appliance],
            appliance, tags[appliance], key, account, group)

    # ---- R9: discovery poll until every pending tag appears ----------
    # [Live 2026-12-11, ORO1 build 66cfa922 — FALSE NEGATIVE] ec01 was
    # registered, auto-applied and APPROVED out of /appliance/discovered
    # BEFORE this poll started (its preconfig apply began 19:16:26; the
    # poll ran 19:18:28-19:28:28 and never saw its tag again), while
    # ec02 — still sitting in discovered — matched fine and the run died
    # on a box that was already approved.  A box approved WITH OUR TAG
    # is discovered: every iteration reads BOTH lists and a tag found in
    # EITHER counts as found (an approved match goes straight to the
    # preconfig convergence gate).
    poll_started = time.monotonic()
    attempts = 0
    still_pending = list(pending)
    matched_on: dict[str, int] = {}
    matched_list: dict[str, str] = {}
    last_rows: list[dict[str, Any]] = rows
    last_approved: list[dict[str, Any]] = approved_rows
    console_hosts = {appliance: entries[appliance].get("console_hostname")
                     for appliance in pending}
    while still_pending:
        attempts += 1
        last_rows = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/discovered"))
        last_approved = orch_group._discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/approved"))
        _check_unverified_rows(last_rows, last_approved, console_hosts=console_hosts)
        tree_probe: dict[str, Any] = {}  # one corroboration read per iteration
        poll_matches = _resolve_rows(list(still_pending), last_rows + last_approved)
        for appliance in list(still_pending):
            tag = tags[appliance]
            row = poll_matches[appliance]
            source = "discovered" if row in last_rows else "approved"
            if row is not None:
                _check_row_instance_ownership(
                    ctx, appliance, tag, row, boundary,
                    freshly_registered=True,
                    fresh_registration_started=registration_attempt_at.get(appliance))
            if row is None:
                # a tag-carrying row whose portal serial never populated:
                # accept ONLY when the appliance tree independently proves
                # it (site + rendered hostname + real serial).  The probe is
                # fresh EVERY iteration — never a stale tree read.
                row, source = _corroborate_zero_serial(
                    io, ctx, appliance, tag, last_rows + last_approved,
                    tree_probe, boundary, freshly_registered=True,
                    fresh_registration_started=registration_attempt_at.get(appliance))
            if row is None:
                continue
            identity_rows[appliance] = row
            _pin_replacement(appliance, row, last_rows + last_approved)
            matched_on[appliance] = attempts
            matched_list[appliance] = source
            still_pending.remove(appliance)
            entry = entries[appliance]
            entry["matched_list"] = source
            if source == "discovered":
                entry["discovery_id"] = row.get("id")
            else:
                # approved before/during the poll — the row id is the
                # APPROVED id (the pre-check's approved branch spells it
                # that way); there is no discovery row left to record.
                entry["approved_id"] = row.get("id")
            entry["serial"] = _row_serial(row) or None
        if not still_pending:
            break
        if time.monotonic() - poll_started >= DISCOVERY_POLL_BUDGET_S:
            break
        time.sleep(DISCOVERY_POLL_INTERVAL_S)

    if still_pending:
        pending_tags = [tags[app] for app in still_pending]
        raise ValueError(_poll_failure_text(
            ctx, still_pending, pending_tags, attempts,
            last_rows + last_approved))

    for appliance in pending:
        entry = entries[appliance]
        entry["poll_attempts"] = matched_on[appliance]
        entry["elapsed_s"] = round(
            time.monotonic() - poll_started, 1)

    # ---- [Greg 2026-12-11] preconfig convergence gate (default lane) ---
    # The preconfig-only lane's last responsibility for the EC-Vs:
    # wait for autoApply to land the staged row, then prove hostname /
    # site / IP / ECOS pin / region.  The wizard lane has no staged rows
    # and keeps its byte-identical run, so the gate is lane-gated.
    gate: dict[str, Any] | None = None
    cluster_profile: dict[str, Any] | None = None
    if ctx.lane == "preconfig_ztp":
        gate = _preconfig_convergence_gate(ctx, io, tags)
        if ctx.is_traditional_ha:
            cluster_profile = _ensure_traditional_ha_cluster_profile(ctx, io)

    detail: dict[str, Any] = {
        "code": ctx.code,
        "account_config": {
            "ok": True,
            "source": ("GET /spPortal/config (in-process only — key/name "
                       "values never recorded)"),
        },
        "appliances": [entries[appliance] for appliance in ctx.appliances],
        "denied_cleared": denied_cleared,
        "stale_rows_retired": retired_rows,
        "discovery": {
            "precheck_rows": len(rows),
            "polls": attempts,
            "matched_list": matched_list,
            "interval_s": DISCOVERY_POLL_INTERVAL_S,
            "budget_s": DISCOVERY_POLL_BUDGET_S,
            "side_effect": ("every GET triggers a server-side discovery "
                            "refresh (documented read with a side effect)"),
        },
    }
    if gate is not None:
        detail["preconfig_convergence"] = gate
        _mirror_ownership_identity(detail["appliances"],
                                   gate.get("appliances") or [])
    if cluster_profile is not None:
        detail["cluster_profile"] = cluster_profile
    _pin_instance_devices(ctx, boundary, identity_rows)
    return detail


def _mirror_ownership_identity(entries: list[dict[str, Any]],
                               convergence: list[dict[str, Any]]) -> None:
    """Copy the gate's recorded ownership identity onto the per-appliance
    entries, so ``ecv-register-execute.json`` carries ``nePk`` +
    ``portalObjectId`` in the ``appliances[]`` list decommission reads.

    [Card t_61afb1c0] The artifact's ``appliances[]`` entries used to hold
    only ``discovery_id`` / ``approved_id`` (numeric orch queue ids).  The
    decommission ownership gate needs the identity a live row carries —
    ``portalObjectId`` (+ its ``nePk``) — and it must come from the build
    record, never from live state, or the gate would be proving ownership
    with the very data it is supposed to verify.  Never synthesize a
    value here: a missing identity stays missing and decommission refuses
    loudly with "portal object id or nePk is missing".
    """
    by_appliance = {str(row.get("appliance")): row for row in convergence
                    if isinstance(row, dict)}
    for entry in entries:
        row = by_appliance.get(str(entry.get("appliance")))
        if not row:
            continue
        for key in ("nePk", "portalObjectId", "groupId"):
            value = row.get(key)
            if value:
                entry[key] = value


def _poll_failure_text(ctx: BuildContext, still_pending: list[Appliance],
                       pending_tags: list[str], attempts: int,
                       rows: list[dict[str, Any]]) -> str:
    """The loud budget-expiry diagnostic (spec §3): observed NON-SECRET
    fields only, and the calibration rule stated outright when a
    hostname-matched row's site differs from the expected tag."""
    hostnames = []
    for appliance in still_pending:
        hostnames.append(ctx.hostnames[appliance])
        hostnames.append(f"{ctx.name}-{appliance}")
    observed = _observed_fields(rows, pending_tags, hostnames)
    parts = [
        "discovery poll expired without every tag: still pending "
        + ", ".join(f"{app} (tag {tag})"
                    for app, tag in zip(still_pending, pending_tags))
        + f" after {attempts} poll(s) within "
        f"{DISCOVERY_POLL_BUDGET_S:.0f}s",
        "observed non-secret rows: " + "; ".join(
            f"site={row['site']!r} hostname={row['hostname']!r} "
            f"serial={row['serial']!r} model={row['model']!r}"
            + (" [zero-serial: seen but never usable]" if row["zero_serial"]
               else "")
            for row in observed),
    ]
    calibration = [row for row in observed
                   if row["hostname_match"]
                   and (row["site"] or "").upper()
                   not in {tag.upper() for tag in pending_tags}]
    if calibration:
        parts.append(
            "CALIBRATION STOP: a discovered row matches an expected "
            "hostname but its applianceInfo.site does not equal the "
            "derived tag — the registration-Site-arg mechanism did NOT "
            "reproduce end to end. STOP and report this run; do NOT "
            "approve (spec §0.1 calibration caveat)"
        )
    parts.append(
        "registration reached the console but the Orchestrator never "
        "discovered the row — check Cloud Portal registration state and "
        "the EC-V's uplink before re-running")
    return " — ".join(parts)


# ------------------------------------------------- console failure seam
def _console_tail(exc: BaseException, *, account: str = "",
                  key: str = "") -> str:
    """The REDACTED text of a console-seam failure — the only form that
    may reach a ledger error field or a summary.

    Two layers, matching the eve_start console-timeout precedent:

    1. :func:`redact_console_text` over the scrubbed message —
       whitespace-normalized echo drop (the ``system registration``
       line, which carries the account KEY) + >=16-char alnum redaction;
    2. an outright blank of the account NAME and key — they are local,
       not necessarily env values, so ``scrub()`` may not know them.

    Returns "" when redaction consumed everything (callers substitute a
    legible placeholder naming the exception type).
    """
    text = scrub_local(exc)
    for secret in (key, account):
        if secret:
            text = text.replace(secret, "<REDACTED>")
    text = redact_console_text(text)
    return text.strip()


def _console_failure(exc: BaseException, appliance: Appliance, port: int,
                     *, step: str, attempt: int,
                     account: str = "", key: str = "") -> ValueError:
    """A console-seam ``TimeoutError``/``OSError`` -> a redacted,
    legible :class:`ValueError`.

    ``TelnetConsole.read_until``'s TimeoutError embeds the raw console
    tail (``buf[-120:]``) — at registration time that tail carries the
    echoed ``system registration`` line, and the account NAME is not in
    env, so ``scrub()`` alone would let it escape the stage.  Converting
    here keeps the message redacted AND makes ``run()``'s
    ``except (HttpCallError, ValueError)`` map it to a failed
    StageResult instead of letting the raw TimeoutError propagate.
    """
    tail = _console_tail(exc, account=account, key=key)
    if not tail:
        tail = (f"{type(exc).__name__} (captured console output "
                "redacted — the tail carried the registration echo)")
    return ValueError(
        f"console interaction with {appliance} (port {port}) failed: "
        f"step={step} attempt={attempt}/{LOGIN_ATTEMPTS} {tail} — "
        "the console tail is echo-suppressed before it can "
        "reach any record (spec §2.3)"
    )


def _register_on_console(ctx: BuildContext, io: StageIO,
                         ledger: "CallLedgerLike",
                         _adopt, host: str, port: int,
                         appliance: Appliance, tag: str,
                         key: str, account: str,
                         group: str) -> dict[str, Any]:
    """R4-R8 for ONE appliance: console login -> pre-check show ->
    (only when needed) registration write -> write memory -> verify show.

    Echo suppression applies to EVERY captured console string before
    it can reach a record (see :func:`redact_console_text`); only
    booleans and non-secret fields leave this function.  Console
    ``TimeoutError``/``OSError`` from a read or a write is converted
    to a redacted :class:`ValueError` (:func:`_console_failure`) so it
    can never escape this stage raw.
    """
    before = len(ledger.records)
    seq = ledger.begin(STAGE, "eve", "telnet", f"{host}:{port}")
    _adopt(before)
    session: Any = None
    observed_hosts: set[str] = set()
    prompt_hosts = expected_prompt_hosts(ctx, appliance)
    try:
        def _pace() -> None:
            time.sleep(CONSOLE_PACE_S)

        def _read(step: str) -> str:
            """One prompt-bounded read, echo-suppressed on capture.

            Bounded by whichever prompt the console is at — operator
            ``> `` or configure-mode ``(config) #`` (live-calibrated
            2026-12-08: the old single ``#`` landmark never matched
            the operator prompt a factory admin actually lands on).

            A read timeout/OSError carries the raw console tail in its
            message — redacted and re-raised as ValueError, never
            propagated raw (it would bypass scrub() for the NAME).
            """
            try:
                raw = session.read_until_any(
                    READ_PROMPTS, CONSOLE_READ_TIMEOUT_S)
            except (TimeoutError, OSError) as exc:
                raise _console_failure(exc, appliance, port,
                                       step=step, attempt=attempt,
                                       account=account, key=key) from exc
            text = redact_console_text(raw)
            hostname = _prompt_hostname(text, prompt_hosts)
            if hostname is not None:
                observed_hosts.add(hostname)
            return text

        def _send(line: str, step: str) -> None:
            """One paced console write; a transport failure is redacted
            the same way a read failure is (the line being sent may be
            the registration command)."""
            try:
                session.send_line(line)
            except (TimeoutError, OSError) as exc:
                raise _console_failure(exc, appliance, port,
                                       step=step, attempt=attempt,
                                       account=account, key=key) from exc

        # A lost post-authentication session can occur at any point in
        # the conversation. After a write attempt, read back before
        # deciding whether it is safe to send the command again.
        attempt = 0
        retry_started = time.monotonic()
        cleared_previous_tag: str | None = None
        cleared_stale_registration = False
        stale_console_registration = False
        registration_attempted = False
        while True:
            attempt += 1
            post_authentication = False
            try:
                session, login_evidence, shell_prompt = _console_login(
                    host, port, appliance, secrets=(key, account),
                    attempt=attempt,
                    expected_hosts=expected_prompt_hosts(ctx, appliance))
                post_authentication = True
                # ---- pre-check (idempotency flavor 2): is the tag set?
                _pace()
                _send("show system registration", "precheck-show")
                pre_registered, pre_matches, pre_observed = \
                    _registration_state(_read("precheck-show"), tag)

                resume_save = (registration_attempted and pre_registered
                               and (pre_matches or pre_observed is None))
                if not resume_save:
                    _pace()
                    _send("configure terminal", "configure-terminal")
                    _read("configure-terminal")
                    if pre_registered and pre_observed:
                        # Clear a different or stale same-tag registration.
                        _pace()
                        if cleared_previous_tag is None:
                            cleared_previous_tag = pre_observed
                        cleared_stale_registration |= pre_matches
                        _send("no system registration", "stale-clear")
                        _read("stale-clear")
                    stale_console_registration |= (
                        pre_matches or cleared_stale_registration)

                    # The command may have taken effect even if send fails.
                    line = registration_line(key, account, group, tag)
                    _pace()
                    registration_attempted = True
                    _send(line, "registration-send")
                    reply = _read("registration-reply")
                    if _UNRECOGNIZED_RE.search(reply):
                        raise ValueError(
                            f"the console rejected the registration line for "
                            f"{appliance} step=registration-reply "
                            f"attempt={attempt}/{LOGIN_ATTEMPTS} "
                            "('Unrecognized command' in the reply, "
                            "redacted) — check the ECOS registration syntax against "
                            "pipeline.md phase 8 (the reply is never recorded)"
                        )
                    # write memory is a privileged command.
                    _pace()
                    _send("exit", "exit-config")
                    _read("exit-config")

                _pace()
                _send("write memory", "write-memory")
                _read("write-memory")

                # The Site field settles after the portal handshake.
                deadline = time.monotonic() + REGISTRATION_SETTLE_BUDGET_S
                while True:
                    _pace()
                    _send("show system registration", "verify-show")
                    _registered, tag_matches, _observed = \
                        _registration_state(_read("verify-show"), tag)
                    if tag_matches or time.monotonic() >= deadline:
                        break
                    time.sleep(REGISTRATION_SETTLE_INTERVAL_S)
                if not tag_matches:
                    raise ValueError(
                        f"registration verification failed for {appliance}: "
                        f"step=verify-show attempt={attempt}/{LOGIN_ATTEMPTS}\n"
                        "'show system registration' (redacted, booleans only) "
                        "does not show the expected tag within "
                        f"{REGISTRATION_SETTLE_BUDGET_S:.0f}s of the write — "
                        "the site field settles after the appliance completes "
                        "its portal handshake, so the write may still be in "
                        "flight (check the box's portal reachability); "
                        "nothing is approved"
                    )
                break
            except Exception as exc:
                transient = (
                    post_authentication
                    and isinstance(exc, ValueError)
                    and str(exc).startswith(
                        f"console interaction with {appliance} "
                        f"(port {port}) failed:")
                )
                if not transient:
                    raise
                if attempt >= LOGIN_ATTEMPTS:
                    raise ValueError(
                        f"{exc} — after {attempt} attempts over "
                        f"{time.monotonic() - retry_started:.0f}s"
                    ) from exc
                if session is not None:
                    try:
                        session.close()
                    except Exception:  # pragma: no cover - best-effort
                        pass
                    session = None
                time.sleep(LOGIN_RETRY_INTERVAL_S)
        entry: dict[str, Any] = {
            "appliance": appliance,
            "hostname": ctx.hostnames[appliance],
            "tag": tag,
            "already_registered": False,
            "console_port": port,
            "console_login_evidence": login_evidence,
            "console_prompt_evidence": shell_prompt,
            "console_hostname": (next(iter(observed_hosts))
                                 if len(observed_hosts) == 1 else None),
            "registered": False,
            "tag_matches": False,
            "cleared_previous_tag": cleared_previous_tag,
        }
        if stale_console_registration or cleared_stale_registration:
            entry["stale_console_registration"] = True

        entry["registered"] = True   # tag_matches implies a live registration
        entry["tag_matches"] = tag_matches
        ledger.finish(seq, status="registered", ok=True)
        return entry
    except Exception as exc:
        if ledger.records[seq - 1]["ok"] is None:
            # The telnet ledger error field carries REDACTED text only
            # (fix: a raw console TimeoutError tail must not ride here).
            error = _console_tail(exc, account=account, key=key)
            ledger.finish(
                seq, status="console-failed", ok=False,
                error=error or f"{type(exc).__name__} (console output "
                               "redacted — the captured tail carried "
                               "the registration echo)")
        if isinstance(exc, ValueError):
            message = str(exc)
            for secret in (key, account):
                if secret:
                    message = message.replace(secret, "<REDACTED>")
            if message != str(exc):
                raise ValueError(message) from exc
        raise
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:  # pragma: no cover - best-effort
                pass


def scrub_local(exc: BaseException) -> str:
    """Scrub an exception text without importing pipeline.http twice."""
    from ..http import scrub

    return scrub(exc)


#: [2026-12-09 live evidence, ALP1] a console that answers NOTHING
#: right after eve_start started the node is mid-boot/first-boot settle,
#: NOT a credential problem: hours later the same port nudge-adopts at
#: its prompt on poll 1.  Silence therefore gets its own budget (a
#: nudge every CONSOLE_SETTLE_INTERVAL_S); the strict FACTORY_ATTEMPTS
#: limit applies ONLY once a prompt is actually visible.
CONSOLE_SETTLE_BUDGET_S = 600.0
CONSOLE_SETTLE_INTERVAL_S = 15.0


def _is_transient_no_prompt(exc: BaseException | None) -> bool:
    """True for the TRANSIENT no-output/no-prompt class, false for a
    credential verdict.

    Transient (retried by :data:`LOGIN_ATTEMPTS`): a read timeout or
    transport error whose console tail shows NO login prompt — the box
    printed build/version text (or nothing) instead of a prompt.

    NOT transient (never retried): the tail went back to ``login:``
    (the factory login looping) or answered ``Login incorrect`` — that
    is a credential verdict, and the ladder's own
    :data:`FACTORY_ATTEMPTS` doctrine decides it.  Any other exception
    type (a fake's assert, a scripted-script miss) keeps the
    pre-existing rejection handling untouched.
    """
    if not isinstance(exc, (TimeoutError, OSError)):
        return False
    text = str(exc)
    if LOGIN_PROMPT in text:
        return False
    if re.search(r"login incorrect", text, re.IGNORECASE):
        return False
    return True


_TERMINAL_PROMPT_RE = re.compile(
    r"(?P<host>[A-Za-z0-9_.-]+)(?:\s*\(config\))?(?:\s+login:|\s*[>#])"
)
#: Factory EC-V hostname (live: silverpeak-0b18dc, silverpeak-911816).
_FACTORY_HOST_RE = re.compile(r"silverpeak-[0-9a-f]{6}", re.IGNORECASE)


def _prompt_hostname(text: str, expected_hosts: Sequence[str]) -> str | None:
    expected = {host.strip().lower() for host in expected_hosts if host}
    candidates = (match.group("host").lower()
                  for match in _TERMINAL_PROMPT_RE.finditer(text))
    return next((host for host in reversed(list(candidates))
                 if _FACTORY_HOST_RE.fullmatch(host) or host in expected), None)


def expected_prompt_hosts(ctx: BuildContext, appliance: Appliance
                          ) -> tuple[str, ...]:
    """Prompt identities for *appliance*: the configured site hostname."""
    return (ctx.hostnames[appliance],)


def prompt_line_matches(line: str, expected_hosts: Sequence[str],
                        appliance: str | None = None) -> bool:
    """True when *line* is a prompt whose host token is a known identity.

    Known identities: any of *expected_hosts* (case-insensitive), the
    factory ``silverpeak-<6 hex>`` form, and, only when no expected hosts
    are supplied, the legacy appliance-suffix form.
    """
    found = _TERMINAL_PROMPT_RE.fullmatch(line)
    if found is None:
        return False
    host = found.group("host").lower()
    if _FACTORY_HOST_RE.fullmatch(host):
        return True
    if host in {name.strip().lower() for name in expected_hosts if name}:
        return True
    return (not expected_hosts and bool(appliance)
            and host.endswith(f"-{str(appliance).lower()}"))


def read_until_terminal_prompt(session: Any, patterns: list[str],
                               timeout: float, *,
                               expected_hosts: Sequence[str],
                               appliance: str | None = None) -> str:
    """Accumulate landmark reads until the trailing line is a prompt.

    The trailing line only counts as a prompt when its host token is an
    expected identity; prompt-looking banner prose is never accepted.
    """
    def is_prompt(line: str) -> bool:
        return prompt_line_matches(line, expected_hosts, appliance)

    reader = getattr(session, "read_terminal_prompt", None)
    if callable(reader) and getattr(session, "_sock", None) is not None:
        return reader(patterns, timeout, is_prompt)
    deadline = time.monotonic() + timeout
    remaining = timeout
    text = ""
    while True:
        if len(patterns) == 1:
            text += session.read_until(patterns[0], remaining)
        else:
            text += session.read_until_any(list(patterns), remaining)
        line = text.rsplit("\n", 1)[-1].strip()
        if is_prompt(line):
            return text
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"console never showed any of {patterns!r} within "
                f"{timeout:.0f}s (last output: {text[-120:]!r})"
            )


def _console_login(host: str, port: int, appliance: Appliance, *,
                   ready_session: Any = None,
                   ready_prompt: str | None = None,
                   before_open: Callable[[], None] | None = None,
                   secrets: tuple[str, ...] = (),
                   attempt: int | None = None,
                   stop_on_lockout: bool = False,
                   expected_hosts: Sequence[str] = ()):
    """R4 — cold-box console session at a shell prompt, admin/admin.

    A caller-supplied ``before_open`` guard runs before every fresh
    connection, not ready-session reuse; its exceptions abort, not retry.
    ``ready_prompt`` may contain a full boot/EULA banner.  Only the
    trailing prompt line is classified, with an explicit trailing
    ``login:`` taking precedence over shell-like text.
    ``expected_hosts`` are the configured prompt identities; the factory
    ``silverpeak-<hex>`` form and the ``-<appliance>`` suffix are always
    accepted, so a banner fragment never reads as a prompt.
    ``stop_on_lockout`` makes an explicit account lockout fail immediately,
    even without an unlock timer, instead of waiting and retrying.

    Three failure KINDS, three budgets:

    - **silence** (no prompt after the nudge, connect refused, reset) —
      the node was likely started moments ago by ``eve_start``; retried
      with a nudge every :data:`CONSOLE_SETTLE_INTERVAL_S` for up to
      :data:`CONSOLE_SETTLE_BUDGET_S`.  Silence is never a credential
      verdict, so it never burns a login attempt.
    - **transient no-prompt** (a prompt WAS visible, then a later
      prompt read timed out with build/version text instead of a
      prompt) — retried up to :data:`LOGIN_ATTEMPTS` times,
      :data:`LOGIN_RETRY_INTERVAL_S` apart, EACH attempt with a FRESH
      console open (the failed session is closed first), so a booting
      box has wall-clock time to progress.

      [LIVE — run 7ec22e73, 2026-12-13 00:46:02] mac_assign PASSED
      end to end on both boxes (4 writes, ``rebooted: true``,
      ``verified: true``, real post-reboot MACs read back ~00:45:40)
      and ecv_register opened the SAME port 22 s later — inside the
      box's post-reboot console transition (getty re-init / a second
      config-boot), where the console printed build text instead of a
      prompt::

          console never showed any of ['> ', '(config)#', ' #'] within 20s
          (last output: "1-dev 2026-09-27 12:22:16 x86_64\\r\\n
          sptest@ecos-build-2:unknown'\\r\\n\\n")

      The box was probed STABLE at ``login:`` minutes later, so this
      is a transient console STATE in the handoff window — never a
      payload bug and never a credential verdict.
    - **lockout** (``account is locked ... N minute left to unlock``) —
      by default, waits the stated window and retries factory without
      burning one of :data:`FACTORY_ATTEMPTS` (four rapid live failures
      locked both boxes).  ``stop_on_lockout=True`` instead fails
      immediately for callers that must not wait or retry.
    - **rejection** (a prompt IS visible but login loops back to
      ``login:``) — retried ONCE (:data:`FACTORY_ATTEMPTS`), then the cold
      path STOPS loudly.  NEVER retried by the transient budget above.
      Enrolled boxes never reach this helper (pitfalls #21).
    """
    def evidence(text: str) -> str:
        for secret in secrets:
            if secret:
                text = text.replace(secret, "<REDACTED>")
        return redact_console_text(text).strip()[:120]

    identity = {"expected_hosts": tuple(expected_hosts),
                "appliance": str(appliance)}
    deadline = time.monotonic() + CONSOLE_SETTLE_BUDGET_S
    last = "never connected"
    rejections = 0
    transient = 0
    transient_started: float | None = None
    while True:
        session = ready_session
        step = "login:prompt"
        if ready_prompt is None and before_open is not None:
            before_open()
        try:
            if ready_prompt is not None:
                # A caller may perform a longer appliance-boot wait and
                # hand us the session plus the prompt it already consumed.
                # Authentication below is otherwise exactly the same.
                first = ready_prompt
                ready_session = None
                ready_prompt = None
            else:
                session = open_console(host, port)
                # [2026-12-08 live evidence] an idle getty prints its prompt
                # ONCE — a session attaching after the prompt was printed
                # sees silence until nudged.  A bare newline reprints
                # whatever prompt the guest tty is at.
                session.send_line("")
                first = read_until_terminal_prompt(session,
                    [LOGIN_PROMPT, *READ_PROMPTS],
                    CONSOLE_READ_TIMEOUT_S, **identity)
        except Exception as exc:
            # silence / refused / reset — a mid-boot console, not a
            # credential failure: settle-retry within the budget.
            metadata = f"step={step}"
            if attempt is not None:
                metadata += f" attempt={attempt}/{LOGIN_ATTEMPTS}"
            last = (f"{metadata} {type(exc).__name__}: "
                    + (_console_tail(exc)
                       or "console silent (no prompt after the nudge)"))
            if session is not None:
                try:
                    session.close()
                except Exception:  # pragma: no cover - best-effort
                    pass
            if time.monotonic() >= deadline:
                raise ValueError(
                    f"console for {appliance} (port {port}) never "
                    f"answered {CONSOLE_SETTLE_BUDGET_S:.0f}s of nudges "
                    f"({last}) — silence is NOT a credential verdict: "
                    "eve_start started this node moments ago and a "
                    "first-boot EC-V can take minutes to settle at its "
                    "prompt.  If it stays silent: check qemu CPU on the "
                    "EVE host (150-180% = spin, pitfalls #25; one "
                    "stop->start is the documented recovery)"
                )
            time.sleep(CONSOLE_SETTLE_INTERVAL_S)
            continue
        try:
            # Reads end at the matched landmark; earlier banner lines
            # may contain shell-like text without being a shell prompt.
            trailing_prompt = first.rsplit("\n", 1)[-1].strip("\r")
            is_login = trailing_prompt.rstrip().endswith(LOGIN_PROMPT)
            if not is_login and (PROMPT_CONF in trailing_prompt
                                 or PROMPT_CONF_COMPACT in trailing_prompt):
                step = "login:config-exit"
                session.send_line("exit")
                shell_prompt = read_until_terminal_prompt(
                    session, [PROMPT_PRIV], LOGIN_RESPONSE_TIMEOUT_S,
                    **identity)
                return session, evidence(first), evidence(shell_prompt)
            elif not is_login and PROMPT_OP in trailing_prompt:
                # Already authenticated at OPERATOR level: an earlier
                # session's login persists on the guest tty (live
                # evidence: a failed attempt left the console at
                # 'silverpeak-xxxxxx > ').  That is state, not a guess
                # — escalate from here, never re-credential.
                prompt_line = first
            elif not is_login and PROMPT_PRIV in trailing_prompt:
                # Adopted ALREADY-PRIVILEGED: nothing to escalate.
                return session, evidence(first), evidence(first)
            else:
                prompt_line = first
                step = "login:username"
                session.send_line(CONSOLE_USER)
                session.read_until(PASSWORD_PROMPT,
                                   LOGIN_RESPONSE_TIMEOUT_S)
                step = "login:password"
                session.send_line(CONSOLE_PASSWORD)
                read_until_terminal_prompt(
                    session, [PROMPT_OP], LOGIN_RESPONSE_TIMEOUT_S,
                    **identity)
            # [2026-12-08 live calibration] `configure terminal` and
            # `show system registration` exist ONLY at the privileged
            # prompt; `enable` escalates there with NO password on a
            # factory box.  A console that demanded an enable password
            # fails loudly here instead of misreading every reply.
            step = "login:enable"
            session.send_line("enable")
            shell_prompt = read_until_terminal_prompt(
                session, [PROMPT_PRIV], LOGIN_RESPONSE_TIMEOUT_S,
                **identity)
            return session, evidence(prompt_line), evidence(shell_prompt)
        except Exception as exc:
            # The raw tail may carry console bytes — redact it the same
            # way the mid-registration seam does (never a secret in the
            # refusal message or the telnet ledger error).
            metadata = f"step={step}"
            if attempt is not None:
                metadata += f" attempt={attempt}/{LOGIN_ATTEMPTS}"
            last = (f"{metadata} {type(exc).__name__}: "
                    + (_console_tail(exc) or "console output redacted"))
            if session is not None:
                try:
                    session.close()
                except Exception:  # pragma: no cover - best-effort
                    pass
            lock = re.search(
                r"account\s+is\s+locked.*?(\d+)\s+minute",
                str(exc), re.IGNORECASE | re.DOTALL)
            if lock is not None:
                if stop_on_lockout:
                    minutes = int(lock.group(1))
                    raise ValueError(
                        f"console for {appliance} (port {port}) reports "
                        f"explicit account lockout (account is locked; "
                        f"{minutes} minute(s) remaining); "
                        "stopping without waiting or retrying"
                    ) from exc
                time.sleep(int(lock.group(1)) * 60.0)
                continue
            if stop_on_lockout and re.search(
                    r"account\s+is\s+locked", str(exc), re.IGNORECASE):
                raise ValueError(
                    f"console for {appliance} (port {port}) reports "
                    "explicit account lockout (account is locked; "
                    "no unlock timer reported); "
                    "stopping without waiting or retrying"
                ) from exc
            if _is_transient_no_prompt(exc):
                # [LIVE — run 7ec22e73] a prompt WAS visible and a later
                # prompt read still timed out with build/version text:
                # a TRANSIENT console state (getty re-init / a second
                # config-boot), never a credential verdict.  Re-open the
                # console FRESH and give the box wall-clock time.
                transient += 1
                if transient_started is None:
                    transient_started = time.monotonic()
                if transient < LOGIN_ATTEMPTS:
                    time.sleep(LOGIN_RETRY_INTERVAL_S)
                    continue
                raise ValueError(
                    f"console for {appliance} (port {port}) never showed a "
                    f"prompt ({last}) after {LOGIN_ATTEMPTS} attempts over "
                    f"{time.monotonic() - transient_started:.0f}s — a "
                    "TRANSIENT console state (getty re-init / a second "
                    "config-boot in the handoff window right after "
                    "mac_assign's reboot, run 7ec22e73): every attempt "
                    "re-opened the console FRESH and waited "
                    f"{LOGIN_RETRY_INTERVAL_S:.0f}s between attempts. "
                    "NOT a credential verdict — the factory credential "
                    "is never retried here (pitfalls #21)"
                ) from exc
            rejections += 1
            if rejections < FACTORY_ATTEMPTS:
                time.sleep(CONSOLE_PACE_S)
                continue
            raise ValueError(
                f"console login for {appliance} (port {port}) failed after "
                f"{FACTORY_ATTEMPTS} attempts with the FACTORY credential "
                f"admin/admin ({last}) — this factory-only path is valid "
                "only before enrollment. An enrolled box must be handled "
                "from Orchestrator state with ZERO console calls; its "
                "console password is unknowable by design (pitfalls #21)"
            )
    # unreachable: every path returns or raises


def _execute_summary(base: str, detail: dict[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    parts = [base]
    registered = [entry["appliance"] for entry in detail["appliances"]
                  if not entry.get("already_registered")]
    already = [entry["appliance"] for entry in detail["appliances"]
               if entry.get("already_registered")]
    if registered:
        tags = ", ".join(
            f"{entry['appliance']}={entry['tag']}"
            for entry in detail["appliances"]
            if entry["appliance"] in registered)
        parts.append(f"registered on console: {tags}")
    if already:
        parts.append("registration verified from orch state (site tag "
                     "present; zero console reads): " + ", ".join(already))
    polls = detail["discovery"]["polls"]
    if polls:
        parts.append(f"every tag discovered on poll {polls}/{polls} "
                     "(applianceInfo.site; zero-serial rows never "
                     "counted)")
    else:
        parts.append("every tag already in discovery (zero polls)")
    retired = detail.get("stale_rows_retired") or {}
    if retired:
        parts.append(
            "retired pre-assignment discovery row(s) (box had already "
            "registered before its MAC write): " + ", ".join(
                f"{tag} id {meta.get('id')} serial {meta.get('serial')}"
                for tag, meta in sorted(retired.items())))
    cleared = detail.get("denied_cleared") or {}
    if cleared:
        parts.append("cleared denied row(s) blocking rediscovery: "
                     + ", ".join(f"{app} (row {rid})"
                                 for app, rid in sorted(cleared.items())))
    return "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Plan the EC-V registration; execute it against live consoles."""
    tags = ctx.expected_tags  # shared derivation (R2)
    plan_artifact = io.write_json(
        "ecv-register-plan.json", _registration_plan(ctx, tags))
    artifacts = [plan_artifact]
    base = (f"EC-V registration plan for {ctx.code}: "
            + ", ".join(f"{app}={tags[app]}" for app in ctx.appliances)
            + " (console registration + discovery poll)")

    if io.dry_run:
        # Byte-identical dry-run output: the live console/http wiring
        # lives only in the execute block below.
        return StageResult(STAGE, True, artifacts, base)

    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io, tags)
    except (HttpCallError, ValueError) as exc:
        # Every interaction up to the failure is already recorded in
        # io.calls; the mapped error text rides the summary, the dry-run
        # artifacts stay on disk, no execute artifact is written.
        return StageResult(STAGE, False, artifacts, f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("ecv-register-execute.json", detail))
    return StageResult(STAGE, True, artifacts, _execute_summary(base, detail))
