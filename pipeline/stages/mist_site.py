"""Stage 5 — Mist site create, ECV WAN-assurance onboarding, vEX adoption.

Provenance:
- Site create body — ``sunnyvale-lab/create_mist_site.py`` PAYLOAD
  (``POST {MIST_BASE}/orgs/{org}/sites``; readback-verified field by field).
- ECV enable — ``sunnyvale-lab/mist-enable-17.result.json``
  (``POST /broadcastCli`` with ``hpe-integration mist enable``).
- ECV registration — fresh ``POST /mist/registration-code`` per appliance
  then ``POST /appliance/rest?nePk=&url=mist/registration`` body ``{code}``
  (``mist-registration.apply.json`` / ``17.NE.mist-registration.apply.json``).
- Inventory assign — ``PUT /orgs/{org}/inventory`` with
  ``{"op":"assign","site_id":...,"macs":[...]}`` (spr1/plan.json mist_writes).
- vEX adoption — the verified Spring-Taylor recipe (2026-12-05):

  **The outbound-ssh secret is PER-GENERATION.**  A fresh
  ``GET /orgs/{org}/ocdevices/outbound_ssh_cmd`` blob must be fetched for
  every new box at build time; reusing another box's stanza fails silently
  with a 60s peer-close redial loop (verified on Spring).  The console
  sequence is therefore purge-first (delete the stale mist client/user/
  authentication-order) and only then pastes the fresh blob, with every long
  key line staged last in its own fresh console session (the vJunos parser
  corrupts the command immediately following a long key) and the commit in
  yet another fresh session.

  Post-adoption: poll inventory for a new unassigned VJUNOS row with the
  cloud-assigned ``02:00:04…`` MAC, assign with ``disable_auto_config: true``,
  then GET-merge-PUT the device name (id pattern
  ``00000000-0000-0000-1000-<mac12>``.  ``connected`` dips false for one
  redial cycle then returns true.

Execute-mode additions (issue #33 chunk 7 — every live route below is
verified in the probe log, ``docs/execute-plan.md`` §2b; no re-probing):

- **Provider routing:** the site create/readback and the inventory gate
  go through the ``mist`` provider (``/orgs/{org}/sites``,
  ``/orgs/{org}/inventory`` — org id from ctx, never env read here).
  ``broadcastCli``, ``/mist/registration-code`` and the
  ``/appliance/rest?…url=mist/registration`` apply are **ORCHestrator**
  routes (the Orchestrator proxies the ECV's Mist onboarding) — probe
  log lists all three under the ``…/gms/rest`` base.
- **Guarded site create:** ``GET /orgs/{org}/sites`` first; a same-name
  row (matched by name, case-insensitive) is reused — its id becomes
  ``site_id`` and no POST fires.  A fresh create is verified by a second
  GET readback, and EVERY requested field is compared against the
  created/existing row (the ``create_mist_site.py`` field-by-field
  rule) — a mismatch fails the stage naming the field.  ``site_id`` is
  recorded in the stage detail (chunk 8's site-vars merge depends on it).
- **Registration code secrecy (hard rule):** the JWT returned by
  ``POST /mist/registration-code`` is a fresh per-appliance secret, NEVER
  reused and NEVER recorded — the report carries ``code_received:
  true/false`` booleans only.  The apply's ``{"code": …}`` body transits
  the injected transport (it must, to be sent) but the call LEDGER never
  stores request bodies (``CallLedger.begin`` records path+params only,
  both scrubbed).  The one place the value could still reach the report
  is a FAILED apply whose 4xx/5xx body ECHOES the request — the shim's
  error snippet would embed it in the ledger record's ``error`` and the
  stage summary.  ``_scrub_apply_error`` therefore redacts the code from
  every record the apply created and re-raises a same-type exception with
  the substituted text, so the value cannot leak into ``report.json``
  even on the failure path.
- **nePk reconciliation:** broadcastCli and the registration apply need
  the REAL nePks — ``GET /appliance/approved`` hostname-matched, the
  exact orch_deploy/orch_extras pattern (build-time ``19.NE/20.NE`` are
  guesses); nePk-carrying ledger records are stamped ``nePk_source``.
- **Inventory MACs:** the assign gate matches rows BY MAC, and the
  builder never guesses a MAC — they are operator-supplied through the
  execute-only manifest mapping ``appliance_macs`` (``{"ec01": "…",
  "ec02": "…"}``, colonated or bare 12-hex), the same pattern as
  ``appliance_tags`` / ``appliance_mgmt_ips``.  Missing → legible
  pre-call failure before ANY live write.  A MAC assigned to a
  DIFFERENT site is never stolen; a MAC not yet in inventory waits for
  a re-run (registration must land first).
- **vEX stays runbook:** the outbound-ssh fetch is never executed (each
  GET mints a fresh per-generation secret) and the console
  apply/rename is not HTTP-automatable in v1 — both are recorded as
  ``runbook_only: true`` in the execute detail.
- All calls go through :meth:`StageIO.call` — the stage never reads env
  and never constructs a URL itself.

No network call happens in dry run: everything is emitted as ordered
JSON steps.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from app import storage

from ..ctx import BuildContext
from . import StageIO, StageResult
from .console_plan import mist_blob_sessions, mist_blob_steps

if TYPE_CHECKING:  # annotations only — dry-run never loads pipeline.http
    from ..http import HttpCallError

STAGE = "mist_site"

#: Purge-first deletes (verified Spring recipe) — MUST precede the blob.
PURGE_COMMANDS: list[str] = [
    "delete system services outbound-ssh client mist",
    "delete system login user mist",
    "delete system authentication-order password",
]

ECV_ENABLE_CMD = "hpe-integration mist enable"


def _org_path(ctx: BuildContext, suffix: str) -> str:
    return f"/orgs/{ctx.mist_org_id}{suffix}"


def build_site_create(ctx: BuildContext) -> dict[str, Any]:
    site = ctx.manifest.get("site") or {}
    return {
        "method": "POST",
        "base": ctx.mist_base,
        "path": _org_path(ctx, "/sites"),
        "body": {
            "name": ctx.name,
            "address": site.get("address") or "",
            "country_code": site.get("country_code") or "",
            "timezone": site.get("timezone") or "",
            "latlng": {"lat": site.get("lat"), "lng": site.get("lng")},
            "notes": ctx.site_notes,
        },
        "verify": "GET the list back and compare EVERY requested field "
                  "(create_mist_site.py readback gate)",
    }


def build_ecv_enable(ctx: BuildContext) -> dict[str, Any]:
    return {
        "method": "POST",
        "path": "/broadcastCli",
        "body": {"nePks": list(ctx.ne_pks), "cmdList": [ECV_ENABLE_CMD]},
    }


def build_ecv_registration_fetch(ctx: BuildContext) -> dict[str, Any]:
    return {
        "method": "POST",
        "path": "/mist/registration-code",
        "body": {},
        "per_appliance": list(ctx.ne_pks),
        "note": "FRESH code per appliance — never reuse a registration code",
    }


def build_ecv_registration_apply(ctx: BuildContext) -> dict[str, Any]:
    return {
        "appliances": [
            {
                "nePk": ctx.ne_pk(app),
                "method": "POST",
                "path": "/appliance/rest",
                "query": {"nePk": ctx.ne_pk(app), "url": "mist/registration"},
                "body": {"code": f"<FRESH registration code for {ctx.ne_pk(app)}>"},
            }
            for app in ctx.appliances
        ]
    }


def build_ecv_inventory_assign(ctx: BuildContext) -> dict[str, Any]:
    return {
        "method": "PUT",
        "path": _org_path(ctx, "/inventory"),
        "body": {
            "op": "assign",
            "site_id": "<SITE_ID from mist-site-create readback>",
            "macs": [f"<{app.upper()}_MAC12>" for app in ctx.appliances],
        },
        "note": "after both EC MACs appear in inventory (mist_writes.inventory)",
    }


def build_vex_outbound_fetch(ctx: BuildContext) -> dict[str, Any]:
    return {
        "method": "GET",
        "path": _org_path(ctx, "/ocdevices/outbound_ssh_cmd"),
        "headers": {"Authorization": "Token <MIST_TOKEN>"},
        "response_shape": {"cmd": "<10 set/delete lines>"},
        "per_generation": True,
        "note": "PER-GENERATION secret: fetch a fresh blob for THIS box at "
                "build time. Reusing another box's stanza fails silently "
                "with a 60s peer-close redial loop (verified on Spring).",
    }


def build_vex_console_apply(ctx: BuildContext) -> dict[str, Any]:
    """Ordered adoption steps: fetch -> purge -> fresh blob -> commit."""
    sessions = mist_blob_sessions(ctx)
    return {
        "target": ctx.vex_hostname,
        "steps": [
            {
                "order": 1,
                "kind": "fetch_fresh_blob",
                "method": "GET",
                "path": _org_path(ctx, "/ocdevices/outbound_ssh_cmd"),
                "headers": {"Authorization": "Token <MIST_TOKEN>"},
                "note": "fresh per box — never reuse a stanza (60s redial loop)",
            },
            {
                "order": 2,
                "kind": "console_purge_first",
                "commands": list(PURGE_COMMANDS),
                "note": "purge stale Mist config BEFORE pasting the fresh blob",
            },
            {
                "order": 3,
                "kind": "console_apply_fresh_blob",
                "sessions": sessions,
                "note": "short lines in one session (~25 cps); each long key "
                        "line LAST in its own fresh session",
            },
            {
                "order": 4,
                "kind": "console_commit",
                "commands": ["commit check", "commit"],
                "note": "fresh session — commit after every set-line applied",
            },
        ],
    }


def build_vex_inventory_assign(ctx: BuildContext) -> dict[str, Any]:
    return {
        "method": "PUT",
        "path": _org_path(ctx, "/inventory"),
        "body": {
            "op": "assign",
            "site_id": "<SITE_ID>",
            "macs": ["<VEX_MAC12 cloud-assigned 02:00:04...>"],
            "disable_auto_config": True,
        },
        "note": "poll GET inventory for the new unassigned VJUNOS row first",
    }


def build_vex_device_rename(ctx: BuildContext) -> dict[str, Any]:
    return {
        "method": "GET-MERGE-PUT",
        "path": _org_path(ctx, "/sites/<SITE_ID>/devices/<DEVICE_ID>"),
        "device_id_pattern": "00000000-0000-0000-1000-<mac12>",
        "body": {"name": ctx.vex_hostname},
        "note": "GET first, merge server-side fields, PUT; connected dips "
                "false for one redial cycle then returns true",
    }


# ------------------------------------------------------- execute helpers
#: Manifest key for the execute-only, operator-supplied appliance MAC map
#: (the inventory gate matches rows BY MAC; the LIVE deviceId the box
#: reports via ``mist/status`` is authoritative over it — see
#: ``_mist_device_id``).
_APPLIANCE_MACS_KEY = "appliance_macs"

#: ECOS gate (ALP1 live 2026-12-11): an EC-V cannot join Mist until its
#: ECOS upgrade has actually finished.  The preconfig-pinned upgrade
#: (``applianceInfo.softwareVersion``, manifest ``ecos_version``) fires
#: at FIRST approval and is ASYNC — image download + install + reboot
#: took 15-25 min live — so a pinned-but-below build SETTLE-POLLS this
#: budget before any mist REST call (same doctrine as orch_deploy's
#: RB_SETTLE restart gate) instead of failing a run whose upgrade is
#: still in flight.  Module-level so tests monkeypatch them to 0.
ECOS_SETTLE_BUDGET_S = 1800.0
ECOS_SETTLE_INTERVAL_S = 60.0

#: The oldest ECOS train that carries the Mist app (live-proven:
#: 9.6.4.1 answers ``Cannot GET/POST mist/status`` and rejects
#: ``hpe-integration`` on the console; 9.7.x serves both).
_MIST_CAPABLE_VERSION = (9, 7)

#: Per-call read budget for ``appliancesSoftwareVersions`` — the
#: slow-orch family doctrine (PR #143): read budget must exceed the
#: server's processing, and the family is budgeted together.
ECOS_READ_BUDGET_S = 300.0

#: [Live 2026-12-10, run f9b6d5ca] the EC-V phones home to Mist minutes
#: after the registration apply; the inventory gate SETTLE-POLLS within
#: this budget instead of failing the run on a race (the boxes appeared
#: ~3 minutes after apply on the Orono build).  Interval follows the
#: ecv_register discovery-poll rhythm.
#: [Live 2026-12-12, cold ALP1] `hpe-integration mist enable` + the
#: registration apply only START the box's Mist onboarding: a freshly
#: enabled EC-V phones home over its (DHCP) WAN minutes later, so the
#: first `mist/status` read after the apply answers "no deviceId yet".
#: Poll it like the inventory phone-home instead of failing on read #1.
MIST_DEVICE_ID_BUDGET_S = 900.0
MIST_DEVICE_ID_INTERVAL_S = 20.0

MIST_PHONE_HOME_BUDGET_S = 300.0
MIST_PHONE_HOME_INTERVAL_S = 15.0

#: Requested site-create fields the readback gate compares one by one
#: (the ``create_mist_site.py`` field-by-field rule; ``latlng`` nests).
_SITE_READBACK_KEYS: tuple[str, ...] = (
    "name", "address", "country_code", "timezone", "notes",
)

#: Envelope keys a ``GET /orgs/{org}/sites`` payload may wrap its row list
#: in (verified live: a bare LIST of site dicts).  An UNKNOWN shape is a
#: loud refusal — reading it as "no sites exist" would gate-create a
#: duplicate site.
_SITES_ENVELOPE_KEYS: tuple[str, ...] = ("sites", "data", "rows")

#: Envelope keys a ``GET /orgs/{org}/inventory`` payload may wrap its row
#: list in (same refusal rule: never PUT against an unreadable gate).
_INVENTORY_ENVELOPE_KEYS: tuple[str, ...] = (
    "inventory", "devices", "data", "rows",
)

#: [Live calibration 2026-12-08, run 556e3efe] ``/mist/registration-code``
#: does NOT mint codes: POST SAVES a Mist-issued JWT on the orch, GET
#: returns the saved one (live-verified: a valid code is already saved).
#: The stage reads the saved code and applies it; the VALUE is a secret:
#: applied and then discarded — never stored.
_REGISTRATION_CODE_KEYS: tuple[str, ...] = (
    "registrationCode", "registration_code", "code",
)

#: MAC compacting — Mist inventory rows key their mac as bare 12-hex.
_MAC_STRIP_RE = re.compile(r"[^0-9a-fA-F]")


def _mac12(value: Any) -> str | None:
    """Compact any MAC spelling to bare lowercase 12-hex (or None)."""
    compact = _MAC_STRIP_RE.sub("", str(value or ""))
    return compact.lower() if len(compact) == 12 else None


def _read_mist_status(io: "StageIO", ne_pk: str) -> Any:
    """``GET /appliance/rest?url=mist/status`` with transport tolerance.

    [FRM1 cold build 2026-12-13] right after the ECOS bank switch the
    orchestrator's proxy read to a rebooting appliance timed out and the
    whole stage died on the FIRST attempt — no budget, no retry.  The
    deviceId poll already has a budget; a transport error inside it must
    consume that budget, not end the build.  Returns ``None`` when the
    read could not be completed; a real orch error still propagates.
    """
    from ..http import TransportError
    try:
        return io.call(STAGE, "orch", "GET", "/appliance/rest",
                       params={"nePk": ne_pk, "url": "mist/status"})
    except TransportError:
        return None


def _mist_device_id(payload: Any) -> str | None:
    """The Mist deviceId the APPLIANCE itself reports — the
    ``registration`` stage's ``context.deviceId`` from the
    orch-proxied ``GET /appliance/rest?nePk=…&url=mist/status``.

    [Live 2026-12-10, run f9b6d5ca] the manifest-entered MAC drifted
    from the box's real Mist identity (entered 02:00:01:d1:d7:bb vs
    the box's 02:00:01:d8:28:a1 — both Orono boxes) and the inventory
    gate waited on a MAC Mist would never show.  The box's OWN report
    is ground truth; the manifest value stays the fallback when the
    box has not registered yet.  Tolerates any unreadable shape with
    a None (never raises — the caller falls back to the manifest).
    """
    if not isinstance(payload, dict):
        return None
    stages = payload.get("stages")
    if not isinstance(stages, list):
        return None
    for stage in stages:
        if not isinstance(stage, dict):
            continue
        if str(stage.get("id") or "") == "registration":
            context = stage.get("context")
            if isinstance(context, dict):
                return _mac12(context.get("deviceId"))
    return None


def _mist_enabled(payload: Any) -> bool:
    """True only when the appliance readback reports WAN assurance on."""
    if not isinstance(payload, dict) or not isinstance(payload.get("stages"), list):
        return False
    return any(
        isinstance(stage, dict)
        and str(stage.get("id") or "") == "wanAssuranceEnabled"
        and str(stage.get("status") or "").casefold() == "success"
        for stage in payload["stages"]
    )


def _require_dict_rows(rows: list[Any], what: str) -> None:
    """Refuse a recognized envelope holding non-dict rows: silently
    dropping them would read 'unreadable' as 'empty' and gate-create /
    gate-PUT blind — the exact failure the loud-refusal comments guard
    against."""
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(
                f"{what} readback contains a non-dict row "
                f"({type(row).__name__}) — refusing to read an unreadable "
                f"gate as empty; inspect the readback and re-run"
            )


def _site_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize ``GET /orgs/{org}/sites`` to a list of row dicts.

    Verified live shape: a bare list of site dicts.  Envelope keys are
    tolerated; an UNKNOWN shape is a loud refusal — silently reading it
    as "no sites exist" would gate-create a duplicate site.
    """
    if isinstance(payload, list):
        _require_dict_rows(payload, "GET /orgs/{org}/sites")
        return list(payload)
    if isinstance(payload, dict):
        for key in _SITES_ENVELOPE_KEYS:
            inner = payload.get(key)
            if isinstance(inner, list):
                _require_dict_rows(inner, "GET /orgs/{org}/sites")
                return list(inner)
        raise ValueError(
            f"unrecognized GET /orgs/{{org}}/sites payload shape "
            f"(dict keys {sorted(payload)}) — refusing to create blind: "
            f"a silent 'no sites' reading would duplicate an existing one"
        )
    raise ValueError(
        "unrecognized GET /orgs/{org}/sites payload shape "
        f"({type(payload).__name__}) — refusing to create blind"
    )


def _find_site(rows: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    """The site row whose name equals *name* (case-insensitive)."""
    want = str(name).strip().casefold()
    for row in rows:
        if want and str(row.get("name") or "").strip().casefold() == want:
            return row
    return None


def _find_site_by_id(rows: list[dict[str, Any]],
                     site_id: str) -> dict[str, Any] | None:
    return next((row for row in rows if row.get("id") == site_id), None)


def _site_code(row: dict[str, Any]) -> str:
    from app.inventory import mist_sites

    # Reuse admission's code/notes agreement checks, not its inventory metadata gates.
    return mist_sites([
        {key: row.get(key, "") for key in ("name", "code", "notes")}
    ])[0]["code"]


def _site_readback_mismatches(row: dict[str, Any],
                              body: dict[str, Any]) -> list[str]:
    """Requested fields the readback row disagrees with (never values).

    Every field in :data:`_SITE_READBACK_KEYS` plus ``latlng.lat`` /
    ``latlng.lng`` is compared.  A requested EMPTY value tolerates a
    missing/empty readback (empty == empty); anything else must match
    exactly.  Returns the mismatched field NAMES for a legible failure.
    """
    bad: list[str] = []
    for key in _SITE_READBACK_KEYS:
        want, have = body.get(key), row.get(key)
        if want in (None, "") and have in (None, ""):
            continue
        if have != want:
            bad.append(key)
    want_latlng = body.get("latlng")
    want_latlng = want_latlng if isinstance(want_latlng, dict) else {}
    have_latlng = row.get("latlng")
    have_latlng = have_latlng if isinstance(have_latlng, dict) else {}
    for label, key in (("latlng.lat", "lat"), ("latlng.lng", "lng")):
        want, have = want_latlng.get(key), have_latlng.get(key)
        if want is None and have is None:
            continue
        if have != want:
            bad.append(label)
    return bad


def _intent_matches_row(intent: dict[str, Any], row: dict[str, Any]) -> bool:
    body = intent["body"]
    try:
        return (_site_code(row) == intent["code"]
                and row.get("name") == intent["name"]
                and not _site_readback_mismatches(row, body))
    except (ValueError, TypeError):
        return False


def _registration_code(payload: Any) -> str | None:
    """The saved JWT from a ``GET /mist/registration-code`` response.

    The VALUE never leaves this function's return: callers apply it once
    and record ``code_received`` booleans only.
    """
    if isinstance(payload, dict):
        for key in _REGISTRATION_CODE_KEYS:
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None


def _inventory_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize ``GET /orgs/{org}/inventory`` to a list of row dicts.

    Verified live shape: a bare list; unknown shapes refuse loudly —
    PUT-assigning against an unreadable gate could clobber rows.
    """
    if isinstance(payload, list):
        _require_dict_rows(payload, "GET /orgs/{org}/inventory")
        return list(payload)
    if isinstance(payload, dict):
        for key in _INVENTORY_ENVELOPE_KEYS:
            inner = payload.get(key)
            if isinstance(inner, list):
                _require_dict_rows(inner, "GET /orgs/{org}/inventory")
                return list(inner)
    raise ValueError(
        "unrecognized GET /orgs/{org}/inventory payload shape "
        f"({type(payload).__name__}"
        + (f" keys {sorted(payload)}" if isinstance(payload, dict) else "")
        + ") — refusing to PUT blind"
    )


def _call(io: StageIO, ne_pk_source: str, provider: str, method: str,
          path: str, **kwargs: Any) -> Any:
    """``io.call`` with every record the call creates stamped
    ``nePk_source`` — success or typed error, the ledger is the evidence
    and the stamp rides it into ``report["calls"]``.  Used for the
    nePk-carrying dispatches only (broadcastCli + registration apply);
    the reconciliation read and the Mist-site calls carry no nePk."""
    before = len(io.calls)
    try:
        return io.call(STAGE, provider, method, path, **kwargs)
    finally:
        for record in io.calls[before:]:
            record["nePk_source"] = ne_pk_source


def _version_tuple(build: Any) -> tuple[int, ...]:
    """Numeric version tuple from a build string.

    ``"9.7.2.1_110353"`` -> ``(9, 7, 2, 1)``; anything unparseable
    returns ``()`` so comparisons never raise — an unreadable build is
    the caller's fall-through case, never a crash.
    """
    head = str(build or "").split("_", 1)[0].strip()
    parts: list[int] = []
    for piece in head.split("."):
        try:
            parts.append(int(piece))
        except ValueError:
            break
    return tuple(parts)


def _active_build(payload: Any) -> str | None:
    """The ACTIVE partition's ``build_version`` from an
    ``appliancesSoftwareVersions`` reply (a bare list of partition
    rows).  ``None`` on any unreadable shape — never raises."""
    if not isinstance(payload, list):
        return None
    for row in payload:
        if not isinstance(row, dict) or not row.get("active"):
            continue
        build = row.get("build_version")
        return str(build) if build else None
    return None


def _ecos_gate(ctx: BuildContext, io: StageIO,
               ne_pks: dict[str, str]) -> dict[str, Any]:
    """Refuse to join Mist before the ECOS upgrade has finished.

    [Live ALP1 2026-12-11] a 9.6.4.1 EC-V has NO Mist app — the console
    rejects ``hpe-integration`` and the appliance REST answers ``Cannot
    POST /rest/json/mist/registration`` — so a fresh site whose boxes
    still run the lab image can never register.  The fix rides the
    preconfig pin: when the manifest carries ``ecos_version`` the orch
    upgrades each box at FIRST approval, async; this gate settle-polls
    the ACTIVE build until it reaches the pin before the first mist
    REST call, so the join happens once — inside the same run, no
    human between runs.

    No pin + below the Mist-capable train (9.7.x, live-proven) fails
    FAST with the named operator action (pin it or run the opt-in
    ``appliance_upgrade`` stage) instead of surfacing the orch's raw
    404 NotFound.  An unreadable softwareVersions reply falls through
    silently — the downstream mist call surfaces its own error.
    """
    pin = str(ctx.manifest.get("ecos_version") or "").strip()
    detail: dict[str, Any] = {
        "pin": pin or None,
        "checked": [], "below_pin": [],
    }
    for appliance in ctx.appliances:
        ne_pk = ne_pks.get(appliance)
        if not ne_pk:
            continue
        path = "/appliancesSoftwareVersions"
        deadline = time.monotonic() + ECOS_SETTLE_BUDGET_S
        while True:
            rows = io.call(STAGE, "orch", "GET", path,
                           params={"nePk": ne_pk, "cached": "false"},
                           timeout=ECOS_READ_BUDGET_S)
            active = _active_build(rows)
            if active is None:
                # unreadable: fall through, never gate on it
                break
            active_t = _version_tuple(active)
            if pin:
                if active_t and active_t >= _version_tuple(pin):
                    detail["checked"].append(
                        {"appliance": appliance, "nePk": ne_pk,
                         "active": active, "pin": pin,
                         "waited_s": round(
                             ECOS_SETTLE_BUDGET_S - (
                                 deadline - time.monotonic()), 1)})
                    break
                detail["below_pin"].append(
                    {"appliance": appliance, "nePk": ne_pk,
                     "active": active, "pin": pin})
                if time.monotonic() >= deadline:
                    raise ValueError(
                        f"appliance {appliance} ({ne_pk}) still runs ECOS "
                        f"{active} after the "
                        f"{ECOS_SETTLE_BUDGET_S:.0f}s upgrade settle — "
                        f"the pinned upgrade (ecos_version {pin}) did not "
                        f"land; run the opt-in appliance_upgrade stage and "
                        f"re-fire")
                time.sleep(ECOS_SETTLE_INTERVAL_S)
            else:
                if active_t[:2] < _MIST_CAPABLE_VERSION:
                    raise ValueError(
                        f"appliance {appliance} ({ne_pk}) runs ECOS "
                        f"{active} which has no Mist app (needs >= "
                        f"{'.'.join(str(n) for n in _MIST_CAPABLE_VERSION)}.x"
                        f") — pin ecos_version (full build string, e.g. "
                        f"9.7.2.1_110353) in the site manifest so the "
                        f"preconfig upgrade lands at approval, or run the "
                        f"opt-in appliance_upgrade stage and re-fire")
                detail["checked"].append(
                    {"appliance": appliance, "nePk": ne_pk,
                     "active": active, "pin": None})
                break
    return detail


def _reconcile_ne_pks(ctx: BuildContext, io: StageIO
                     ) -> tuple[dict[str, str], dict[str, str], str,
                                list[dict[str, Any]]]:
    """nePk reconciliation from ``GET /appliance/approved`` — the same
    hostname-matched pattern as orch_deploy/orch_extras: build-time
    ``19.NE/20.NE`` are guesses, and broadcastCli/registration must be
    addressed to the REAL nePks.  Returns per-appliance nePks, sources,
    the aggregate source ("mixed" on disagreement) and the detail rows."""
    from .orch_deploy import (  # lazy: dry-run never loads it
        _approved_rows, _match_approved, _match_approved_by_tag,
        _row_hostname, _row_ne_pk, _tree_ne_pk,
    )

    # [Live calibration 2026-12-08, runs a0e2923e/5c117d00] the same
    # two-list join orch_deploy/orch_extras use: the discovery rows keep
    # the FACTORY hostname (tag is the fallback identity) and carry NO
    # nePk — the nePk joins from GET /appliance tree rows by EITHER
    # hostname (pre-apply factory name, post-apply manifest name).
    rows = _approved_rows(io.call(STAGE, "orch", "GET", "/appliance/approved"))
    appliance_rows = _approved_rows(
        io.call(STAGE, "orch", "GET", "/appliance"))
    ne_pks: dict[str, str] = {}
    sources: dict[str, str] = {}
    detail: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        hostname = ctx.hostnames[appliance]
        row = _match_approved(rows, hostname)
        match_field = "hostname"
        if row is None:
            tag = ctx.expected_tags[appliance]
            row = _match_approved_by_tag(rows, tag)
            match_field = "tag" if row is not None else "hostname"
        if row is None:
            seen = ", ".join(sorted(
                {_row_hostname(other) or "<no hostname>" for other in rows}
            )) or "<empty>"
            raise ValueError(
                f"appliance {appliance} (hostname {hostname!r}, tag "
                f"{ctx.expected_tags[appliance]!r}) not found in GET "
                f"/appliance/approved — matched by HOSTNAME then TAG, "
                f"never by order; broadcastCli/registration cannot be "
                f"addressed to a guessed nePk; approved rows show: {seen}"
            )
        ne_pk = _row_ne_pk(row)
        if ne_pk is None:
            ne_pk = _tree_ne_pk(appliance_rows, row, hostname)
        if ne_pk is None:
            raise ValueError(
                f"approved row for {appliance} (hostname "
                f"{_row_hostname(row)!r}) carries no nePk-looking id and "
                f"no GET /appliance row joins on that hostname — "
                "refusing to address broadcastCli/registration with a "
                "guessed nePk"
            )
        build_time = ctx.ne_pk(appliance)
        source = "allocated" if ne_pk == build_time else "reconciled"
        ne_pks[appliance] = ne_pk
        sources[appliance] = source
        detail.append({
            "appliance": appliance,
            "hostname": hostname,
            "match_field": match_field,
            "nePk": ne_pk,
            "build_time_nePk": build_time,
            "nePk_source": source,
        })
    distinct = set(sources.values())
    aggregate = distinct.pop() if len(distinct) == 1 else "mixed"
    return ne_pks, sources, aggregate, detail


def _scrub_apply_error(exc: HttpCallError, code: str, io: StageIO,
                        before: int) -> HttpCallError:
    """Redact a live registration code out of a FAILED apply's error text.

    A 4xx/5xx response body can ECHO the request (including the code);
    without this the still-unconsumed JWT would land verbatim in
    ``report.json`` via the ledger record's ``error`` field and the
    stage summary (issue #33 chunk 7 review finding).  Ledger records
    are scrubbed in place; a same-type exception with the substituted
    text is returned for the summary.
    """
    from ..http import HttpError, TransportError  # lazy: dry-run never loads it

    for record in io.calls[before:]:
        error = record.get("error")
        if isinstance(error, str) and code in error:
            record["error"] = error.replace(code, "***")
    text = str(exc)
    if code not in text:
        return exc
    if isinstance(exc, HttpError):
        return type(exc)(exc.status, exc.method, exc.url,
                         str(exc.snippet).replace(code, "***"))
    if isinstance(exc, TransportError):
        return type(exc)(exc.method, exc.url,
                         str(exc.reason).replace(code, "***"))
    return type(exc)(text.replace(code, "***"))


def _persist_device_ids(ctx: BuildContext,
                        macs: dict[str, str | None]) -> dict[str, Any]:
    """Persist reconciled Mist ``deviceId``\\ s back into the saved manifest.

    [2026-12-12, zero-touch doctrine] an operator-entered ``appliance_macs``
    value drifts the moment a box is rebuilt (new vNIC MACs land in the
    appliance's own Mist report), and every later run then carries a lie
    that only ``_execute``'s live-deviceId rescue papers over.  When a run
    reconciles a different deviceId, the SITE RECORD is corrected here —
    atomically, touching only ``appliance_macs`` entries for the appliances
    this run actually owns, so a concurrent edit's other fields survive.

    Never fails a build: no path (CLI/fixture run), an unreadable file, or
    an unwritable directory is recorded as a skip.  The build's own truth
    (this run's live deviceIds) already drove the stage; this is bookkeeping.
    """
    path = ctx.manifest_path
    if path is None:
        return {"skipped": "no saved manifest path for this run"}
    stored_macs = ctx.manifest.get(_APPLIANCE_MACS_KEY) or {}
    updates: dict[str, str] = {}
    for app, mac in macs.items():
        live = _mac12(mac)
        if live and _mac12(stored_macs.get(app)) != live:
            updates[app] = live
    detail: dict[str, Any] = {"path": str(path), "updated": updates}
    if not updates:
        detail["skipped"] = "saved manifest already carries every live deviceId"
        return detail
    # Verify needs the live identities even if the disk write is rejected.
    ctx.manifest[_APPLIANCE_MACS_KEY] = {**stored_macs, **updates}
    snapshot = getattr(ctx, "writeback_snapshot", None)
    if snapshot is None or snapshot.path != path:
        return {**detail, "skipped": "missing manifest guard snapshot"}
    try:
        with storage.guard(snapshot.root, snapshot.code):
            snapshot.validate()
            stored = json.loads(snapshot.manifest)
            if not isinstance(stored, dict):
                raise ValueError("manifest is not a JSON object")
            merged = dict(stored.get(_APPLIANCE_MACS_KEY) or {})
            merged.update(updates)
            stored[_APPLIANCE_MACS_KEY] = merged
            fd, tmp = tempfile.mkstemp(dir=str(path.parent),
                                       prefix=f".{path.name}.", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(stored, handle, indent=2)
                    handle.write("\n")
                os.replace(tmp, path)
            except Exception:
                Path(tmp).unlink(missing_ok=True)
                raise
    except storage.SiteConflict as exc:
        return {**detail, "skipped": str(exc)}
    except (ValueError, TypeError) as exc:
        return {**detail, "skipped": f"manifest unreadable: {type(exc).__name__}"}
    except OSError as exc:
        return {**detail, "skipped": f"manifest not writable: {type(exc).__name__}"}
    detail["verified"] = True
    return detail


def _atomic_json(path: Path, payload: dict[str, Any], *,
                 exclusive: bool = False) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent),
                               prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if exclusive:
            os.link(tmp, path)
            os.unlink(tmp)
        else:
            os.replace(tmp, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        Path(tmp).unlink(missing_ok=True)
        raise


def _persist_site_identity(ctx: BuildContext, io: StageIO,
                           site: dict[str, Any], *,
                           provisional: bool = False) -> None:
    """Atomically persist POST ownership or a readback-verified identity."""
    code = str((ctx.manifest.get("site") or {}).get("code") or "").strip()
    name = site.get("name")
    site_id = site.get("site_id")
    if not code or not isinstance(name, str) or not name.strip():
        raise ValueError("Mist site identity is missing its code or name")
    if not isinstance(site_id, str) or not site_id.strip():
        raise ValueError("Mist site identity is missing its site_id")

    path = io.out_dir / "mist-site-identity.json"
    payload = {
        "schema_version": 1,
        "code": code,
        "name": name,
        "site_id": site_id,
    }
    if provisional:
        payload["provisional"] = True
    _atomic_json(path, payload)


def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Live calls for this stage (issue #33 chunk 7); every request goes
    through :meth:`StageIO.call` — the stage never reads env and never
    constructs a URL itself.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded
    in the ledger) or :class:`ValueError` (legible input/gate failure).

    Call order: ``GET /appliance/approved`` (nePk reconciliation) ->
    guarded site create (GET list -> POST -> GET readback when fresh) ->
    ``POST /broadcastCli`` -> per appliance: fresh registration code ->
    apply -> inventory gate (GET -> PUT only when unassigned MACs are
    missing).  The vEX adoption items stay runbook (per-generation
    secret / console-only) and are recorded ``runbook_only``.
    """
    # ---- pre-call: manifest MACs when present; else the LIVE deviceId
    # [ALP1 1c37c29b, 2026-12-11 — zero-touch doctrine] a missing
    # manifest mapping is a SPEC GAP, never a run-blocker: the box
    # reports its own Mist identity (mist/status -> registration
    # context deviceId) right after the registration apply, so a
    # manifest-less site DERIVES its MACs from that live report
    # (PR #133's live-deviceId rescue, promoted to the primary path
    # when the manifest carries nothing).  A manifest entry still
    # wins the pre-call view; the post-apply report reconciles both.
    raw_macs = ctx.manifest.get(_APPLIANCE_MACS_KEY) or {}
    macs: dict[str, str | None] = {}
    mac_sources: dict[str, str] = {}
    for appliance in ctx.appliances:
        mac12 = _mac12(raw_macs.get(appliance))
        if mac12:
            macs[appliance] = mac12
            mac_sources[appliance] = "manifest"
        else:
            macs[appliance] = None
            mac_sources[appliance] = "derived"

    # ---- nePk reconciliation (broadcastCli/registration targets) ------
    ne_pks, sources, aggregate, ne_pk_detail = _reconcile_ne_pks(ctx, io)

    # ---- ECOS gate: no Mist join before the upgrade finishes ----------
    # (settle-polls the pinned upgrade; fails fast with the named
    # operator action when unpinned and below the Mist-capable train)
    ecos_detail = _ecos_gate(ctx, io, ne_pks)

    # ---- guarded site create + field-by-field readback ----------------
    body = build_site_create(ctx)["body"]
    rows = _site_rows(io.call(STAGE, "mist", "GET", _org_path(ctx, "/sites")))
    existing = None
    if ctx.admitted_mist_site_id:
        existing = _find_site_by_id(rows, ctx.admitted_mist_site_id)
        if existing is None:
            raise ValueError(
                f"admitted Mist site {ctx.admitted_mist_site_id!r} is missing "
                "or ownership changed — rerun admission before writing"
            )
        try:
            observed_code = _site_code(existing)
        except ValueError:
            raise ValueError(
                f"admitted Mist site {ctx.admitted_mist_site_id!r} has "
                "an invalid or conflicting site code — refusing to write"
            ) from None
        if observed_code != ctx.code.upper():
            raise ValueError(
                f"admitted Mist site {ctx.admitted_mist_site_id!r} "
                f"has missing or mismatched site code: expected "
                f"{ctx.code.upper()!r}, observed {observed_code!r} "
                "— refusing to write"
            )
        try:
            matching = [row for row in rows if _site_code(row) == ctx.code.upper()]
        except ValueError:
            raise ValueError(
                "Mist site listing has an invalid or conflicting site code "
                "— rerun admission before writing"
            ) from None
        if len(matching) != 1 or matching[0].get("id") != ctx.admitted_mist_site_id:
            raise ValueError(
                f"admitted Mist site {ctx.admitted_mist_site_id!r} is not "
                "the unique site claiming this code — rerun admission before writing"
            )
    else:
        existing = _find_site(rows, ctx.name)
        if existing is not None:
            try:
                observed_code = _site_code(existing)
            except ValueError:
                raise ValueError(
                    f"same-name Mist site {ctx.name!r} has an invalid or "
                    "conflicting site code — refusing to write"
                ) from None
            if (observed_code != ctx.code.upper()
                    or not existing.get("id")
                    or existing["id"] not in set(ctx.owned_mist_site_ids)):
                raise ValueError(
                    f"same-name Mist site {ctx.name!r} must have matching "
                    "site code and a current-instance owned id "
                    "— rerun admission before writing"
                )
        else:
            try:
                matching = [row for row in rows if _site_code(row) == ctx.code.upper()]
            except ValueError:
                raise ValueError(
                    "Mist site listing has an invalid or conflicting site code "
                    "— rerun admission before creating"
                ) from None
            if matching:
                raise ValueError(
                    f"Mist site code {ctx.code.upper()!r} is already occupied "
                    "— rerun admission before creating"
                )
    matched_by_id = existing is not None
    match_source = "admitted-ID" if ctx.admitted_mist_site_id else "owned-name"
    if existing is not None:
        site_id = existing.get("id")
        if not site_id:
            raise ValueError(
                f"site {ctx.name!r} matched by name carries no id — "
                f"cannot record site_id for the downstream stages"
            )
        row = existing
        # [Live 2026-12-08, run f0760a99] a same-name site whose fields
        # DRIFTED from the manifest (the address split changed the
        # manifest after the first create) is CONVERGED back with a
        # PUT before the readback gate — the stage never fails on
        # drift it can fix, and never silently tolerates it either.
        drift = _site_readback_mismatches(row, body)
        if drift:
            # [Live 2026-12-09, run ca35ed82] Mist's site UPDATE is the
            # top-level /sites/{site_id} — the org-scoped orgs/{org}/
            # sites/{id} form 404s (only DEVICE paths are org-scoped).
            io.call(STAGE, "mist", "PUT", f"/sites/{site_id}",
                    json={key: body.get(key) for key in (
                        "name", "address", "country_code", "timezone",
                        "notes", "latlng") if body.get(key) is not None})
            rows = _site_rows(
                io.call(STAGE, "mist", "GET", _org_path(ctx, "/sites")))
            row = (_find_site_by_id(rows, site_id) if matched_by_id
                   else _find_site(rows, ctx.name))
            if row is None:
                raise ValueError(
                    f"site {ctx.name!r} vanished between the update PUT "
                    f"and its readback — refusing to continue"
                )
            site_detail: dict[str, Any] = {
                "name": ctx.name, "site_id": site_id, "created": False,
                "updated": True,
                "skip_reason": (
                    f"{match_source} "
                    "site existed and DRIFTED from the manifest "
                    f"— converged with PUT ({', '.join(drift)})"),
            }
        else:
            site_detail: dict[str, Any] = {
                "name": ctx.name, "site_id": site_id, "created": False,
                "skip_reason": (
                    f"{match_source} "
                    "site exists (guarded create)"),
            }
    else:
        intent = {
            "schema_version": 1, "code": ctx.code.upper(), "name": ctx.name,
            "site_instance_id": ctx.site_instance_id, "body": body,
        }
        _atomic_json(io.out_dir / "mist-site-create-intent.json", intent)
        from ..http import TransportError
        try:
            created = io.call(STAGE, "mist", "POST", _org_path(ctx, "/sites"),
                              json=body, id_field="id")
        except TransportError:
            created = None
        site_id = created.get("id") if isinstance(created, dict) else created
        readback = None
        if not isinstance(site_id, str) or not site_id.strip():
            readback = _site_rows(
                io.call(STAGE, "mist", "GET", _org_path(ctx, "/sites")))
            matching_code = [entry for entry in readback
                             if _site_code(entry) == ctx.code.upper()]
            matching_name = [entry for entry in readback
                             if str(entry.get("name") or "").strip().casefold()
                             == ctx.name.strip().casefold()]
            if (len(matching_code) != 1 or len(matching_name) != 1
                    or matching_code[0] is not matching_name[0]
                    or not _intent_matches_row(intent, matching_code[0])
                    or not isinstance(matching_code[0].get("id"), str)
                    or not matching_code[0]["id"].strip()):
                raise ValueError(
                    "the site-create POST returned no usable id and readback "
                    "cannot uniquely bind ownership to the creation intent"
                )
            site_id = matching_code[0]["id"]
        site_id = site_id.strip()
        site_detail = {"name": ctx.name, "site_id": site_id, "created": True}
        _persist_site_identity(ctx, io, site_detail, provisional=True)
        if readback is None:
            readback = _site_rows(
                io.call(STAGE, "mist", "GET", _org_path(ctx, "/sites")))
        created_rows = [row for row in readback if row.get("id") == site_id]
        if len(created_rows) != 1:
            raise ValueError(
                f"the site-create POST landed but the readback GET shows "
                f"no unique site with created id {site_id!r} "
                "— refusing to continue with an unverified site"
            )
        row = created_rows[0]
        named = [entry for entry in readback
                 if str(entry.get("name") or "").strip().casefold()
                 == ctx.name.strip().casefold()]
        if len(named) != 1 or named[0].get("id") != site_id:
            raise ValueError(
                f"created Mist site {site_id!r} is not the unique site named "
                f"{ctx.name!r} in the readback — refusing to continue"
            )
        matching = [entry for entry in readback
                    if _site_code(entry) == ctx.code.upper()]
        if len(matching) != 1 or matching[0].get("id") != site_id:
            raise ValueError(
                f"created Mist site {site_id!r} is not the unique site "
                "claiming this code in the readback — refusing to continue"
            )
    mismatches = _site_readback_mismatches(row, body)
    if mismatches:
        from ..http import scrub  # lazy: dry-run never loads pipeline.http

        parts: list[str] = []
        for key in mismatches:
            if key.startswith("latlng."):
                sub = key.split(".", 1)[1]
                want = (body.get("latlng") or {}).get(sub)
                have = (row.get("latlng") or {}).get(sub)
            else:
                want, have = body.get(key), row.get(key)
            parts.append(f"{key}: expected {scrub(want)!r}, "
                         f"observed {scrub(have)!r}")
        raise ValueError(
            f"site {ctx.name!r} readback-compare FAILED on "
            f"{', '.join(mismatches)} — {'; '.join(parts)}"
        )
    site_detail["readback"] = (
        f"compared {len(_SITE_READBACK_KEYS) + 2} requested field(s) — "
        f"all match"
    )
    _persist_site_identity(ctx, io, site_detail)

    # ---- current Mist state: the evidence gate for both writes --------
    ne_pk_list = [ne_pks[app] for app in ctx.appliances]
    inventory_before = _inventory_rows(
        io.call(STAGE, "mist", "GET", _org_path(ctx, "/inventory")))
    adopted = {_mac12(row.get("mac")) for row in inventory_before
               if _mac12(row.get("mac"))}
    managed = {
        _mac12(row.get("mac")) for row in inventory_before
        if _mac12(row.get("mac"))
        and str(row.get("site_id") or "") == str(site_id)
    }
    status_before = {
        app: _read_mist_status(io, ne_pks[app]) for app in ctx.appliances
    }
    enable_missing = [
        ne_pks[app] for app in ctx.appliances
        if (not _mist_enabled(status_before[app])
            or macs[app] is None or macs[app] not in managed)
    ]
    if enable_missing:
        _call(io, aggregate, "orch", "POST", "/broadcastCli",
              json={"nePks": enable_missing, "cmdList": [ECV_ENABLE_CMD]})
    ecv_detail: dict[str, Any] = {
        "path": "/broadcastCli", "nePks": enable_missing, "cmd": ECV_ENABLE_CMD,
        "dispatched": bool(enable_missing), "nePk_source": aggregate,
        "readback": {
            app: {"mist_enabled": _mist_enabled(status_before[app]),
                  "assigned_to_site": bool(macs[app] in managed
                                           if macs[app] else False)}
            for app in ctx.appliances
        },
        "reason": ("mist/status and site inventory did not prove enabled "
                   "and managed for: " + ", ".join(enable_missing)
                   if enable_missing else
                   "mist/status reports Mist enabled and inventory reports "
                   "every appliance assigned to this site; no POST"),
    }

    # ---- registration: the SAVED orch code, applied per appliance -----
    # [Live calibration 2026-12-08] the old flow POSTed to mint a fresh
    # code — the orch 400s ("Registration code is required"): the real
    # contract is GET (the operator saves a Mist-issued JWT on the
    # orch once, via the Mist UI / POST).  Missing -> legible failure,
    # never a guess.
    registration_detail: list[dict[str, Any]] = []
    # [Live 2026-12-09, run 3796e178] an appliance that already PHONED
    # HOME (its MAC sits in the org inventory) is ALREADY registered —
    # the orch apply 500s "Device is already registered. Call DELETE
    # /mist/release before re-registering."  Read the inventory FIRST
    # and skip the apply for adopted MACs; a release+re-register is an
    # operator decision, never a stage action.
    for appliance in ctx.appliances:
        ne_pk = ne_pks[appliance]
        source = sources[appliance]
        registered_device = _mist_device_id(status_before[appliance])
        if registered_device or (macs[appliance] is not None
                                 and macs[appliance] in adopted):
            registration_detail.append({
                "appliance": appliance, "nePk": ne_pk,
                "code_received": False, "applied": False,
                "skip_reason": (
                    ("mist/status registration readback reports deviceId "
                     f"{registered_device}; no registration POST"
                     if registered_device else
                     "MAC already in the org inventory — the appliance "
                     "already adopted; no registration POST")),
                "nePk_source": source,
            })
            continue
        payload = io.call(STAGE, "orch", "GET", "/mist/registration-code")
        code = _registration_code(payload)
        if code is None:
            keys = (sorted(payload) if isinstance(payload, dict)
                    else type(payload).__name__)
            raise ValueError(
                f"GET /mist/registration-code returned no saved code "
                f"(payload keys: {keys}) — no Mist-issued JWT is saved "
                f"on the orch; save one (Mist org -> EdgeConnect "
                f"registration, then POST /mist/registration-code once) "
                f"and re-run"
            )
        # The code transits ONLY the injected transport (the ledger records
        # path+params, never request bodies) and is discarded right after.
        # A 4xx/5xx body that ECHOES the request would otherwise write the
        # still-live code into report.json via the error snippet — redact.
        from ..http import HttpCallError  # lazy: dry-run never loads it

        before = len(io.calls)
        try:
            _call(io, source, "orch", "POST", "/appliance/rest",
                  params={"nePk": ne_pk, "url": "mist/registration"},
                  json={"code": code})
        except HttpCallError as exc:
            # [Live 2026-12-09, run 5d3f5bbc] the orch 500s with
            # "Device is already registered. Call DELETE /mist/release
            # before re-registering." when the apply is redundant — that
            # response IS the readback proving the registration landed;
            # record the skip (a release+re-register stays an operator
            # decision) and let the inventory gate wait for the
            # phone-home.
            if "already registered" in str(exc):
                registration_detail.append({
                    "appliance": appliance, "nePk": ne_pk,
                    "code_received": True, "applied": False,
                    "skip_reason": (
                        "the orch reports the device is ALREADY "
                        "REGISTERED — the apply is redundant (500); "
                        "the Mist phone-home may still be pending"),
                    "nePk_source": source,
                })
                continue
            raise _scrub_apply_error(exc, code, io, before) from None
        registration_detail.append({
            "appliance": appliance, "nePk": ne_pk,
            "code_received": True, "applied": True,
            "re_run": "the SAVED orch code is re-applied every run — "
                      "a fresh one never mints",
            "nePk_source": source,
        })

    # ---- live deviceId reconciliation (the box's OWN Mist identity) ---
    # [Live 2026-12-10, run f9b6d5ca] the manifest-entered MACs drifted
    # from the boxes' real Mist deviceIds on BOTH Orono appliances;
    # the gate then waited forever on a MAC Mist never shows.  The box
    # reports its deviceId itself (mist/status -> registration
    # context) right after the apply — ground truth, no derivation.
    mac_detail: list[dict[str, Any]] = []
    read_attempts = 0
    id_deadline = time.monotonic() + MIST_DEVICE_ID_BUDGET_S
    while True:
        read_attempts += 1
        for appliance in ctx.appliances:
            if macs[appliance]:
                continue          # manifest value or an earlier round won
            entered = macs[appliance]
            status_payload = _read_mist_status(io, ne_pks[appliance])
            device_id = _mist_device_id(status_payload)
            if device_id:
                macs[appliance] = device_id
                mac_detail.append({
                    "appliance": appliance, "nePk": ne_pks[appliance],
                    "manifest_mac": entered, "live_device_id": device_id,
                    "read_attempt": read_attempts,
                    "resolution": (
                        "LIVE deviceId — the manifest carried no MAC "
                        "(zero-touch derivation; the box phoned home "
                        f"after {read_attempts} read(s))"),
                })
        if (all(macs[app] for app in ctx.appliances)
                or time.monotonic() >= id_deadline):
            break
        time.sleep(MIST_DEVICE_ID_INTERVAL_S)

    covered = {entry["appliance"] for entry in mac_detail}
    for appliance in ctx.appliances:
        if appliance in covered:
            continue                  # the poll above already recorded it
        entered = macs[appliance]
        status_payload = _read_mist_status(io, ne_pks[appliance])
        device_id = _mist_device_id(status_payload)
        if device_id and device_id != entered:
            macs[appliance] = device_id
            mac_detail.append({
                "appliance": appliance, "nePk": ne_pks[appliance],
                "manifest_mac": entered, "live_device_id": device_id,
                "resolution": (
                    "LIVE deviceId WINS — the manifest-entered MAC "
                    "drifted from the box's real Mist identity"
                    if entered else
                    "LIVE deviceId — the manifest carried no MAC "
                    "(zero-touch derivation; see skill rule 14)"),
            })
        else:
            mac_detail.append({
                "appliance": appliance, "nePk": ne_pks[appliance],
                "manifest_mac": entered,
                "live_device_id": device_id or "unavailable",
                "resolution": (
                    "live matches manifest" if device_id else
                    "box has not registered yet — manifest MAC stands"),
            })

    # a manifest-less site whose boxes have not reported a deviceId
    # cannot match inventory rows — refuse BEFORE the poll, naming the
    # derivation, never a guessed MAC.
    unresolved = [app for app in ctx.appliances if not macs[app]]
    if unresolved:
        raise ValueError(
            "appliance(s) " + ", ".join(unresolved)
            + " have no MAC: the manifest carries no "
            + f"{_APPLIANCE_MACS_KEY!r} entry and their mist/status "
            "report returned no registration deviceId — enable Mist "
            "(the registration apply) and re-run; the builder never "
            "guesses a MAC (skill rule 8)"
        )

    # ---- persist the reconciled deviceIds into the saved manifest ------
    # [2026-12-12] the site RECORD is corrected, not just the run: a box
    # rebuilt in EVE gets new vNIC MACs, so an operator-entered
    # ``appliance_macs`` entry drifts and every later run would open on a
    # stale value the live-deviceId rescue has to paper over.  Never fails
    # the build (bookkeeping only) — see _persist_device_ids.
    writeback_detail = _persist_device_ids(ctx, macs)

    # ---- inventory assign gate (bounded phone-home settle-poll) -------
    deadline = time.monotonic() + MIST_PHONE_HOME_BUDGET_S
    inv_rows: list[dict[str, Any]] = []
    missing: list[str] = [str(app) for app in ctx.appliances]
    while True:
        inv_rows = _inventory_rows(
            io.call(STAGE, "mist", "GET", _org_path(ctx, "/inventory")))
        by_mac: dict[str, dict[str, Any]] = {}
        for inv_row in inv_rows:
            row_mac = _mac12(inv_row.get("mac"))
            if row_mac:
                by_mac[row_mac] = inv_row
        missing = [app for app in ctx.appliances
                   if macs[app] not in by_mac]
        if not missing:
            break
        if time.monotonic() >= deadline:
            raise ValueError(
                "appliance(s) "
                + ", ".join(f"{app} MAC {macs[app]}" for app in missing)
                + " not in GET /orgs/{org}/inventory after "
                + f"{int(MIST_PHONE_HOME_BUDGET_S)}s — the registration "
                + "apply must land and the appliance phone home; re-run "
                + "once it appears (refusing to PUT a MAC Mist does not "
                + "know)"
            )
        time.sleep(MIST_PHONE_HOME_INTERVAL_S)
    by_mac: dict[str, dict[str, Any]] = {}
    for inv_row in inv_rows:
        row_mac = _mac12(inv_row.get("mac"))
        if row_mac:
            by_mac[row_mac] = inv_row
    assigned: list[str] = []
    unassigned: list[str] = []
    for appliance in ctx.appliances:
        mac = macs[appliance]
        inv_row = by_mac.get(mac)
        if inv_row is None:
            raise ValueError(
                f"appliance {appliance} MAC {mac} is not in "
                f"GET /orgs/{{org}}/inventory yet — the registration apply "
                f"must land and the appliance phone home first; re-run "
                f"once it appears (refusing to PUT a MAC Mist does not know)"
            )
        row_site = str(inv_row.get("site_id") or "")
        if row_site and row_site == str(site_id):
            assigned.append(mac)
        elif row_site:
            raise ValueError(
                f"appliance {appliance} MAC {mac} is already assigned to "
                f"site {row_site!r} — refusing to steal a MAC from another "
                f"site blindly (operator must unassign or confirm)"
            )
        else:
            unassigned.append(mac)
    inventory_detail: dict[str, Any] = {
        "site_id": site_id, "assigned": assigned, "unassigned": unassigned,
        "put": False,
    }
    if unassigned:
        io.call(STAGE, "mist", "PUT", _org_path(ctx, "/inventory"),
                json={"op": "assign", "site_id": site_id,
                      "macs": unassigned})
        inventory_detail["put"] = True
        inventory_detail["assigned_macs"] = unassigned
    else:
        inventory_detail["skip_reason"] = (
            "all MACs already assigned to this site (no PUT)"
        )

    return {
        "ne_pk": {"match_field": "hostname", "appliances": ne_pk_detail},
        "ecos_gate": ecos_detail,
        "site": site_detail,
        "ecv_enable": ecv_detail,
        "registration": registration_detail,
        "mist_device_ids": mac_detail,
        "manifest_writeback": writeback_detail,
        "inventory": inventory_detail,
        "vex": {
            "outbound_fetch": {
                "runbook_only": True,
                "reason": "GET /orgs/{org}/ocdevices/outbound_ssh_cmd mints "
                          "a fresh PER-GENERATION secret per call — never "
                          "probed, never executed; fetch at the console",
            },
            "console_apply_rename": {
                "runbook_only": True,
                "reason": "console sessions are not HTTP-automatable in v1 "
                          "(purge-first recipe in the runbook artifacts)",
            },
        },
    }


def _execute_summary(detail: dict[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    site = detail["site"]
    outcome = "created" if site["created"] else "exists (create skipped)"
    parts = [f"site {site['name']!r} {outcome}, site_id {site['site_id']}"]
    registration = detail["registration"]
    sources = {str(entry["nePk_source"]) for entry in registration}
    source_note = sources.pop() if len(sources) == 1 else "mixed"
    ecv = detail["ecv_enable"]
    parts.append(
        f"ecv enable: {len(ecv['nePks'])} dispatched "
        f"(nePk_source {source_note}); {ecv['reason']}"
    )
    applied = sum(bool(entry["applied"]) for entry in registration)
    parts.append(
        f"registration: {applied} applied, {len(registration) - applied} "
        "already present by readback; no new registration POST where present"
    )
    inventory = detail["inventory"]
    if inventory["put"]:
        parts.append(
            f"inventory: assigned {len(inventory['assigned_macs'])} mac(s)")
    else:
        parts.append(
            f"inventory: {len(inventory['assigned'])} mac(s) already "
            f"assigned (no PUT)"
        )
    parts.append("vEX adoption stays runbook-only")
    writeback = detail.get("manifest_writeback") or {}
    if writeback.get("updated"):
        parts.append(
            "manifest: saved reconciled deviceId(s) for "
            + ", ".join(sorted(writeback["updated"])))
    return "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write every Mist artifact (site, ECV onboarding, vEX adoption)."""
    if not ctx.manifest.get("mist_onboarding", True):
        return StageResult(STAGE, True, [], "mist_onboarding=false — stage skipped")

    artifacts: list[str] = [
        io.write_json("mist-site-create.json", build_site_create(ctx)),
        io.write_json("ecv-mist-enable.json", build_ecv_enable(ctx)),
        io.write_json("ecv-registration-fetch.json",
                      build_ecv_registration_fetch(ctx)),
        io.write_json("ecv-registration-apply.json",
                      build_ecv_registration_apply(ctx)),
        io.write_json("inventory-assign.json", build_ecv_inventory_assign(ctx)),
        io.write_json("vex-outbound-fetch.json", build_vex_outbound_fetch(ctx)),
        io.write_json("vex-console-apply.json", build_vex_console_apply(ctx)),
        io.write_json("vex-inventory-assign.json",
                      build_vex_inventory_assign(ctx)),
        io.write_json("vex-device-rename.json", build_vex_device_rename(ctx)),
    ]
    # Blob line inventory (kept for the console runbook parity check).
    artifacts.append(io.write_json("vex-blob-lines.json", mist_blob_steps(ctx)))
    summary = (
        f"site create + {len(ctx.appliances)} ECV registration(s) + "
        f"vEX adoption ({len(PURGE_COMMANDS)} purge deletes, fresh blob)"
    )
    if io.dry_run:
        # Byte-identical dry-run output: the live corrections live only
        # in the execute block below (issue #33 chunk 7, AC "dry-run
        # parity").
        return StageResult(STAGE, True, artifacts, summary)

    # ---- execute (issue #33 chunk 7) ------------------------------------
    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded the failed attempt in the ledger; the
        # mapped error text rides the summary, artifacts stay on disk.
        return StageResult(STAGE, False, artifacts,
                           f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("mist-site-execute.json", detail))
    return StageResult(STAGE, True, artifacts, _execute_summary(detail))
