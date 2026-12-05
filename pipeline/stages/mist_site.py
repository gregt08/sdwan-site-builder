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
  ``00000000-0000-0000-1000-<mac12>``).  ``connected`` dips false for one
  redial cycle then returns true.

No network call happens here: everything is emitted as ordered JSON steps.
"""
from __future__ import annotations

from typing import Any

from ..ctx import BuildContext
from . import StageIO, StageResult
from .console_plan import mist_blob_sessions, mist_blob_steps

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
    return StageResult(
        STAGE, True, artifacts,
        f"site create + {len(ctx.appliances)} ECV registration(s) + "
        f"vEX adoption ({len(PURGE_COMMANDS)} purge deletes, fresh blob)",
    )
