"""Stage 7 — Mist switch template for the vEX (issue #20).

Declarative replacement for the 19-command vEX console sequence: an
org-level Mist network template carrying the same VLANs and port profiles,
plus the site-scoped variable that fills in this site's VLAN id.

Provenance:
- Endpoint ``POST /orgs/{org}/networktemplates`` (the ``orgs/:org_id/
  templates`` route does NOT exist); body shape ``network_template:
  {name, networks, port_usages}``.
- Structure mirrors the working org template ``YOD1-vEX-Baseline``:
  ``networks`` = LAB-CORE (vlan 254) + the site VLAN, ``port_usages`` =
  ``trunk`` (ge-0/0/0-1), ``trunk-native-labcore`` (ge-0/0/9 native 254)
  and ``access-<code>`` with ``stp_edge`` (ge-0/0/2-4) — the 19-command
  ``console_plan.vex_base_commands`` sequence, one-for-one.
- ``vlan_id`` accepts an int or ``{{var}}``; the per-site VLAN id is a
  SITE-scoped variable set with ``PUT /orgs/{org}/sites/{site_id}``
  (GET-then-PUT merge of ``vars``), emitted as ``mist-site-vars.json``.

The console runbook keeps its 19-command ``vex-base`` session as the
explicitly labelled fallback path (``console_plan.py``) — this stage only
adds the API path, it never removes the console one.
"""
from __future__ import annotations

from typing import Any

from ..ctx import BuildContext
from . import StageIO, StageResult

STAGE = "mist_switch_template"

#: Shared lab uplink VLAN — ``console_plan.vex_base_commands``:
#: ``set vlans LAB-CORE vlan-id 254`` (verified YOD1-vEX-Baseline value).
LAB_CORE_VLAN = 254
LAB_CORE = "LAB-CORE"
#: Site variable consumed by the template's ``{{site_vlan}}`` reference.
SITE_VLAN_VAR = "site_vlan"

#: Port bindings translated from the 19-command console base config.
PORT_BINDINGS: tuple[dict[str, Any], ...] = (
    {
        "usage": "trunk",
        "ports": ["ge-0/0/0", "ge-0/0/1"],
        "console": "ge-0/0/0 interface-mode trunk + members all; "
                   "ge-0/0/1 members all",
    },
    {
        "usage": "access",
        "ports": ["ge-0/0/2", "ge-0/0/3", "ge-0/0/4"],
        "console": "ge-0/0/2..4 interface-mode access + members <CODE>",
    },
    {
        "usage": "trunk-native-labcore",
        "ports": ["ge-0/0/9"],
        "console": "ge-0/0/9 native-vlan-id 254 + members all",
    },
)


def template_name(ctx: BuildContext) -> str:
    """``SPR1-vEX-Baseline`` — mirrors the proven ``YOD1-vEX-Baseline``."""
    return f"{ctx.code}-vEX-Baseline"


def build_switch_template(ctx: BuildContext) -> dict[str, Any]:
    """``POST /orgs/{org}/networktemplates`` request body."""
    return {
        "method": "POST",
        "base": ctx.mist_base,
        "path": f"/orgs/{ctx.mist_org_id}/networktemplates",
        "body": {
            "network_template": {
                "name": template_name(ctx),
                "networks": {
                    LAB_CORE: {"vlan_id": LAB_CORE_VLAN},
                    # Site VLAN filled from the site-scoped {{site_vlan}}
                    # variable (mist-site-vars.json), never a literal.
                    ctx.code: {"vlan_id": "{{site_vlan}}"},
                },
                "port_usages": {
                    "trunk": {"all_networks": True},
                    "trunk-native-labcore": {
                        "all_networks": True,
                        "port_network": LAB_CORE,
                    },
                    f"access-{ctx.code.lower()}": {
                        "port_network": ctx.code,
                        "stp_edge": True,
                    },
                },
            }
        },
        "note": f"org-level template '{template_name(ctx)}'; the site network "
                f"reads {{{{{SITE_VLAN_VAR}}}}} — set it with "
                "mist-site-vars.json BEFORE assigning the template",
        "provenance": "org template YOD1-vEX-Baseline + the 19-command "
                      "console_plan.vex_base_commands sequence",
    }


def build_site_vars(ctx: BuildContext) -> dict[str, Any]:
    """``PUT /orgs/{org}/sites/{site_id}`` — GET-then-PUT merge of ``vars``."""
    return {
        "method": "PUT",
        "base": ctx.mist_base,
        "path": f"/orgs/{ctx.mist_org_id}/sites/<SITE_ID>",
        "mode": "get-merge-put",
        "body": {
            "vars": {SITE_VLAN_VAR: str(ctx.lan_vlan)},
        },
        "note": (
            "GET the site first and MERGE these vars into the existing map "
            "(never overwrite other vars), then PUT — vars are site-scoped, "
            "so mist-switch-template.json's {{site_vlan}} resolves per site"
        ),
    }


def build_assign_note(ctx: BuildContext) -> dict[str, Any]:
    """Short assign note: template -> site -> per-port usage bindings."""
    return {
        "kind": "note",
        "template": template_name(ctx),
        "site": {"code": ctx.code, "name": ctx.name},
        "steps": [
            "1. POST mist-switch-template.json (create the org template)",
            "2. PUT mist-site-vars.json (set the site-scoped "
            f"{SITE_VLAN_VAR}={ctx.lan_vlan})",
            "3. assign the template to this site, then bind each usage to "
            "its port range on the vEX",
        ],
        "port_bindings": [
            {
                "usage": (
                    binding["usage"]
                    if binding["usage"] != "access"
                    else f"access-{ctx.code.lower()}"
                ),
                "ports": list(binding["ports"]),
                "console": binding["console"],
            }
            for binding in PORT_BINDINGS
        ],
        "fallback": (
            "the 19-command console base config in console-runbook.json "
            "(session vex-base) stays available as the fallback path"
        ),
    }


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write template create, site vars and the assign note."""
    if not ctx.manifest.get("mist_onboarding", True):
        return StageResult(STAGE, True, [], "mist_onboarding=false — stage skipped")

    artifacts = [
        io.write_json("mist-switch-template.json", build_switch_template(ctx)),
        io.write_json("mist-site-vars.json", build_site_vars(ctx)),
        io.write_json("mist-switch-template-assign.json", build_assign_note(ctx)),
    ]
    return StageResult(
        STAGE, True, artifacts,
        f"org template '{template_name(ctx)}' (LAB-CORE {LAB_CORE_VLAN} + "
        f"{{{{{SITE_VLAN_VAR}}}}} site var) + {len(PORT_BINDINGS)} port "
        "binding(s); console 19-command base kept as fallback",
    )
