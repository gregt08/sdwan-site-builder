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

Execute-mode additions (issue #33 chunk 8 — every live route below is
verified in the probe log, ``docs/execute-plan.md`` §2b; no re-probing):

- **Template create gate:** ``GET /orgs/{org}/networktemplates`` first;
  a same-name row (case-insensitive) is reused — its id becomes the
  recorded ``template_id`` and no POST fires.  A fresh create takes the
  id from the POST response (``id_field="id"``) or, when the response
  carries none, from a GET readback that must show the template.
- **Site vars merge (GET-merge-PUT):** the site is looked up BY NAME via
  ``GET /orgs/{org}/sites`` (self-contained — no mist_site run needed in
  the same build; the plan allows either), then a FRESH
  ``GET /orgs/{org}/sites/{site_id}`` is fetched and the stage's ``vars``
  are MERGED into the row's existing map (foreign keys preserved — the
  site-code/vlan variable pattern is live in the org) before the one
  ``PUT``.  Never PUT without the fresh GET (the only safe shape per the
  mist-api skill).  A merged body identical to the current one skips the
  PUT (idempotent re-run).
- **Site row absent:** legible failure naming the site — mist_site owns
  creation, this stage never creates it.
- **Loud refusals:** an unrecognized list shape (or a recognized envelope
  holding non-dict rows) on the template list, the site list or the site
  row is never read as "empty" — that would create/PUT blind.
- All calls go through :meth:`StageIO.call` — the stage never reads env
  and never constructs a URL itself.  No secrets in records.
"""
from __future__ import annotations

from typing import Any

from ..ctx import BuildContext
from . import StageIO, StageResult
from .mist_site import (
    _SITES_ENVELOPE_KEYS,
    _find_site,
    _org_path,
    _require_dict_rows,
)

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
        "console": "ge-0/0/0 + ge-0/0/1 interface-mode trunk + members all "
                   "(both EC-facing ports; a trunk with no members carries "
                   "nothing and an access port pins the EC into VLAN 1)",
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
        # [Live 2026-12-09, run a2cede1c] POST /networktemplates
        # takes the fields FLAT — the nested network_template envelope
        # draws 400 "NetworkTemplate name cannot be empty".
        "body": {
            "name": template_name(ctx),
            "networks": {
                LAB_CORE: {"vlan_id": LAB_CORE_VLAN},
                # [Live 2026-12-10, Orono] the LITERAL vlan, never the
                # {{site_vlan}} variable: a var in networks.<name>.vlan_id
                # silently failed to render (the ORO1 network was dropped
                # from the push; the literal landed within a minute).
                # The template is per-site ({code}-vEX-Baseline) anyway,
                # so a per-site literal is exact.
                ctx.code: {"vlan_id": int(ctx.lan_vlan)},
            },
            # [Live 2026-12-13, ALP1] the EC-facing ports must render as
            # TRUNK carrying the site VLAN explicitly.  `all_networks: True`
            # alone pushed an interface-range whose trunk carried no member
            # VLANs — the EC-Vs' tagged lan0.<vlan> frames were dropped, the
            # site VLAN learned zero MACs and the LAN-side DHCP server was
            # unreachable.  Explicit `mode: trunk` + `networks` makes Mist
            # render the members.
            "port_usages": {
                "trunk": {
                    "mode": "trunk",
                    "networks": [LAB_CORE, ctx.code],
                    "stp_edge": False,
                },
                "trunk-native-labcore": {
                    "mode": "trunk",
                    "networks": ["all"],
                    "port_network": LAB_CORE,
                    "stp_edge": False,
                },
                f"access-{ctx.code.lower()}": {
                    "mode": "access",
                    "port_network": ctx.code,
                    "stp_edge": True,
                },
            },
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
        "path": "/sites/<SITE_ID>",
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
            "the 21-command console base config in console-runbook.json "
            "(session vex-base) stays available as the fallback path"
        ),
    }


# ------------------------------------------------------- execute helpers
#: Envelope keys a ``GET /orgs/{org}/networktemplates`` payload may wrap
#: its row list in (verified live: a bare list of template dicts).  An
#: UNKNOWN shape is a loud refusal — reading it as "no template exists"
#: would gate-create a duplicate template.
_TEMPLATES_ENVELOPE_KEYS: tuple[str, ...] = (
    "networktemplates", "templates", "data", "rows",
)


def _list_rows(payload: Any, envelope_keys: tuple[str, ...], what: str,
               why: str) -> list[dict[str, Any]]:
    """Normalize a list-shaped GET readback to a list of row dicts.

    Verified live shapes are bare lists; envelope keys are tolerated.
    An UNKNOWN shape — or a recognized envelope holding non-dict rows
    (:func:`mist_site._require_dict_rows`, the chunk-7 pattern) — is a
    loud refusal: silently reading "unreadable" as "empty" would
    create/PUT blind.
    """
    if isinstance(payload, list):
        _require_dict_rows(payload, what)
        return list(payload)
    if isinstance(payload, dict):
        for key in envelope_keys:
            inner = payload.get(key)
            if isinstance(inner, list):
                _require_dict_rows(inner, what)
                return list(inner)
        raise ValueError(
            f"unrecognized {what} payload shape (dict keys "
            f"{sorted(payload)}) — {why}"
        )
    raise ValueError(
        f"unrecognized {what} payload shape "
        f"({type(payload).__name__}) — {why}"
    )


def _template_id_from(payload: Any) -> str | None:
    """The id a create/list response carries for the template (or None).

    The VALUE is an opaque Mist id — never a secret, but only a truthy
    string (or int) is accepted; ``None``/``""`` is treated as absent so
    the caller falls back to the GET readback.
    """
    if isinstance(payload, dict):
        value = payload.get("id")
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
    return None


def _require_site_row(payload: Any, site_id: str) -> dict[str, Any]:
    """The live site row from ``GET /orgs/{org}/sites/{site_id}``.

    Anything but a dict is a loud refusal — the GET-merge-PUT contract
    needs the live row, and PUTting against an unreadable one could
    clobber site fields.
    """
    if not isinstance(payload, dict):
        raise ValueError(
            f"unrecognized GET /orgs/{{org}}/sites/{site_id} payload "
            f"shape ({type(payload).__name__}) — refusing to PUT blind: "
            "the GET-merge-PUT contract needs the live site row"
        )
    return payload


def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Live calls for this stage (issue #33 chunk 8); every request goes
    through :meth:`StageIO.call` — the stage never reads env and never
    constructs a URL itself.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded
    in the ledger) or :class:`ValueError` (legible input/gate failure).

    Call order: ``GET /orgs/{org}/networktemplates`` (template create
    gate) -> ``POST /orgs/{org}/networktemplates`` when absent (with a
    GET readback fallback when the response carries no id) ->
    ``GET /orgs/{org}/sites`` (site lookup BY NAME — mist_site owns
    creation) -> ``GET /orgs/{org}/sites/{site_id}`` (fresh row) ->
    merge ``vars`` -> ``PUT /orgs/{org}/sites/{site_id}`` unless the
    merged body is identical to the fresh GET (idempotent skip).
    """
    # ---- template create gate ------------------------------------------
    name = template_name(ctx)
    template_rows = _list_rows(
        io.call(STAGE, "mist", "GET", _org_path(ctx, "/networktemplates")),
        _TEMPLATES_ENVELOPE_KEYS, "GET /orgs/{org}/networktemplates",
        "refusing to create blind: a silent 'no template' reading would "
        "duplicate an existing one",
    )
    # ``_find_site`` is the shared case-insensitive name-match rule —
    # template rows carry ``name`` exactly like site rows.
    existing = _find_site(template_rows, name)
    if existing is not None:
        template_id = _template_id_from(existing)
        if template_id is None:
            raise ValueError(
                f"template {name!r} matched by name carries no id — "
                "cannot record the template id for the assign step"
            )
        # [Live 2026-12-13, Greg: "make sure all the templates are fixed"]
        # a guarded CREATE alone leaves every EXISTING template on the old
        # shape forever — the trunk defect survived exactly this way.  Diff
        # the live row against what this build renders and PUT when they
        # disagree, so a code change actually reaches Mist.
        desired = build_switch_template(ctx)["body"]
        drifted: list[str] = []
        for key in ("networks", "port_usages"):
            if (existing.get(key) or {}) != (desired.get(key) or {}):
                drifted.append(key)
        template_detail: dict[str, Any] = {
            "name": name, "template_id": template_id,
            "created": False,
            "skip_reason": "same-name template exists (guarded create)",
        }
        if drifted:
            io.call(STAGE, "mist", "PUT",
                    _org_path(ctx, f"/networktemplates/{template_id}"),
                    json={"name": name, **desired})
            template_detail.update({
                "updated": True,
                "updated_keys": drifted,
                "skip_reason": None,
            })
    else:
        payload = io.call(STAGE, "mist", "POST",
                           _org_path(ctx, "/networktemplates"),
                           json=build_switch_template(ctx)["body"],
                           id_field="id")
        template_id = _template_id_from(payload)
        if template_id is not None:
            template_detail = {
                "name": name, "template_id": template_id, "created": True,
            }
        else:
            # The POST response carried no id — take it from a GET readback.
            rows = _list_rows(
                io.call(STAGE, "mist", "GET",
                        _org_path(ctx, "/networktemplates")),
                _TEMPLATES_ENVELOPE_KEYS,
                "GET /orgs/{org}/networktemplates",
                "refusing to continue with an unverified template",
            )
            row = _find_site(rows, name)
            if row is None:
                raise ValueError(
                    f"the template-create POST landed but the readback GET "
                    f"shows no template named {name!r} — refusing to "
                    "continue with an unverified template"
                )
            template_id = _template_id_from(row)
            if template_id is None:
                raise ValueError(
                    f"template {name!r} matched by name in the readback "
                    "carries no id — cannot record the template id for "
                    "the assign step"
                )
            template_detail = {
                "name": name, "template_id": template_id, "created": True,
                "id_source": "GET readback",
            }

    # ---- site lookup BY NAME (mist_site owns creation) -----------------
    site_rows = _list_rows(
        io.call(STAGE, "mist", "GET", _org_path(ctx, "/sites")),
        _SITES_ENVELOPE_KEYS, "GET /orgs/{org}/sites",
        "refusing to merge site vars blind: a silent 'no sites' reading "
        "could hide the target site",
    )
    row = _find_site(site_rows, ctx.name)
    if row is None:
        raise ValueError(
            f"site {ctx.name!r} not found in GET /orgs/{ctx.mist_org_id}"
            "/sites — mist_site owns site creation; run that stage first "
            "and re-run (refusing to PUT vars for a site the org does "
            "not have)"
        )
    site_id = row.get("id")
    if not site_id:
        raise ValueError(
            f"site {ctx.name!r} matched by name carries no id — cannot "
            "address the site-vars PUT"
        )

    # ---- GET-merge-PUT of the site vars (never PUT without fresh GET) -
    current = _require_site_row(
        # [Live 2026-12-09, run 0710d815] site-DETAIL endpoints are
        # TOP-LEVEL /sites/{id} — the org-scoped form 404s (mist_site's
        # PUT hit the same wall, run ca35ed82).
        io.call(STAGE, "mist", "GET", f"/sites/{site_id}"),
        str(site_id))
    current_vars = current.get("vars")
    if current_vars is None:
        current_vars = {}
    if not isinstance(current_vars, dict):
        raise ValueError(
            f"site {ctx.name!r} readback carries a non-dict vars map "
            f"({type(current_vars).__name__}) — refusing to merge/PUT "
            "blind: a misread here could clobber the live variable map"
        )
    wanted = {SITE_VLAN_VAR: str(ctx.lan_vlan)}
    merged_vars = dict(current_vars)
    merged_vars.update(wanted)
    foreign = sorted(key for key in current_vars if key not in wanted)
    merged = dict(current)
    merged["vars"] = merged_vars
    # [Live 2026-12-10] the SITE-level network-template binding rides the
    # SITE OBJECT (PUT /sites/{site_id}, the site schema's
    # networktemplate_id) — NOT /sites/{id}/setting (that PUT was
    # accepted but never rendered).  Without the site binding the switch
    # takes Mist's management commits and NO template config.
    bound_before = current.get("networktemplate_id") == template_id
    merged["networktemplate_id"] = template_id
    site_detail: dict[str, Any] = {
        "name": ctx.name, "site_id": str(site_id),
        "merged_vars": sorted(merged_vars),
        "preserved_foreign_vars": foreign,
        "networktemplate_binding": {
            "template_id": template_id,
            "bound_before": bool(bound_before),
        },
    }
    if merged == current:
        site_detail["put"] = False
        site_detail["skip_reason"] = (
            "vars already merged — PUT body identical to the fresh GET "
            "(no PUT)"
        )
    else:
        io.call(STAGE, "mist", "PUT", f"/sites/{site_id}",
                json=merged)
        site_detail["put"] = True

    return {"template": template_detail, "site_vars": site_detail}


def _execute_summary(detail: dict[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    template = detail["template"]
    outcome = "created" if template["created"] else "exists (create skipped)"
    parts = [f"template {template['name']!r} {outcome}, id "
             f"{template['template_id']}"]
    site = detail["site_vars"]
    if site["put"]:
        parts.append(
            f"site vars merged into {site['name']!r} (site_id "
            f"{site['site_id']}) — {len(site['merged_vars'])} var(s) "
            f"incl {SITE_VLAN_VAR}, {len(site['preserved_foreign_vars'])} "
            "foreign preserved"
        )
    else:
        parts.append(
            f"site vars already merged in {site['name']!r} (no PUT)"
        )
    binding = site.get("networktemplate_binding")
    if binding is not None and not binding.get("bound_before"):
        parts.append(
            "site BOUND to the template (networktemplate_id rides the "
            "site-object PUT — switches in the site now receive Mist "
            "config)"
        )
    elif binding is not None:
        parts.append("site already bound to the template")
    return "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write template create, site vars and the assign note."""
    if not ctx.manifest.get("mist_onboarding", True):
        return StageResult(STAGE, True, [], "mist_onboarding=false — stage skipped")

    artifacts = [
        io.write_json("mist-switch-template.json", build_switch_template(ctx)),
        io.write_json("mist-site-vars.json", build_site_vars(ctx)),
        io.write_json("mist-switch-template-assign.json", build_assign_note(ctx)),
    ]
    summary = (
        f"org template '{template_name(ctx)}' (LAB-CORE {LAB_CORE_VLAN} + "
        f"{{{{{SITE_VLAN_VAR}}}}} site var) + {len(PORT_BINDINGS)} port "
        "binding(s); console 19-command base kept as fallback"
    )
    if io.dry_run:
        # Byte-identical dry-run output: the live wiring lives only in
        # the execute block below (issue #33 chunk 8, AC "dry-run parity").
        return StageResult(STAGE, True, artifacts, summary)

    # ---- execute (issue #33 chunk 8) ------------------------------------
    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded the failed attempt in the ledger; the
        # mapped error text rides the summary, artifacts stay on disk.
        return StageResult(STAGE, False, artifacts,
                           f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("mist-switch-template-execute.json",
                                   detail))
    return StageResult(STAGE, True, artifacts, _execute_summary(detail))
