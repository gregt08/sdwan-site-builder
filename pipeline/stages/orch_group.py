"""Stage 2 — Orchestrator group create (+ approval / site-code / region
payloads in the WIZARD lane only).

[ZTP preconfig-only lane, Greg 2026-12-11] the default lane runs this
stage as GROUP CREATE ONLY: ``GET /gms/group`` -> create-if-absent ->
tree readback, then it stops.  Approval rides the preconfig autoApply
(``create_preconfig(autoapply)`` approves in one motion), site-code and
region ride the preconfig YAML plus the ``ecv_register`` convergence
gate's readbacks — so the approve / site-code / region beats and their
``appliance-approve.json`` / ``site-code.json`` / ``region-assign.json``
artifacts are written ONLY in the wizard lane (legacy opt-in, whose
composition AND artifacts stay byte-identical).  The beats below are the
wizard lane's, kept exactly as proven.

Provenance:
- Group create: ``spr1/plan.json::orchestrator_writes.group`` ("create spoke
  group 'Spring' with parentId 6.Network").  Execute correction (issue #33
  chunk 3, live probe 2026-12-06): the route is ``POST /gms/group/new`` —
  the dry-run artifact's ``/group/new`` is 404 live while
  ``GET /gms/group/new`` = 405 proves the ``/gms/`` route exists.  Gated by
  a ``GET /gms/group`` tree readback (verified 200): skip the create when a
  node with ``name == <title>`` already exists under parent 6.
- Appliance approval: execute correction — ``POST
  /appliance/discovered/approve?id=<discoveryId>`` with body
  ``{"id": "<group-id>", "latitude": …, "longitude": …, "networkRole": 0}``
  (proven recipe: eve-edgeconnect-lab-build pipeline.md phase 8 + pitfalls
  #24; the dry-run artifact's ``/discovered/approve`` + ``{"nePks": […]}``
  shape is wrong live).  The discovery id is matched BY TAG from
  ``GET /appliance/discovered`` — never by order alone, and never by
  serial: a virtual EC-V has no knowable serial before Cloud Portal
  registration (fresh EC-Vs report ``000000000000`` until the portal
  assigns one, so serial-matching would collapse every appliance onto the
  first discovered row).  The builder sets each appliance's tag during
  provisioning; expected tags are an execute-only manifest input: the
  optional ``appliance_tags`` mapping ``{"ec01": "<tag>", …}`` (the
  schema validator is deliberately untouched — unknown manifest keys pass
  through, and the dry-run artifacts never mention tags).
  Physical-appliance serial matching is out of scope: this pipeline
  builds virtual EC-V labs only, and tags work there too.
- Region assign: execute correction — ``POST /regions/appliances`` takes an
  ARRAY ``[{"nePk": …, "regionId": …}, …]`` (proven recipe, pipeline.md
  phase 9.7), one row per appliance, carrying the nePk each approve RETURNED
  (build-time ``19.NE/20.NE`` are pre-allocated guesses).  Verified by the
  ``GET /regions/appliances`` readback map ``{nePk: {regionId, regionName}}``.

nePk caveat (issue #33 cross-cutting note): approve assigns the real nePk.
This stage records discovery-id -> returned-nePk per appliance in the
ledger (``response_id``) and in ``group-execute.json``
(``nePk_source: "approve-response"``); full reconciliation against
``GET /appliance/approved`` is chunk 4 (orch_deploy).

Dry-run parity: the wizard lane's four artifacts below stay
byte-identical to the pre-execute era — every live correction above
lives ONLY in the execute block (``dry_run=False``), which additionally
writes ``group-execute.json`` (groupId, approvals, region readback).
The preconfig-only lane writes ``group-create.json`` alone (dry-run) or
``group-create.json`` + ``group-execute.json`` (execute).
"""
from __future__ import annotations

import re
import time
from typing import Any, Callable, Iterable, Iterator, Mapping

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult

STAGE = "orch_group"

#: ``regionId`` — NorthAmerica=1 verified (spr1/plan.json); rest derived
#: from the app's REGIONS order (app/schemas.py).
REGION_IDS: dict[str, int] = {
    "Default": 0,
    "NorthAmerica": 1,
    "EMEA": 2,
    "APAC": 3,
    "LatAm": 4,
    "SouthAmerica": 5,
}

#: Parent spoke group: 6.Network with siblings Orlando 13 / Yoder 14 /
#: Sunnyvale 15 (spr1/plan.json) — new sites hang under 6.
#: [Live calibration 2026-12-08] POST /gms/group/new rejects a bare
#: int parentId ("Parent group doesn't exist:6") — the tree's nePk
#: string "6.Network" is the accepted form (probe-verified: create
#: under "6.Network" returned 200; the reply body is null, so the id
#: resolves via the tree readback).
GROUP_PARENT_ID: int = 6
GROUP_PARENT_NE_PK: str = f"{GROUP_PARENT_ID}.Network"

#: Real nePks look like ``19.NE`` (probe log: ``GET /deployment?nePk=19.NE``).
_NE_PK_RE = re.compile(r"^\d+\.NE$")

#: Tag keys a discovered row may carry.  The LIVE-VERIFIED carrier is
#: ``applianceInfo.site`` (spec §0 probes 4+5: the DiscoveredAppliance
#: schema has NO top-level tag property, and approved rows carry their
#: per-appliance tag-like values — Pittsgrove2 / Orlando1 / yoder — in
#: ``applianceInfo.site``); the top-level spellings stay first as the
#: historical tolerance for an unexpected live shape.
_TAG_KEYS: tuple[str, ...] = ("tag", "tagName", "deviceTag", "applianceTag")


def _location(site: dict[str, Any]) -> dict[str, str]:
    return {
        "address": str(site.get("address") or ""),
        "city": "",
        "state": "",
        "zipCode": "",
        "country": str(site.get("country_code") or ""),
    }


def _site_code_entry(ctx: BuildContext, appliance: Appliance) -> dict[str, Any]:
    site = ctx.manifest.get("site") or {}
    return {
        "nePk": ctx.ne_pk(appliance),
        "hostname": ctx.hostnames[appliance],
        "coordinates": {
            "latitude": site.get("lat"),
            "longitude": site.get("lng"),
            "wx": 500 if appliance == "ec01" else 650,
            "wy": 300,
        },
        "location": _location(site),
        "templates": list(ctx.manifest.get("template_groups") or []),
        "geocode_needed": bool(site.get("geocode_needed")),
    }


# ------------------------------------------------------- execute helpers
def _iter_group_nodes(payload: Any) -> Iterator[dict[str, Any]]:
    """Yield every ``{id, name, parentId}`` dict in a group-tree payload.

    The tree shape is only half-verified ([V] route + sample node; nesting
    unverified), so this walks lists, nested dicts and ``children`` alike —
    each object is visited exactly once.
    """
    stack: list[Any] = [payload]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            if "id" in item and "name" in item:
                yield item
            stack.extend(value for value in item.values()
                         if isinstance(value, (list, dict)))


def _find_group(payload: Any, title: str,
                parent_id: int) -> dict[str, Any] | None:
    """Node with ``name == title`` under parent ``parent_id`` (tree ids are
    ``"<n>.Network"``, so the parent match is on the id's numeric head —
    covers both ``"6.Network"`` and a bare ``6``)."""
    want = str(parent_id)
    for node in _iter_group_nodes(payload):
        if str(node.get("name")) != title:
            continue
        head = str(node.get("parentId", "")).strip().split(".", 1)[0]
        if head == want:
            return node
    return None


def _group_id_from_create(response: Any) -> str | None:
    """Group id from a create reply — ``"<n>.Network"`` tree format.

    Accepts the id under ``id``/``groupId``; a bare number is normalized to
    the tree format (the approve body needs ``"<group>.Network"``).  Returns
    ``None`` when the reply carries nothing usable — the caller then
    resolves the id from a fresh tree readback instead of guessing.
    """
    if isinstance(response, dict):
        for key in ("id", "groupId"):
            value = response.get(key)
            if isinstance(value, (int, str)) and str(value).strip():
                text = str(value).strip()
                return f"{text}.Network" if text.isdigit() else text
    return None


def _discovered_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize ``GET /appliance/discovered`` to a list of row dicts.

    Verified shape is "200, currently ``[]``" — the row list is the obvious
    reading; envelope keys and a map keyed by discovery id are tolerated so
    an unexpected live shape degrades legibly instead of crashing.
    """
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if isinstance(payload, dict):
        for key in ("appliances", "discovered", "data", "rows"):
            inner = payload.get(key)
            if isinstance(inner, list):
                return [row for row in inner if isinstance(row, dict)]
        return [dict(row, id=key) for key, row in payload.items()
                if isinstance(row, dict)]
    return []


def tree_row_is_ours(ctx: Any, row: Mapping[str, Any],
                     appliance: str) -> bool:
    """True when this ``/appliance`` row is OUR box (site-scoped identity).

    Hostname is authoritative — it is rendered from the site name at
    preconfig/registration.  A planned nePk is only a GUESS
    (``BuildContext.ne_pk_start`` defaults to 19), so a nePk match counts
    only when the row carries no site or our own site code.

    [2026-12-12 live ALP1: the guesses ``19.NE``/``20.NE`` matched
    Spring-Taylor's boxes, so ``mac_assign`` took its 'enrolled' fast path
    for a lab that was not in the tree at all (no console MACs written) and
    ``ecv_register`` then died on a registration inconsistency that never
    existed.]
    """
    info = row.get("applianceInfo")
    info = info if isinstance(info, Mapping) else {}

    def field(*keys: str) -> str:
        for key in keys:
            for source in (row, info):
                value = source.get(key)
                if value is not None and str(value).strip():
                    return str(value).strip()
        return ""

    site = field("site").upper()
    code = str(getattr(ctx, "code", "") or "").strip().upper()
    if site and code and site != code:
        return False
    if field("hostName", "hostname").lower() == \
            ctx.hostnames[appliance].lower():
        return True
    return field("nePk", "nepk", "ne_pk") == ctx.ne_pk(appliance)


def _tag_of(row: Mapping[str, Any]) -> str:
    """Row tag under any of the known keys, normalized for matching.

    The LIVE-VERIFIED carrier is ``applianceInfo.site`` (spec §0.1,
    probes 4+5) — the same field ``ecv_register`` polls and the same tag
    the console registration's Site argument assigns — so it is read
    after the historical top-level spellings.  One shared shape: what
    ecv_register waits for is exactly what orch_group approves by.
    """
    for key in _TAG_KEYS:
        value = row.get(key)
        if value is not None and str(value).strip():
            return str(value).strip().upper()
    info = row.get("applianceInfo")
    if isinstance(info, Mapping):
        value = info.get("site")
        if value is not None and str(value).strip():
            return str(value).strip().upper()
    return ""


def _match_discovered(rows: list[dict[str, Any]],
                      tag: str) -> dict[str, Any] | None:
    """The row whose TAG equals *tag* (case-insensitive), else None.

    Never serial, never order: a virtual EC-V's serial is portal-assigned
    at registration (``000000000000`` until then), so serial-matching
    would collapse every appliance onto the first discovered row.
    """
    want = tag.strip().upper()
    for row in rows:
        if want and _tag_of(row) == want:
            return row
    return None


FACTORY_HOSTNAME_RE = re.compile(r"^silverpeak-[0-9a-z]{6,}$",
                                 re.IGNORECASE)
UNREACHABLE_VALUES = {"unreachable", "down", "false", "0", "offline"}


def row_hostname(row: Mapping[str, Any]) -> str:
    info = row.get("applianceInfo")
    info = info if isinstance(info, Mapping) else {}
    return str(info.get("hostName") or info.get("hostname") or
               row.get("hostName") or row.get("hostname") or "").strip()


def row_serial(row: Mapping[str, Any]) -> str:
    info = row.get("applianceInfo")
    info = info if isinstance(info, Mapping) else {}
    return str(info.get("serial") or row.get("registrationUuid") or
               row.get("serial") or row.get("serialNumber") or "").strip()


def row_software(row: Mapping[str, Any]) -> str:
    info = row.get("applianceInfo")
    info = info if isinstance(info, Mapping) else {}
    return str(info.get("softwareVersion") or
               row.get("softwareVersion") or "").strip()


def row_is_unreachable(row: Mapping[str, Any]) -> bool:
    return any(key in row and
               str(row.get(key)).strip().lower() in UNREACHABLE_VALUES
               for key in ("reachabilityStatus", "reachability", "reachable"))


def row_is_factory(row: Mapping[str, Any]) -> bool:
    return bool(FACTORY_HOSTNAME_RE.match(row_hostname(row)) or
                row_serial(row) == "000000000000")


def select_row(rows: list[dict[str, Any]], tag: str, *,
               planned_hostname: str = "", serial: str = "",
               exclude_ids: Iterable[Any] = ()
               ) -> dict[str, Any] | None:
    """Choose the strongest live identity among rows carrying *tag*.

    ``exclude_ids`` deprecates rows that already failed this retry window
    (an approve whose portal handshake never completed): the live box can
    carry the FACTORY hostname while a stale row carries the planned one,
    so ranking alone would keep preferring the dead row.  When every
    candidate is excluded the exclusion is dropped rather than returning
    ``None`` — the caller still gets its diagnostic, not a false "no row".
    """
    matches = [row for row in rows if _tag_of(row) == tag.strip().upper()]
    if not matches:
        return None
    excluded = {str(value) for value in exclude_ids}
    fresh = [row for row in matches if str(row.get("id")) not in excluded]
    matches = fresh or matches

    def rank(row: dict[str, Any]) -> tuple[int, str, int]:
        score = 8 if serial and serial == row_serial(row) else 0
        if (planned_hostname and
                planned_hostname.lower() == row_hostname(row).lower()):
            score += 4
        score += 0 if row_is_factory(row) else 2
        score += 0 if row_is_unreachable(row) else 1
        try:
            row_id = int(row.get("id"))
        except (TypeError, ValueError):
            row_id = -1
        discovered = str(row.get("discoveredTime") or "")
        try:
            time_key = f"1:{float(discovered):030.6f}"
        except ValueError:
            time_key = f"0:{discovered}"
        return score, time_key, row_id

    return max(matches, key=rank)


def _ne_pk_from_response(payload: Any) -> str | None:
    """The approved appliance's ``"<n>.NE"`` nePk from the reply.

    [Live calibration 2026-12-08] POST /appliance/discovered/approve
    returns the nePk as a BARE JSON string (``"22.NE"``) — not a
    keyed object.  A bare string that matches the nePk shape is
    accepted directly; inside objects the nePk-keyed value still
    applies (other reply shapes remain unverified, and a wrong shape
    must never smuggle in a bogus id).
    """
    if isinstance(payload, str) and _NE_PK_RE.match(payload.strip()):
        return payload.strip()
    stack: list[Any] = [payload]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            value = item.get("nePk")
            if isinstance(value, str) and _NE_PK_RE.match(value):
                return value
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return None


def _region_map(payload: Any) -> dict[str, dict[str, Any]]:
    """``GET /regions/appliances`` readback — verified map shape
    ``{nePk: {regionId, regionName}}``; a row list is tolerated."""
    if isinstance(payload, dict):
        return {str(key): (value if isinstance(value, dict)
                            else {"regionId": value})
                for key, value in payload.items()}
    if isinstance(payload, list):
        out: dict[str, dict[str, Any]] = {}
        for row in payload:
            if isinstance(row, dict) and row.get("nePk") is not None:
                out[str(row["nePk"])] = {
                    "regionId": row.get("regionId"),
                    "regionName": row.get("regionName"),
                }
        return out
    return {}


def _expected_tags(ctx: BuildContext) -> dict[str, str]:
    """Per-appliance expected TAG — the SHARED implementation.

    Moved to :attr:`pipeline.ctx.BuildContext.expected_tags` (2026-12-07,
    issue #33 ecv_register) so orch_group, preconfig_ztp and ecv_register
    share ONE derivation (manifest ``appliance_tags`` override >
    ``<CODE>-EC0n`` default).  This wrapper keeps the stage's historical
    call shape; the derivation lives in exactly one place.
    """
    return ctx.expected_tags


#: [ALP1 live evidence 2026-12-09] approving a JUST-registered box can
#: answer HTTP 400 'Unable to Connect to the appliance null: null: null
#: ... PortalWS: DH key exchange is not completed' — the orch reaches a
#: fresh appliance through the CLOUD-RELAY portal websocket, and that
#: relay is still negotiating right after registration (the discovered
#: row even carries ``ip: ""`` until the box reports one).  That is a
#: SETTLE condition, not a refusal: retry within a budget.  Every other
#: error fails at once — a genuine approval error must never spin.
APPROVE_TRANSIENT_MARKERS: tuple[str, ...] = (
    "dh key exchange",
    "portalwebsocketexception",
    "unable to connect to the appliance",
)
APPROVE_RETRY_BUDGET_S = 300.0
APPROVE_RETRY_INTERVAL_S = 15.0


def _approve_with_settle(io: StageIO, appliance: Appliance, tag: str,
                         discovery_id: Any, group_id: str,
                         latitude: Any, longitude: Any, *,
                         planned_hostname: str = "", serial: str = "",
                         resolve: Callable[[], list[dict[str, Any]]] | None = None
                         ) -> Any:
    """POST the approve, settling through the portal-relay handshake.

    Each attempt is ledger-recorded (``io.call`` records before it
    raises), so the full retry history rides the report's call log.
    Raises the underlying :class:`~pipeline.http.HttpCallError` for any
    non-transient failure, or a legible :class:`ValueError` when the
    budget expires on the relay error alone.
    """
    from ..http import HttpCallError

    # [Live 2026-12-13, TST1 fresh build] a site saved without coordinates
    # (geocode_needed, lat/lng null) sent `"latitude": null, "longitude":
    # null` and the orch answered 400 "Request is invalid - supply correct
    # input" on the FIRST cold approval this project has attempted — every
    # earlier approve had real coordinates, so the null path was never
    # exercised.  pyedgeconnect's own recipe defaults both to 0; do the
    # same so a coordinate-less site still builds unattended (it locates at
    # 0,0 and verify warns, rather than failing the run).
    def _coord(value: Any) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0

    deadline = time.monotonic() + APPROVE_RETRY_BUDGET_S
    attempt = 0
    re_resolutions = 0
    reapprovals = 0
    failed_ids: set[str] = set()
    candidates: list[dict[str, Any]] = []
    observed_candidates: list[dict[str, Any]] = []
    while True:
        attempt += 1
        try:
            return io.call(
                STAGE, "orch", "POST", "/appliance/discovered/approve",
                params={"id": discovery_id},
                json={"id": group_id, "latitude": _coord(latitude),
                      "longitude": _coord(longitude), "networkRole": 0},
                id_field="nePk",
            )
        except HttpCallError as exc:
            text = str(exc).lower()
            if not any(marker in text for marker in
                       APPROVE_TRANSIENT_MARKERS):
                raise
            if resolve is not None:
                re_resolutions += 1
                failed_ids.add(str(discovery_id))
                rows = resolve()
                candidates = [row for row in rows
                              if _tag_of(row) == tag.strip().upper()]
                for row in candidates:
                    if row not in observed_candidates:
                        observed_candidates.append(row)
                selected = select_row(rows, tag,
                                      planned_hostname=planned_hostname,
                                      serial=serial,
                                      exclude_ids=failed_ids)
                if selected is not None and selected.get("id") != discovery_id:
                    discovery_id = selected.get("id")
                    reapprovals += 1
            if time.monotonic() >= deadline:
                rendered = "; ".join(
                    f"id={row.get('id')!r}, hostname={row_hostname(row)!r}, "
                    f"softwareVersion={row_software(row)!r}, "
                    f"reachability={'unreachable' if row_is_unreachable(row) else 'reachable'}, "
                    f"serial={row_serial(row)!r}"
                    for row in observed_candidates) or "none"
                raise ValueError(
                    f"approve for {appliance} (tag {tag}, discovery id "
                    f"{discovery_id!r}) kept failing for "
                    f"{APPROVE_RETRY_BUDGET_S:.0f}s with the portal-relay "
                    f"error ({exc}); attempts={attempt}, "
                    f"re-resolutions={re_resolutions}, row-switches={reapprovals}, "
                    f"candidates=[{rendered}] "
                    "— the orch never finished its "
                    "cloud-relay handshake to the just-registered box "
                    "(PortalWS: DH key exchange).  Check portal "
                    "connectivity from the orch, then re-run"
                ) from exc
            time.sleep(APPROVE_RETRY_INTERVAL_S)


def _execute(ctx: BuildContext, io: StageIO, region: str,
             region_id: int | None) -> dict[str, Any]:
    """Live calls for this stage (issue #33 chunk 3); every request goes
    through :meth:`StageIO.call` — the stage never reads env and never
    constructs a URL itself.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded
    in the ledger) or :class:`ValueError` (legible input/gate failure).

    [ZTP preconfig-only lane, Greg 2026-12-11] in the ``preconfig_ztp``
    lane this stage is GROUP CREATE ONLY: ``GET /gms/group`` ->
    create-if-absent -> tree readback, then it stops.  Approval rides the
    preconfig's autoApply (``create_preconfig(autoapply)`` approves in
    one motion), site-code rides the preconfig YAML and region rides the
    same YAML plus the ``ecv_register`` convergence gate — so the
    approve / site-code / region beats and their artifacts never run
    here.  The wizard lane (legacy opt-in, byte-identical golden run)
    still performs all four beats.

    Wizard call order: group-tree gate -> create (or skip) -> discovered
    read -> approve per matched appliance -> discovered re-read gate ->
    region array -> region readback.
    """
    # ---- pre-call validation (WIZARD lane only): fail BEFORE any live
    # write, never partial.  The preconfig-only lane never approves here,
    # so tags/coords are the preconfig's / ecv_register's business and
    # this stage stays a pure group read+create.
    tags: dict[str, str] = {}
    if ctx.lane != "preconfig_ztp":
        tags = _expected_tags(ctx)
        missing = [app for app, tag in tags.items() if not tag]
        if missing:
            raise ValueError(
                f"execute needs manifest 'appliance_tags' for "
                f"{', '.join(missing)} — virtual EC-Vs are matched by TAG "
                f"(serials are portal-assigned at registration and unknowable "
                f"ahead of time), never by order (see docs/execute-plan.md "
                f"stage 2)"
            )
        site = ctx.manifest.get("site") or {}
        if site.get("lat") is None or site.get("lng") is None:
            raise ValueError(
                "execute needs site.lat/site.lng — resolve geocode_needed "
                "before approval (the approve body carries coordinates)"
            )

    # ---- group create, gated by the tree readback -----------------------
    tree = io.call(STAGE, "orch", "GET", "/gms/group")
    node = _find_group(tree, ctx.title, GROUP_PARENT_ID)
    if node is not None:
        group_id: str | None = str(node.get("id"))
        existing = True
    else:
        response = io.call(
            STAGE, "orch", "POST", "/gms/group/new",
            json={"name": ctx.title, "parentId": GROUP_PARENT_NE_PK},
            id_field="id",
        )
        group_id = _group_id_from_create(response)
        if group_id is None:
            # Create reply carried no usable id — resolve from the tree
            # readback rather than trust an unverified response shape.
            node = _find_group(
                io.call(STAGE, "orch", "GET", "/gms/group"),
                ctx.title, GROUP_PARENT_ID,
            )
            if node is None:
                raise ValueError(
                    f"group create returned no id and '{ctx.title}' is "
                    f"absent from the tree readback — refusing to approve "
                    f"into an unknown group"
                )
            group_id = str(node.get("id"))
        existing = False

    group = {"name": ctx.title, "parentId": GROUP_PARENT_NE_PK,
             "id": group_id, "existing": existing}
    if ctx.lane == "preconfig_ztp":
        # [Greg 2026-12-11] the preconfig-only lane stops right here —
        # everything else is the preconfig YAML's job (autoApply
        # approves, the YAML carries site-code/region) and the
        # ecv_register convergence gate's readbacks.
        return {
            "lane": "preconfig_ztp",
            "group": group,
            "beats": ["group-create"],
            "approvals": [],
            "not_discovered": [],
            "region": {
                "name": region, "regionId": region_id, "readback": None,
                "skipped": True,
                "reason": "preconfig-only lane: approval + region are "
                          "handled by the preconfig autoApply and the "
                          "ecv_register convergence gate",
            },
        }

    # ---- appliance approval, matched by tag -------------------------------
    if region_id is None:
        # run() already refused an unknown region before execute in this
        # lane; kept so the wizard branch below never carries None.
        raise ValueError(
            f"region {region!r} has no known regionId — resolve before write"
        )
    site = ctx.manifest.get("site") or {}
    latitude = site.get("lat")
    longitude = site.get("lng")

    rows = _discovered_rows(io.call(STAGE, "orch", "GET", "/appliance/discovered"))
    approvals: list[dict[str, Any]] = []
    not_discovered: list[str] = []
    for appliance in ctx.appliances:
        row = select_row(rows, tags[appliance],
                         planned_hostname=ctx.hostnames[appliance])
        if row is None:
            # Absent from discovered == already approved (it leaves the
            # list on approval) or not yet registered.  Recorded, not
            # fatal: chunk 4's GET /appliance/approved reconciliation is
            # the authority for "really approved".
            not_discovered.append(appliance)
            continue
        discovery_id = row.get("id")
        if discovery_id is None:
            raise ValueError(
                f"discovered row for {appliance} (tag "
                f"{tags[appliance]}) carries no discovery id"
            )
        response = _approve_with_settle(
            io, appliance, tags[appliance], discovery_id, group_id,
            latitude, longitude,
            planned_hostname=ctx.hostnames[appliance],
            resolve=lambda: _discovered_rows(io.call(
                STAGE, "orch", "GET", "/appliance/discovered")))
        ne_pk = _ne_pk_from_response(response)
        if ne_pk is None:
            raise ValueError(
                f"approve for {appliance} (tag {tags[appliance]}, "
                f"discovery id {discovery_id!r}) returned no nePk — "
                f"refusing to region-assign a guessed nePk; reconcile via "
                f"GET /appliance/approved (chunk 4)"
            )
        approvals.append({
            "appliance": appliance,
            "tag": tags[appliance],
            "discovery_id": discovery_id,
            "nePk": ne_pk,
            "nePk_source": "approve-response",
        })

    # ---- region assign + readback, only for appliances approved now -----
    region_readback: dict[str, Any] | None = None
    if approvals:
        # Re-read gate: an approved appliance must have left the list.
        reread_rows = _discovered_rows(
            io.call(STAGE, "orch", "GET", "/appliance/discovered"))
        leftover = [
            f"{entry['appliance']} (tag {entry['tag']})"
            for entry in approvals
            if _match_discovered(reread_rows, entry["tag"])
        ]
        if leftover:
            raise ValueError(
                "approve readback gate — still in discovered: "
                + ", ".join(leftover)
            )
        io.call(
            STAGE, "orch", "POST", "/regions/appliances",
            json=[{"nePk": entry["nePk"], "regionId": region_id}
                  for entry in approvals],
        )
        readback = _region_map(
            io.call(STAGE, "orch", "GET", "/regions/appliances"))
        region_readback = {}
        for entry in approvals:
            observed = readback.get(entry["nePk"]) or {}
            if observed.get("regionId") != region_id:
                raise ValueError(
                    f"region readback gate — {entry['nePk']} shows "
                    f"{observed!r}, expected regionId {region_id} "
                    f"({region})"
                )
            region_readback[entry["nePk"]] = observed

    return {
        "group": {"name": ctx.title, "parentId": GROUP_PARENT_NE_PK,
                  "id": group_id, "existing": existing},
        "approvals": approvals,
        "not_discovered": not_discovered,
        "region": {"name": region, "regionId": region_id,
                   "readback": region_readback,
                   "skipped": not approvals},
    }


def _execute_summary(detail: Mapping[str, Any]) -> str:
    group = detail["group"]
    status = "existing" if group["existing"] else "created"
    parts = [f"group '{group['name']}' {status} ({group['id']})"]
    if detail.get("lane") == "preconfig_ztp":
        # [Greg 2026-12-11] group create ONLY in the preconfig-only lane:
        # approval rides the preconfig autoApply, region rides the YAML +
        # the ecv_register convergence gate.
        parts.append("group create only (preconfig-only lane: approval + "
                     "region handled by autoApply / ecv_register gate)")
        return "; ".join(parts)
    if detail["approvals"]:
        parts.append(f"approved {len(detail['approvals'])} appliance(s) "
                     f"-> region {detail['region']['name']} (readback "
                     f"verified)")
    else:
        parts.append("0 new approvals (idempotent re-run) — region assign "
                     "skipped")
    if detail["not_discovered"]:
        parts.append("not in discovered (assumed approved or not yet "
                     "registered): "
                     + ", ".join(detail["not_discovered"]))
    return "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write ``group-create.json`` (+ the wizard lane's
    ``appliance-approve`` / ``site-code`` / ``region-assign`` payloads).

    [Greg 2026-12-11, preconfig-only lane] the approve / site-code /
    region-assign artifacts are WRITTEN ONLY in the wizard lane: the
    default lane's approval, site-code and region all ride the preconfig
    YAML and the ecv_register convergence gate, so the ZTP run carries
    exactly ``group-create.json`` (plus ``group-execute.json`` on
    execute) and nothing else.  The wizard lane's artifacts stay
    byte-identical.
    """
    region = str(ctx.manifest.get("region") or "NorthAmerica")
    region_id = REGION_IDS.get(region)
    ztp_only = ctx.lane == "preconfig_ztp"
    artifacts: list[str] = [
        io.write_json("group-create.json", {
            "method": "POST",
            "path": "/group/new",
            "body": {"name": ctx.title, "parentId": GROUP_PARENT_ID},
            "provenance": "spr1/plan.json orchestrator_writes.group; "
                          "endpoint sdk-BHGJJUkx.js createGroup",
        }),
    ]
    if not ztp_only:
        artifacts.extend([
            io.write_json("appliance-approve.json", {
                "method": "POST",
                "path": "/discovered/approve",
                "body": {"nePks": list(ctx.ne_pks)},
                "provenance": "sdk-BHGJJUkx.js discovery(/discovered)+approve; "
                              "body shape confirm at execution (no apply-file)",
            }),
            io.write_json("site-code.json", {
                "appliances": [_site_code_entry(ctx, app)
                               for app in ctx.appliances],
            }),
            io.write_json("region-assign.json", {
                "method": "POST",
                "path": "/regions/appliances",
                "body": {
                    "regionId": region_id,
                    "regionName": region,
                    "nePks": list(ctx.ne_pks),
                },
                "provenance": "NorthAmerica=1 verified spr1/plan.json; other "
                              "ids derived from app REGIONS order",
            }),
        ])
    if region_id is None and not ztp_only:
        return StageResult(
            STAGE, False, artifacts,
            f"region {region!r} has no known regionId — resolve before write",
        )
    if io.dry_run:
        # Byte-identical dry-run output (per lane): the live corrections
        # live only in the execute block below (issue #33 chunk 3, AC
        # "dry-run parity").
        suffix = ("" if ztp_only
                  else f" + {len(ctx.ne_pks)} appliance(s) -> region {region}")
        return StageResult(
            STAGE, True, artifacts,
            f"group '{ctx.title}' (parent {GROUP_PARENT_ID}){suffix}",
        )

    # ---- execute (issue #33 chunk 3) ------------------------------------
    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io, region, region_id)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded the failed attempt in the ledger; the
        # mapped error text rides the summary, artifacts stay on disk.
        return StageResult(STAGE, False, artifacts,
                           f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("group-execute.json", detail))
    return StageResult(STAGE, True, artifacts, _execute_summary(detail))
