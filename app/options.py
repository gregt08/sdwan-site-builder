"""Live option sources (issues #16, #17, #18).

Three adapters poll the systems that actually own each pick-list:

===================  =========================================================
source               what it feeds
===================  =========================================================
``orchestrator``     groups, regions, overlays, template groups, interface /
                     WAN labels, IDS modes, license tiers
``mist``             org site names + codes (collision feedback for the two
                     free-text fields: site name and site code)
``unifi``            lab networks with ``vlan_id`` + ``ip_subnet`` — the live
                     half of the occupied-subnet union
===================  =========================================================

Contract:

* **TTL cache** (~300 s) — a source is fetched at most once per TTL, so a
  page refresh never hammers an upstream.
* **Last-good fallback** — a failed refresh keeps serving the previous
  payload (``status: "cached"``) instead of emptying the dropdowns.
* **Per-source status** — ``live`` (last refresh inside the TTL),
  ``cached`` (refresh failed, last-good payload in hand) or ``offline``
  (never answered; static defaults are served instead).
* **Never blocks page load** — the frontend fetches ``/api/options`` *after*
  the static page renders, every upstream call has a hard timeout, and a
  missing credential short-circuits to ``offline`` with zero I/O.
* **Secrets only from env** — ``ORCH_HOST``/``ORCH_API_KEY``,
  ``MIST_TOKEN``/``MIST_ORG_ID``, ``UNIFI_HOST``/``UNIFI_API_KEY``.  Token
  values are never logged, never put in a response, and are scrubbed out of
  any error text before it is stored.

The HTTP client and the Mist base URL are reused from the pipeline
(``pipeline.stages.HttpShim``, ``pipeline.ctx.MIST_BASE``) so the app and the
build pipeline speak to the same APIs the same way.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import ssl
import threading
import time
import urllib.request
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from pipeline.ctx import MIST_BASE, WAN_LABEL_IDS
from pipeline.stages import HttpShim
from pipeline.stages.orch_extras import OVERLAY_IDS

from .schemas import (
    COUNTRIES,
    DEFAULT_TEMPLATE_GROUPS,
    DEPLOYMENT_TYPES,
    IDS_MODES,
    REGIONS,
    TIMEZONES,
    TIER_DISPLAYS,
    VRRP_SIDES,
)
from .validate import (
    SUPERNET, _normalize_claim_cidr, disk_evidence, find_conflicts,
)

#: Cache window for every source (issue #17: "a few minutes").
TTL_SECONDS: float = 300.0

#: Source keys accepted by ``GET /api/options/{source}``.
SOURCES: tuple[str, ...] = ("orchestrator", "mist", "unifi")

#: Per-request upstream budgets — a dead host must cost a request, not a hang.
ORCH_TIMEOUT = 4.0
MIST_TIMEOUT = 5.0
UNIFI_TIMEOUT = 4.0

#: Orchestrator REST base (X-Auth-Token header, /gms/rest prefix).
ORCH_BASE_PATH = "/gms/rest"

#: Orchestrator GET endpoint map (issue #17).
#:
#: Live-verified 2026-12-05 against aruba-se-taylor2-orch-useast2.silverpeak.cloud
#: (the lab's Orchestrator): ONLY these two read paths answer 200 —
#: ``/regions`` returns [{regionId, regionName}] and ``/template/templateGroups``
#: returns [{name, comment, templates}].  Every other derived read
#: (/group, /gms/overlays, /interfaces/labels, /ids/sources, /license/tiers)
#: 404s on this build and is intentionally NOT probed anymore — those keys
#: keep their static fallbacks, which match the lab's actual values
#: (LOCAL_INET/LOCAL_INET2 labels, portal tier displays, IDS modes).
ORCH_ENDPOINTS: dict[str, str] = {
    "regions": "/regions",
    "template_groups": "/template/templateGroups",
}

#: UniFi network list.
#:
#: VERIFY-AT-DEPLOY: ``GET /proxy/network/v2/api/site/default/networks``
#: with ``includeUnadopted=false`` — brief-flagged as possibly wrong on this
#: controller (shape 404s).  The adapter degrades cleanly: a 404/shape miss
#: raises, the source goes ``cached``/``offline``, and the LAN picker keeps
#: offering subnets computed from the remaining occupied sources.
#: Site is the SHORT NAME ``default``: UUID site ids do NOT work here.
UNIFI_SITE = "default"

#: Fields consulted, in order, when turning an upstream row into a label.
NAME_FIELDS: tuple[str, ...] = (
    "name", "displayName", "regionName", "groupName", "templateName",
    "label", "ifName", "tier", "tierName", "mode", "value", "id",
)

#: Wrapper keys an upstream might nest a list under.
LIST_KEYS: tuple[str, ...] = (
    "data", "items", "results", "rows", "value", "list", "sites", "groups",
    "regions", "overlays", "templateGroups", "labels", "tiers", "modes",
    "networks", "objects",
)

#: Mist site code is not a first-class field: the pipeline writes
#: ``Site code: SPR1`` into ``notes`` (pipeline/ctx.py site_notes).
MIST_CODE_RE = re.compile(r"Site code:\s*([A-Z0-9]{3,6})", re.I)

#: Option lists with no live source among the three adapters.  Served from
#: the backend through ``/api/options`` so the frontend carries no authored
#: option lists of its own — only a pre-fetch fallback for first paint.
STATIC_OPTIONS: dict[str, Any] = {
    "countries": list(COUNTRIES),
    "timezones": list(TIMEZONES),
    "deployment_types": list(DEPLOYMENT_TYPES),
    "vrrp_sides": list(VRRP_SIDES),
}

#: Static fallback per source — what the dropdowns show while a source is
#: ``offline`` (issue #16: never fall back to free text, fall back to a
#: disabled-looking static list plus an offline badge).
STATIC_SOURCE_OPTIONS: dict[str, dict[str, Any]] = {
    "orchestrator": {
        # Parent spoke group from pipeline/stages/orch_group.py (6.Network).
        "groups": ["Network"],
        "regions": list(REGIONS),
        "overlays": list(OVERLAY_IDS),
        "template_groups": list(DEFAULT_TEMPLATE_GROUPS),
        # Interface/WAN label NAMES (pipeline/ctx.py WAN_LABEL_IDS keys).
        "wan_labels": list(WAN_LABEL_IDS),
        "ids_modes": list(IDS_MODES),
        "license_tiers": list(TIER_DISPLAYS),
    },
    "mist": {"sites": [], "names": [], "codes": []},
    "unifi": {"networks": []},
}


class NotConfigured(RuntimeError):
    """The env vars a source needs are absent — no network attempt is made."""


# ------------------------------------------------------------------ helpers
def _as_list(payload: Any) -> list[Any]:
    """Unwrap ``{data: [...]}``-style envelopes down to a bare list."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in LIST_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                for inner in ("items", "results", "data", "rows", "list"):
                    nested = value.get(inner)
                    if isinstance(nested, list):
                        return nested
    return []


def _option_values(payload: Any) -> list[str]:
    """Normalize any upstream payload into a de-duplicated list of labels."""
    out: list[str] = []
    for row in _as_list(payload):
        if isinstance(row, str):
            text = row.strip()
        elif isinstance(row, dict):
            text = ""
            for field in NAME_FIELDS:
                candidate = row.get(field)
                if candidate not in (None, ""):
                    text = str(candidate).strip()
                    break
        else:
            continue
        if text and text not in out:
            out.append(text)
    return out


def _networks(payload: Any) -> list[dict[str, Any]]:
    """Keep address and VLAN evidence for the availability evaluator."""
    out = []
    for row in _as_list(payload):
        if not isinstance(row, dict):
            out.append({})
            continue
        subnet = row.get("ip_subnet") or row.get("subnet")
        vlan = row.get("vlan", row.get("vlan_id"))
        if subnet in (None, "") and vlan in (None, "") and row.get("purpose") == "wan":
            continue
        out.append({
            "name": str(row.get("name") or "").strip(),
            "vlan_id": vlan,
            "ip_subnet": subnet,
        })
    return out


def _mist_sites(payload: Any) -> list[dict[str, str]]:
    """Mist org sites -> ``[{name, code}]`` (code parsed out of notes)."""
    out: list[dict[str, str]] = []
    for row in _as_list(payload):
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or "").strip()
        code = str(row.get("code") or "").strip().upper()
        if not code:
            match = MIST_CODE_RE.search(str(row.get("notes") or ""))
            if match:
                code = match.group(1).upper()
        if name or code:
            out.append({"name": name, "code": code})
    return out


def _scrub(text: str, secrets: list[str]) -> str:
    """Replace any configured secret that leaked into an error string."""
    for secret in secrets:
        if secret and len(secret) >= 4 and secret in text:
            text = text.replace(secret, "***")
    return text


def _secret_values() -> list[str]:
    """Current credential env values (never logged, only scrubbed)."""
    return [
        os.environ.get(key, "").strip()
        for key in ("ORCH_API_KEY", "MIST_TOKEN", "UNIFI_API_KEY")
    ]


# ------------------------------------------------- orchestrator LAN reads
#: Real Orchestrator appliance ids look like ``13.NE``.
_NE_PK_RE = re.compile(r"^\d+\.NE$")

#: Envelope keys a ``GET /appliance`` payload may wrap its rows in.
_ORCH_ROWS_ENVELOPES: tuple[str, ...] = (
    "appliances", "approved", "data", "rows", "items", "results", "appliancesList",
)

#: Wrapper keys a ``GET /deployment?nePk=`` payload may nest its body under.
_DEPLOYMENT_ENVELOPES: tuple[str, ...] = (
    "deployment", "result", "data", "value", "body", "config",
)


def _ip_mask_network(ip: Any, mask: Any) -> ipaddress.IPv4Network:
    """Build the normalized IPv4 network for an appliance ip/mask pair.

    Masks arrive as integers (``24``), numeric strings (``"24"``), dotted-quad
    strings (``"255.255.255.0"``) or slash-prefixed strings (``"/24"``).
    """
    ip_text = str(ip or "").strip()
    if not ip_text:
        raise ValueError("deployment LAN address has no ip")
    mask_text = str(mask if mask is not None else "").strip()
    if "/" in ip_text and not mask_text:
        iface = ipaddress.ip_interface(ip_text)
    else:
        if not mask_text:
            raise ValueError(f"deployment LAN address {ip_text!r} has no mask")
        if mask_text.startswith("/"):
            mask_text = mask_text[1:]
        if mask_text.isdigit():
            prefix: Any = int(mask_text)
        else:
            try:
                prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask_text}").prefixlen
            except ValueError as exc:
                raise ValueError(
                    f"invalid deployment LAN mask {mask_text!r} for {ip_text!r}"
                ) from exc
        iface = ipaddress.ip_interface(f"{ip_text}/{prefix}")
    if iface.version != 4:
        raise ValueError(f"deployment LAN address {ip_text!r} is not IPv4")
    return iface.network


def _extract_orch_appliance_rows(
    payload: Any, failed: list[str],
) -> list[dict[str, Any]]:
    """Normalize appliance inventory while retaining conflicting identifiers."""
    rows: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        if any(isinstance(payload.get(field), str) for field in ("nePk", "id")):
            failed.append("appliance (unexpected inventory object)")
            rows.extend(_normalize_orch_appliance_row(payload, failed))
        for key, row in payload.items():
            if key in _ORCH_ROWS_ENVELOPES and isinstance(row, (dict, list)):
                if len(payload) != 1:
                    failed.append(f"appliance:{key} (ambiguous envelope)")
                rows.extend(_extract_orch_appliance_rows(row, failed))
            else:
                rows.extend(_normalize_orch_appliance_row(row, failed, key))
        if not payload:
            failed.append("appliance (empty object)")
    elif isinstance(payload, list):
        if not payload:
            failed.append("appliance (empty list)")
        for row in payload:
            rows.extend(_normalize_orch_appliance_row(row, failed))
    else:
        failed.append("appliance (unreadable inventory)")
    return rows


def _normalize_orch_appliance_row(
    row: Any, failed: list[str], key: str | None = None,
) -> list[dict[str, Any]]:
    identifiers: set[str] = set()
    keyed = key is not None and _NE_PK_RE.fullmatch(key) is not None
    if keyed:
        identifiers.add(key)
    if isinstance(row, dict):
        for field in ("nePk", "id"):
            value = row.get(field)
            if isinstance(value, str) and _NE_PK_RE.fullmatch(value.strip()):
                identifiers.add(value.strip())
        if "nePk" in row and (
            not isinstance(row["nePk"], str)
            or not _NE_PK_RE.fullmatch(row["nePk"].strip())
        ):
            failed.append(f"appliance:{key or 'row'} (invalid nePk)")
    if len(identifiers) > 1:
        failed.append(f"appliance:{key or 'row'} (conflicting nePk)")
    if not isinstance(row, dict) or not identifiers or (key is not None and not keyed):
        failed.append(f"appliance:{key or 'row'} (malformed entry)")
    details = row if isinstance(row, dict) else {}
    return [dict(details, nePk=identifier) for identifier in sorted(identifiers)]


def _orch_row_identity(row: dict[str, Any], ne_pk: str) -> str:
    info = row.get("applianceInfo")
    if isinstance(info, dict):
        for key in ("hostname", "name", "site"):
            value = str(info.get(key) or "").strip()
            if value:
                return value
    for key in ("hostName", "hostname", "site", "siteName", "name"):
        value = str(row.get(key) or "").strip()
        if value:
            return value
    return ne_pk


def _extract_deployment_body(payload: Any) -> dict[str, Any]:
    """Unwrap a deployment read to the object carrying ``modeIfs``."""
    if isinstance(payload, list) and len(payload) == 1:
        return _extract_deployment_body(payload[0])
    if isinstance(payload, dict):
        wrappers = [key for key in _DEPLOYMENT_ENVELOPES if key in payload]
        if wrappers:
            if len(wrappers) != 1 or "modeIfs" in payload or "mgmtIfData" in payload:
                raise ValueError("competing deployment bodies")
            payload = payload[wrappers[0]]
        if (isinstance(payload, dict) and isinstance(payload.get("modeIfs"), list)
                and not any(key in payload for key in _DEPLOYMENT_ENVELOPES)):
            return payload
    raise ValueError("deployment payload lacks a readable modeIfs list")


def _deployment_claims(
    payload: Any, ne_pk: str, identity: str, failed: list[str]
) -> Iterator[dict[str, Any]]:
    """Extract one row per deployed LAN-side address from a deployment read."""
    body = _extract_deployment_body(payload)
    for iface in body.get("modeIfs") or []:
        if not isinstance(iface, dict):
            failed.append(f"deployment:{ne_pk}")
            continue
        if_name = str(iface.get("ifName") or iface.get("devNum") or "").strip()
        addresses = iface.get("applianceIPs")
        if not isinstance(addresses, list):
            failed.append(f"deployment:{ne_pk}")
            continue
        for address in addresses:
            if not isinstance(address, dict):
                failed.append(f"deployment:{ne_pk}")
                continue
            lan_side = address.get("lanSide")
            if not isinstance(lan_side, bool):
                failed.append(f"deployment:{ne_pk}")
                continue
            if not lan_side:
                continue
            ip = address.get("ip")
            mask = address.get("mask")
            try:
                net = _ip_mask_network(ip, mask)
            except ValueError:
                failed.append(f"deployment:{ne_pk}")
                continue
            vlan = address.get("vlan")
            try:
                vlan_val = int(vlan) if vlan not in (None, "") else None
            except (TypeError, ValueError, OverflowError):
                vlan_val = None
                failed.append(f"deployment:{ne_pk}")
            yield {
                "cidr": str(net),
                "source": "orchestrator",
                "label": f"{identity} {if_name}".strip(),
                "vlan": vlan_val,
                "provenance": {
                    "nePk": ne_pk,
                    "appliance": identity,
                    "interface": if_name,
                    "ip": str(ip).strip(),
                    "mask": mask,
                    "vlan": vlan_val,
                    "record_kind": "modeIfs",
                    "source": "orchestrator",
                },
            }
    mgmt = body.get("mgmtIfData")
    if "mgmtIfData" in body and not isinstance(mgmt, dict):
        failed.append(f"deployment:{ne_pk}")
    if isinstance(mgmt, dict):
        for name, row in mgmt.items():
            if not isinstance(row, dict):
                failed.append(f"deployment:{ne_pk}")
                continue
            ip = row.get("ip")
            mask = row.get("mask")
            try:
                net = _ip_mask_network(ip, mask)
            except ValueError:
                failed.append(f"deployment:{ne_pk}")
                continue
            yield {
                "cidr": str(net),
                "source": "orchestrator",
                "label": f"{identity} {name}".strip(),
                "vlan": None,
                "provenance": {
                    "nePk": ne_pk,
                    "appliance": identity,
                    "interface": str(name),
                    "ip": str(ip).strip(),
                    "mask": mask,
                    "vlan": None,
                    "record_kind": "mgmtIfData",
                    "source": "orchestrator",
                },
            }


def _merge_orchestrator_claims(claims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate HA peers into one logical claim per normalized CIDR.

    Every contributing appliance/nePk stays on the entry under
    ``provenance`` (and ``nePks``) so deduplication never loses evidence.
    """
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for claim in claims:
        cidr = claim["cidr"]
        entry = merged.get(cidr)
        if entry is None:
            entry: dict[str, Any] = {
                "cidr": cidr,
                "source": "orchestrator",
                "label": claim.get("label") or "LAN",
                "vlan": claim.get("vlan"),
                "provenance": [],
                "nePks": [],
            }
            merged[cidr] = entry
            order.append(cidr)
        prov = dict(claim.get("provenance") or {})
        entry["provenance"].append(prov)
        ne_pk = prov.get("nePk")
        if ne_pk and ne_pk not in entry["nePks"]:
            entry["nePks"].append(ne_pk)
        if entry.get("vlan") is None and claim.get("vlan") is not None:
            entry["vlan"] = claim.get("vlan")
    return [merged[cidr] for cidr in order]


# ----------------------------------------------------------------- adapters
def fetch_orchestrator() -> dict[str, Any]:
    """Poll every Orchestrator read endpoint in :data:`ORCH_ENDPOINTS`.

    Returns ``{<option key>: [label, ...]}`` plus ``_degraded`` (names of
    endpoints that failed) when *some* calls succeeded; raises when none did.
    Partial success is success: one missing endpoint only costs one key its
    static fallback.
    """
    host = os.environ.get("ORCH_HOST", "").strip()
    key = os.environ.get("ORCH_API_KEY", "").strip()
    if not host or not key:
        raise NotConfigured("ORCH_HOST / ORCH_API_KEY not set")

    shim = HttpShim(dry_run=False)  # reuse the pipeline's HTTP client
    headers = {"X-Auth-Token": key, "Accept": "application/json"}
    # [Live 2026-12-09] ORCH_HOST in the CT .env is a FULL URL
    # (https://...), exactly as pipeline.http treats it — the old
    # unconditional https:// prefix built "https://https://..." and
    # every endpoint failed instantly (badge stuck offline while the
    # pipeline kept working).
    base = (host if "://" in host else f"https://{host}") \
        .rstrip("/") + ORCH_BASE_PATH
    out: dict[str, Any] = {}
    failed: list[str] = []
    connection_dead = False

    for name, path in ORCH_ENDPOINTS.items():
        if connection_dead:
            failed.append(name)
            continue
        try:
            payload = shim.request(
                "GET", base + path, headers=headers, timeout=ORCH_TIMEOUT
            )
        except Exception:  # noqa: BLE001 - transport error -> this key only
            failed.append(name)
            # PR #21 review: ANY transport failure aborts the remaining
            # endpoints — a host-level problem costs one timeout, not
            # six more (previously only the no-success-yet case aborted).
            connection_dead = True
            continue
        values = _option_values(payload)
        if values:
            out[name] = values
        else:
            failed.append(name)
    if not out and connection_dead:
        raise RuntimeError("orchestrator: every option endpoint failed")

    # Deployed LAN evidence (fail-closed): GET /appliance gives the real nePks,
    # then one GET /deployment?nePk=... per appliance yields modeIfs[]
    # applianceIPs[] (lanSide true).  Any transport/shape failure here is
    # degraded evidence — never silently treated as "no LANs deployed".
    lan_claims: list[dict[str, Any]] = []
    try:
        if connection_dead:
            raise RuntimeError("orchestrator transport dead")
        appliance_payload = shim.request(
            "GET", base + "/appliance", headers=headers, timeout=ORCH_TIMEOUT
        )
        rows = _extract_orch_appliance_rows(appliance_payload, failed)
    except Exception:  # noqa: BLE001 - missing LAN evidence fails closed
        failed.append("deployed_lans")
        rows = []
    appliances: dict[str, str] = {}
    for row in rows:
        ne_pk = row["nePk"]
        identity = _orch_row_identity(row, ne_pk)
        if ne_pk not in appliances or appliances[ne_pk] == ne_pk:
            appliances[ne_pk] = identity
    for ne_pk, identity in appliances.items():
        try:
            deployment_payload = shim.request(
                "GET", f"{base}/deployment?nePk={ne_pk}",
                headers=headers, timeout=ORCH_TIMEOUT,
            )
            lan_claims.extend(
                _deployment_claims(deployment_payload, ne_pk, identity, failed)
            )
        except Exception:  # noqa: BLE001 - one unreadable appliance fails closed
            failed.append(f"deployment:{ne_pk}")

    if failed:
        # Keep the detail list unique/stable while preserving ordering.
        deduped: list[str] = []
        for item in failed:
            if item not in deduped:
                deduped.append(item)
        out["_degraded"] = deduped
    out["deployed_lans"] = _merge_orchestrator_claims(lan_claims)
    return out


def fetch_mist() -> dict[str, Any]:
    """GET the Mist org site list -> names + codes for collision feedback."""
    token = os.environ.get("MIST_TOKEN", "").strip()
    org = os.environ.get("MIST_ORG_ID", "").strip()
    if not token or not org:
        raise NotConfigured("MIST_TOKEN / MIST_ORG_ID not set")

    shim = HttpShim(dry_run=False)  # reuse the pipeline's HTTP client
    url = f"{MIST_BASE}/orgs/{org}/sites"
    payload = shim.request(
        "GET", url,
        headers={"Authorization": f"Token {token}", "Accept": "application/json"},
        timeout=MIST_TIMEOUT,
    )
    raw_sites = _as_list(payload)
    sites = _mist_sites(payload)
    if not sites:
        raise RuntimeError("mist: org site list came back empty/unreadable")
    return {
        "_degraded": ["malformed site rows"] if len(raw_sites) != len(sites) else None,
        "sites": sites,
        "names": [s["name"] for s in sites if s["name"]],
        "codes": [s["code"] for s in sites if s["code"]],
    }


def fetch_unifi() -> dict[str, Any]:
    """GET the UniFi network list -> ``[{name, vlan_id, ip_subnet}]``."""
    key = os.environ.get("UNIFI_API_KEY", "").strip()
    if not key:
        raise NotConfigured("UNIFI_API_KEY not set")
    host = os.environ.get("UNIFI_HOST", "").strip() or "192.168.254.1"

    # Live-verified 2026-12-05 against the lab controller: the classic
    # collection is rest/networkconf ({meta:{rc:ok}, data:[rows]}; the
    # v2/integration paths 404 or reject on this UniFi OS build).
    url = f"https://{host}/proxy/network/api/s/{UNIFI_SITE}/rest/networkconf"
    request = urllib.request.Request(  # noqa: S310 - host comes from env
        url, headers={"X-API-KEY": key, "Accept": "application/json"}
    )
    context = ssl._create_unverified_context()
    # WHY VERIFICATION IS OFF (lab-only, deliberate): the UniFi controller is
    # an RFC1918 device serving its factory self-signed certificate — there
    # is no CA to trust and no routable path an attacker could intercept
    # between this host and 192.168.254.1.  The credential rides in the
    # X-API-KEY header over that local link; do not copy this pattern for
    # any host off the lab LAN.  The unavoidable warning is suppressed here.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with urllib.request.urlopen(  # noqa: S310
            request, timeout=UNIFI_TIMEOUT, context=context
        ) as response:
            payload = json.loads(response.read().decode("utf-8"))
    networks = _networks(payload)
    if not networks:
        raise RuntimeError("unifi: network list came back empty/unreadable")
    meta = payload.get("meta") if isinstance(payload, dict) else None
    degraded = ["invalid response status"] if meta is not None and (
        not isinstance(meta, dict) or meta.get("rc") != "ok"
    ) else None
    return {"networks": networks, "_degraded": degraded}


DEFAULT_FETCHERS: dict[str, Callable[[], dict[str, Any]]] = {
    "orchestrator": fetch_orchestrator,
    "mist": fetch_mist,
    "unifi": fetch_unifi,
}


# ------------------------------------------------------------- the service
class OptionsService:
    """TTL-cached, last-good-falling-back accessor for every option source.

    ``fetchers`` and ``clock`` are injectable so tests can drive the cache
    with stubbed upstreams and a fake clock — no network in CI.
    """

    def __init__(
        self,
        fetchers: dict[str, Callable[[], dict[str, Any]]] | None = None,
        ttl: float = TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.fetchers = dict(DEFAULT_FETCHERS if fetchers is None else fetchers)
        self.ttl = float(ttl)
        self._clock = clock or time.monotonic
        # PR #21 review: per-source locks — one slow upstream refresh must
        # never block reads of the other sources or concurrent saves.
        self._locks = {name: threading.Lock() for name in SOURCES}
        self._state: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------- refresh
    def _refresh(self, source: str) -> dict[str, Any]:
        """Fetch *source* (caller holds the lock) and update its state."""
        state = self._state.setdefault(
            source,
            {"data": None, "status": "offline", "error": None,
             "updated_utc": None, "fetched_at": None, "detail": None},
        )
        fetcher = self.fetchers.get(source)
        if fetcher is None:
            state.update(status="offline", error="no source configured",
                         fetched_at=None)  # cheap: re-checked every call
            return state
        try:
            result = fetcher()
        except NotConfigured as exc:
            # No credentials: no I/O at all.  fetched_at stays None so a
            # later env change is picked up immediately.
            state.update(status="offline", error=_scrub(str(exc), _secret_values()),
                         fetched_at=None, detail=None)
            return state
        except Exception as exc:  # noqa: BLE001 - one dead source, not a 500
            now = self._clock()
            state.update(
                # last-good fallback: keep serving the previous payload
                status="cached" if state["data"] is not None else "offline",
                error=_scrub(f"{type(exc).__name__}: {exc}", _secret_values()),
                fetched_at=now,  # throttle retries to the TTL as well
                detail=None,
            )
            return state

        if not isinstance(result, dict):
            # PR #21 review: a malformed fetcher result degrades to
            # offline/cached like every other failure — never a 500.
            now = self._clock()
            state.update(
                status="cached" if state["data"] is not None else "offline",
                error=_scrub(
                    f"{type(result).__name__}: fetcher result is not an object",
                    _secret_values(),
                ),
                fetched_at=now,
                detail=None,
            )
            return state
        now = self._clock()
        data = {k: v for k, v in result.items() if not str(k).startswith("_")}
        state.update(
            data=data,
            status="live",
            error=None,
            detail=result.get("_degraded"),
            fetched_at=now,
            updated_utc=datetime.now(timezone.utc).isoformat(),
        )
        return state

    def _state_for(self, source: str, *, refresh: bool = False) -> dict[str, Any]:
        """Current state, refreshing first when the TTL has expired."""
        if source not in SOURCES:
            raise KeyError(f"unknown option source: {source!r}")
        with self._locks[source]:
            state = self._state.get(source)
            stale = (
                refresh
                or state is None
                or state["fetched_at"] is None
                or (self._clock() - state["fetched_at"]) >= self.ttl
            )
            if stale:
                state = self._refresh(source)
            else:
                assert state is not None  # narrowed by `stale` being False
            return dict(state)

    # ----------------------------------------------------------- accessors
    def options(self, source: str) -> dict[str, Any]:
        """Merged options for *source*: live values over static fallback."""
        state = self._state_for(source)
        merged = dict(STATIC_SOURCE_OPTIONS.get(source, {}))
        if isinstance(state.get("data"), dict):
            merged.update(state["data"])
        return merged

    def live_lists(self, states: dict[str, dict[str, Any]] | None = None) -> dict[str, list[Any]]:
        """Raw LIVE option lists only (no static merge) for validation.

        A key is present only when its source actually answered with a
        non-empty list, so ``app.validate.live_list`` can tell "authoritative
        list" apart from "source is down, use the static fallback".
        """
        out: dict[str, list[Any]] = {}
        if states is None:
            states = {source: self._state_for(source) for source in ("orchestrator", "mist")}
        orch = states["orchestrator"].get("data")
        if isinstance(orch, dict):
            for key in ("regions", "license_tiers", "ids_modes",
                        "template_groups", "wan_labels"):
                value = orch.get(key)
                if isinstance(value, list) and value:
                    out[key] = [str(v) for v in value]
        mist = states["mist"].get("data")
        if isinstance(mist, dict):
            for key in ("codes", "names"):
                values = mist.get(key)
                if isinstance(values, list) and values:
                    out[f"mist_{key}"] = [v for v in values if isinstance(v, str) and v.strip()]
        return out

    def status(self, source: str) -> dict[str, Any]:
        """``{source, status, updated_utc, error, detail}`` (no option data)."""
        state = self._state_for(source)
        return {
            "source": source,
            "status": state["status"],
            "updated_utc": state["updated_utc"],
            "error": state["error"],
            "detail": state["detail"],
        }

    def source_payload(self, source: str) -> dict[str, Any]:
        """``GET /api/options/{source}`` body."""
        payload = self.status(source)
        payload["options"] = self.options(source)
        return payload

    # ---------------------------------------------------- occupied union
    def _source_states(self, *, refresh: bool) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        states: dict[str, dict[str, Any]] = {}
        statuses: dict[str, dict[str, Any]] = {}
        for source in SOURCES:
            try:
                state = self._state_for(source, refresh=refresh)
            except Exception as exc:  # noqa: BLE001 - fail closed, never 500
                state = {
                    "data": None, "status": "offline",
                    "error": f"{type(exc).__name__}: {exc}",
                    "updated_utc": None, "fetched_at": None, "detail": None,
                }
            states[source] = state
            statuses[source] = {
                "source": source,
                "status": state.get("status"),
                "updated_utc": state.get("updated_utc"),
                "error": state.get("error"),
                "detail": state.get("detail"),
            }
        return states, statuses

    def availability(
        self,
        data_dir: Path | str,
        exclude_codes: set[str] | frozenset[str] = frozenset(),
        limit: int = 24,
        *, refresh: bool = False,
    ) -> dict[str, Any]:
        """One shared fail-closed availability evaluator.

        Collects every claim source (reserved, UniFi, deployed Orchestrator
        LANs, saved manifests) and reports ``complete`` only when every
        required source is fresh/live with no degraded detail and there are
        no unresolved claims.  A non-occupied candidate is FREE only when
        ``complete`` is true; otherwise ``next_free`` is empty and callers
        must report UNKNOWN.
        """
        data_root = Path(data_dir)
        excluded = {str(code).upper() for code in (exclude_codes or ())}
        reasons: list[str] = []
        unresolved: list[dict[str, Any]] = []
        states, statuses = self._source_states(refresh=refresh)
        # Reservations may change during a slow forced deployment refresh.
        entries, seed_codes, saved = disk_evidence(data_root, excluded, diagnostics=reasons)

        for source in SOURCES:
            state = states.get(source) or {}
            status = state.get("status")
            detail = state.get("detail")
            if status != "live":
                extra = state.get("error")
                reason = f"{source} source is {status or 'offline'} (not live)"
                if extra:
                    reason += f": {extra}"
                reasons.append(reason)
            elif self.ttl > 0 and self._clock() - state["fetched_at"] >= self.ttl:
                reasons.append(f"{source} source is stale")
            elif detail:
                if isinstance(detail, (list, tuple, set)):
                    detail_text = ", ".join(str(item) for item in detail)
                else:
                    detail_text = str(detail)
                reasons.append(f"{source} source is degraded ({detail_text})")

        required_lists = {
            "mist": ("sites", "names", "codes"),
            "unifi": ("networks",),
            "orchestrator": ("deployed_lans",),
        }
        for source, keys in required_lists.items():
            data = states[source].get("data") or {}
            if states[source]["status"] != "live":
                continue
            for key in keys:
                rows = data.get(key)
                row_type = str if key in ("names", "codes") else dict
                if not isinstance(rows, list) or any(
                    not isinstance(row, row_type) for row in rows
                ):
                    reasons.append(f"{source} source has a malformed {key} list")

        def add_claim(entry: dict[str, Any], raw_cidr: Any) -> None:
            cidr, invalid = _normalize_claim_cidr(raw_cidr)
            if cidr is None or invalid:
                reason = (
                    f"unresolved claim: {entry['source']} {entry['label']!r} "
                    + (f"has invalid LAN CIDR {cidr!r}" if invalid else "has no LAN CIDR")
                )
                reasons.append(reason)
                unresolved.append(dict(entry, cidr=cidr, reason=reason))
                if entry["source"] == "unifi" and entry.get("vlan") is not None:
                    entries.append(dict(entry, cidr="", unresolved=True))
                return
            entries.append(dict(entry, cidr=cidr))

        for source, key in (("unifi", "networks"), ("orchestrator", "deployed_lans")):
            data = states[source].get("data") or {}
            rows = data.get(key)
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                if source == "orchestrator":
                    entry = dict(row, source=source, label=str(row.get("label") or "LAN"))
                    add_claim(entry, row.get("cidr"))
                    continue
                label = str(row.get("name") or "").strip()
                raw_cidr = row.get("ip_subnet") or row.get("subnet")
                vlan = row.get("vlan_id")
                if vlan is None:
                    vlan = row.get("vlan")
                entry = {"source": source, "label": label}
                if vlan not in (None, ""):
                    try:
                        entry["vlan"] = int(vlan)
                    except (TypeError, ValueError, OverflowError):
                        reasons.append(f"UniFi network {label!r} has an invalid VLAN")
                add_claim(entry, raw_cidr)

        for row in saved:
            entry = {key: value for key, value in row.items() if key != "invalid"}
            add_claim(dict(entry, source="saved", label=row["code"]), row["cidr"])

        complete = not reasons and not unresolved
        next_free = free_subnets(entries, limit=limit) if complete else []
        return {
            "occupied": entries,
            "seed_codes": seed_codes,
            "saved": saved,
            "complete": complete,
            "unknown": not complete,
            "reasons": reasons,
            "unresolved": unresolved,
            "sources": statuses,
            "live_lists": self.live_lists(states),
            "options": {
                source: {**STATIC_SOURCE_OPTIONS.get(source, {}),
                         **(state.get("data") or {})}
                for source, state in states.items()
            },
            "next_free": next_free,
        }

    def occupied(
        self,
        data_dir: Path | str,
        exclude_codes: set[str] | frozenset[str] = frozenset(),
    ) -> list[dict[str, Any]]:
        """Occupied entries from the shared availability evaluator."""
        return self.availability(data_dir, exclude_codes=exclude_codes)["occupied"]

    def snapshot(self, data_dir: Path | str, *, exclude_codes: set[str] | frozenset[str] = frozenset()) -> dict[str, Any]:
        """``GET /api/options`` body: statuses, options, occupied, next-free."""
        availability = self.availability(data_dir, exclude_codes=exclude_codes)
        return {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "ttl_seconds": self.ttl,
            "sources": availability["sources"],
            "options": availability["options"],
            "static": STATIC_OPTIONS,
            "occupied": availability["occupied"],
            "next_free": availability["next_free"],
            "availability": {
                "complete": availability["complete"],
                "reasons": availability["reasons"],
                "unresolved": availability["unresolved"],
            },
        }


# ------------------------------------------------- occupied-set arithmetic
def _parse(entries: list[dict[str, Any]]) -> list[tuple[ipaddress.IPv4Network, dict[str, Any]]]:
    out: list[tuple[ipaddress.IPv4Network, dict[str, Any]]] = []
    for entry in entries:
        try:
            net = ipaddress.ip_network(str(entry.get("cidr")), strict=False)
        except (ValueError, TypeError):
            continue
        if isinstance(net, ipaddress.IPv4Network):
            out.append((net, entry))
    return out


def free_subnets(
    occupied: list[dict[str, Any]], limit: int = 24,
    supernet: Any = SUPERNET,
) -> list[str]:
    """First *limit* free /24s in the LAN supernet, scanning TOP-DOWN.

    Issue #24: bottom-up scanning clustered every suggestion in the low
    octets and never reached the lab's allocation region near 254.  The
    lab allocates site LANs from the top of the range (248–253), so the
    picker scans from 192.168.255.0/24 downward — free space shows up
    where sites actually get built."""
    taken = [net for net, _ in _parse(occupied)]
    candidates = sorted(
        (c for c in supernet.subnets(new_prefix=24)
         if not any(c.overlaps(other) for other in taken)),
        reverse=True,
    )
    return [str(c) for c in candidates[:limit]]


#: Process-wide service (``app.main.OPTIONS``).  Tests swap this object for
#: one built from stub fetchers — no network ever reaches CI.
SERVICE = OptionsService()
