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
from typing import Any, Callable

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
from .validate import SUPERNET, load_saved_index, reserved_entries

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
    """UniFi rows -> ``[{name, vlan_id, ip_subnet}]``; bad subnets dropped.

    Subnet-less rows (vlan-only networks like LAB-YOD1) are KEPT — they
    own a VLAN id even without an IP range, and the save gate checks
    VLAN collisions against them."""
    out: list[dict[str, Any]] = []
    for row in _as_list(payload):
        if not isinstance(row, dict):
            continue
        subnet = str(row.get("ip_subnet") or row.get("subnet") or "").strip()
        if subnet:
            try:
                parsed = ipaddress.ip_network(subnet, strict=False)
            except ValueError:
                continue  # a foreign row must never poison the occupied union
            if parsed.version != 4:
                continue  # downstream conflict math is IPv4-only
        vlan = row.get("vlan")
        if not subnet and vlan in (None, ""):
            continue  # nothing owned (e.g. WAN uplink rows)
        out.append({
            "name": str(row.get("name") or "").strip(),
            "vlan_id": vlan,
            "ip_subnet": subnet or None,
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
    if not out:
        raise RuntimeError("orchestrator: every option endpoint failed")
    if failed:
        out["_degraded"] = failed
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
    sites = _mist_sites(payload)
    if not sites:
        raise RuntimeError("mist: org site list came back empty/unreadable")
    return {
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
    return {"networks": networks}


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

    def _state_for(self, source: str) -> dict[str, Any]:
        """Current state, refreshing first when the TTL has expired."""
        if source not in SOURCES:
            raise KeyError(f"unknown option source: {source!r}")
        with self._locks[source]:
            state = self._state.get(source)
            stale = (
                state is None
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

    def live_lists(self) -> dict[str, list[Any]]:
        """Raw LIVE option lists only (no static merge) for validation.

        A key is present only when its source actually answered with a
        non-empty list, so ``app.validate.live_list`` can tell "authoritative
        list" apart from "source is down, use the static fallback".
        """
        out: dict[str, list[Any]] = {}
        orch = self._state_for("orchestrator").get("data")
        if isinstance(orch, dict):
            for key in ("regions", "license_tiers", "ids_modes",
                        "template_groups", "wan_labels"):
                value = orch.get(key)
                if isinstance(value, list) and value:
                    out[key] = [str(v) for v in value]
        mist = self._state_for("mist").get("data")
        if isinstance(mist, dict):
            codes = [str(c) for c in mist.get("codes", []) if str(c).strip()]
            names = [str(n) for n in mist.get("names", []) if str(n).strip()]
            if codes:
                out["mist_codes"] = codes
            if names:
                out["mist_names"] = names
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
    def occupied(self, data_dir: Path | str) -> list[dict[str, Any]]:
        """Occupied subnets = reserved ranges + UniFi networks + saved sites.

        Each entry is ``{cidr, source, label}`` where source is one of
        ``reserved`` / ``unifi`` / ``saved`` — the same key the conflict
        messages and the validate endpoint name.
        """
        entries: list[dict[str, Any]] = [dict(e) for e in reserved_entries(Path(data_dir))]
        try:
            networks = self.options("unifi").get("networks") or []
        except Exception:  # noqa: BLE001 - a broken source never breaks a save
            networks = []
        for net in networks:
            if not isinstance(net, dict):
                continue
            if not (net.get("ip_subnet") or net.get("vlan_id") is not None):
                continue  # nothing owned
            entry: dict[str, Any] = {
                "cidr": str(net.get("ip_subnet") or ""),
                "source": "unifi",
                "label": str(net.get("name") or ""),
            }
            # PR #21 review: VLAN collisions matter as much as subnet
            # overlaps — carry the UniFi vlan id for the save gate.
            if net.get("vlan_id") is not None:
                try:
                    entry["vlan"] = int(net["vlan_id"])
                except (TypeError, ValueError):
                    pass
            entries.append(entry)
        for row in load_saved_index(Path(data_dir)):
            if row.get("cidr"):
                entries.append({
                    "cidr": str(row["cidr"]),
                    "source": "saved",
                    "label": str(row.get("code") or ""),
                })
        return entries

    def snapshot(self, data_dir: Path | str) -> dict[str, Any]:
        """``GET /api/options`` body: statuses, options, occupied, next-free."""
        sources = {name: self.status(name) for name in SOURCES}
        options = {name: self.options(name) for name in SOURCES}
        occupied = self.occupied(data_dir)
        return {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "ttl_seconds": self.ttl,
            "sources": sources,
            "options": options,
            "static": STATIC_OPTIONS,
            "occupied": occupied,
            "next_free": free_subnets(occupied),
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


def find_conflicts(
    net: ipaddress.IPv4Network, occupied: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Every occupied entry overlapping *net*, each naming its owning source."""
    return [
        {"source": entry.get("source") or "reserved", "cidr": str(other),
         "label": str(entry.get("label") or "")}
        for other, entry in _parse(occupied)
        if net.overlaps(other)
    ]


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
