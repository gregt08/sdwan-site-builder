"""Nominatim (OpenStreetMap) forward geocoding for SD-WAN Site Builder.

Issue #5: resolve a site address to lat/lng before Orchestrator approval.
No credentials are involved — Nominatim is a free, unauthenticated OSM
service — and results are cached per normalized address in
``$DATA_DIR/geocache.json`` so repeated lookups never hit the network.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from urllib.request import Request, urlopen

NOMINATIM_URL = "https://nominatim.openstreetmap.org/search"
#: Nominatim's usage policy requires an identifying User-Agent.
USER_AGENT = "sdwan-site-builder/1.1 (lab tool)"
TIMEOUT_S = 5
PROVENANCE = "Nominatim street-level centroid - confirm if precision matters"

#: How precise the match is, judged from Nominatim's own ``addresstype``.
#: A site address must be STREET level or better: a city/town centroid
#: ("Elmer, NJ") geocodes happily but places the appliance at the middle
#: of the town, which is exactly what TST1 was approved with on
#: 2026-12-13.  ``exact`` fields win over the type when Nominatim
#: supplies them.
_ADDRESS_PRECISION: dict[str, str] = {
    "house_number": "street", "building": "street", "road": "street",
    "residential": "street", "neighbourhood": "suburb",
    "suburb": "suburb", "quarter": "suburb",
    "city": "city", "town": "city", "village": "city",
    "hamlet": "city", "municipality": "city", "county": "region",
    "state": "region", "country": "country", "postcode": "postcode",
}

#: Monotonic timestamp of the last outbound fetch (see _fetch: <= 1 req/s).
_LAST_FETCH_MONO = 0.0


def data_dir() -> Path:
    """JSON storage root: ``/data`` in Docker, ``$DATA_DIR`` elsewhere."""
    return Path(os.environ.get("DATA_DIR", "/data"))


def _cache_path() -> Path:
    return data_dir() / "geocache.json"


def normalize(address: str) -> str:
    """Cache key: whitespace collapsed, case-folded."""
    return " ".join(str(address or "").split()).lower()


def _read_cache() -> dict[str, Any]:
    """Tolerant read: missing/corrupt/non-object cache is just a miss."""
    try:
        raw = json.loads(_cache_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):  # incl. JSONDecodeError, UnicodeDecodeError
        return {}
    return raw if isinstance(raw, dict) else {}


def _write_cache(cache: dict[str, Any]) -> None:
    """Tolerant write: a cache problem must never fail the request."""
    try:
        path = _cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache, indent=2, sort_keys=True) + "\n",
                       encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _fetch(address: str) -> dict[str, Any] | None:
    """One HTTP GET against Nominatim; None means 'no result'.

    Rate-limited to one outbound request per second (Nominatim usage
    policy); concurrent callers sleep the remainder — bounded by the
    caller's semaphore, so at most two threads ever wait here.
    """
    global _LAST_FETCH_MONO
    wait = 1.0 - (time.monotonic() - _LAST_FETCH_MONO)
    if wait > 0:
        time.sleep(wait)
    _LAST_FETCH_MONO = time.monotonic()
    query = urlencode({"q": address, "format": "json", "limit": 1})
    request = Request(
        f"{NOMINATIM_URL}?{query}", headers={"User-Agent": USER_AGENT}
    )
    with urlopen(request, timeout=TIMEOUT_S) as response:  # noqa: S310 - fixed host
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, list) or not payload:
        return None
    first = payload[0]
    if not isinstance(first, dict):
        return None
    try:
        lat = float(first["lat"])
        lng = float(first["lon"])
    except (KeyError, TypeError, ValueError):
        return None
    address_type = str(first.get("addresstype")
                       or first.get("type") or "").strip().lower()
    precision = _ADDRESS_PRECISION.get(address_type, "unknown")
    if str(first.get("class") or "") == "building":
        precision = "street"
    return {
        "lat": lat,
        "lng": lng,
        "display_name": str(first.get("display_name") or ""),
        "provenance": PROVENANCE,
        "precision": precision,
        "addresstype": address_type,
    }


def geocode(address: str, *, cache_result: bool = True) -> dict[str, Any] | None:
    """Geocode an address via Nominatim.

    Returns ``{lat, lng, display_name, provenance}`` on success and ``None``
    when the service has no result.  Cached by normalized address; network
    errors propagate to the caller (the API layer turns them into a clean
    404 with a detail, never a stack trace).
    """
    key = normalize(address)
    if not key:
        return None
    cached = _read_cache().get(key)
    if isinstance(cached, dict) and {"lat", "lng"} <= set(cached):
        try:
            return {
                "lat": float(cached["lat"]),
                "lng": float(cached["lng"]),
                "display_name": str(cached.get("display_name") or ""),
                "provenance": str(cached.get("provenance") or PROVENANCE),
                "precision": str(cached.get("precision") or "unknown"),
                "addresstype": str(cached.get("addresstype") or ""),
            }
        except (TypeError, ValueError, OverflowError):
            # Type-corrupt entry ("lat": "not-a-number") — treat as a miss,
            # re-fetch, and let the write below repair the cache entry.
            pass
    result = _fetch(address)
    if result is None:
        return None
    if cache_result:
        cache = _read_cache()
        cache[key] = result
        _write_cache(cache)
    return result
