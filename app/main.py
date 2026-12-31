"""SD-WAN Site Builder — FastAPI app (spec capture + manifest generation).

No credentials are stored anywhere in this service.  Persisted state is JSON
manifests under ``$DATA_DIR`` (``/data`` in the container, ``./data`` locally).
"""
from __future__ import annotations

import json
import os
import threading
import time
import zipfile
from contextlib import ExitStack, asynccontextmanager
from io import BytesIO
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from . import builds, geocode, geocode
from . import decommission, r9a_holds, storage
from . import instances as site_instances
from .options import SERVICE, SOURCES, OptionsService, find_conflicts, free_subnets
from .schemas import (
    DEPLOYMENT_TYPES, SiteInput, SiteSubmission, build_manifest, summarize,
)
from . import validate as validate_mod
from .validate import (
    CODE_RE,
    conflict_message,
    load_seed,
    parse_lan,
    validate_submission,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 2 * 1024 * 1024  # reject requests over 2 MB

#: Live option service (issues #16-#18).  Tests swap this module global for
#: a service built from stub fetchers — the real adapters never run in CI.
OPTIONS: OptionsService = SERVICE

# Injectable service seam.  Production construction is lazy so importing the
# app (including every unit test) never opens a live EVE/API connection.
DECOMMISSION_SERVICE: decommission.DecommissionService | None = None
_DECOMMISSION_DATA_ROOT: Path | None = None


def _decommission_service() -> decommission.DecommissionService:
    global DECOMMISSION_SERVICE, _DECOMMISSION_DATA_ROOT
    root = data_dir()
    if DECOMMISSION_SERVICE is None or _DECOMMISSION_DATA_ROOT != root:
        DECOMMISSION_SERVICE = decommission.DecommissionService(
            root, decommission.live_adapters(root))
        _DECOMMISSION_DATA_ROOT = root
    return DECOMMISSION_SERVICE


def data_dir() -> Path:
    """JSON storage root: ``/data`` in Docker, ``$DATA_DIR`` elsewhere."""
    return Path(os.environ.get("DATA_DIR", "/data"))


def sites_dir() -> Path:
    path = data_dir() / "sites"
    path.mkdir(parents=True, exist_ok=True)
    return path


#: Run ids were a test-run concept; test runs themselves were removed in
#: issue #33 chunk 10 (no consumer ever read the dispatch queue — see
#: docs/build-api.md), so no run-id helper remains.


def _manifest_path(code: str) -> Path | None:
    """Resolve ``<code>.json`` safely (rejects traversal / bad codes)."""
    if not CODE_RE.fullmatch(code or ""):
        return None
    return sites_dir() / f"{code}.json"


def _read_manifest(path: Path) -> dict[str, Any] | None:
    """Read a stored manifest, tolerating corrupt/foreign files.

    Returns None for anything unreadable or not a JSON object — one bad
    file in the data dir must never take down listing or validation.
    """
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):  # incl. JSONDecodeError, UnicodeDecodeError
        return None
    return manifest if isinstance(manifest, dict) else None


@asynccontextmanager
async def lifespan(_: FastAPI):
    data_dir().mkdir(parents=True, exist_ok=True)
    sites_dir()
    # A build cannot survive a process restart: rewrite any persisted
    # record still marked running (its thread died with the old process).
    builds.fail_interrupted_runs()
    yield


app = FastAPI(
    title="SD-WAN Site Builder",
    version="1.0.0",
    description="Spec-capture and build-manifest generation for EVE-NG/EdgeConnect site builds.",
    lifespan=lifespan,
)


@app.middleware("http")
async def harden(request: Any, call_next: Any) -> Any:
    """Cheap defence-in-depth: reject oversized bodies, set a strict CSP."""
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > MAX_BODY_BYTES:
        return JSONResponse(status_code=413, content={"detail": "request body too large"})
    response = await call_next(request)
    # Inline script/style are part of the single-file frontend, so allow them
    # explicitly rather than breaking the page with a bare default-src.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'"
    )
    return response


# ------------------------------------------------------------------ pages/API
@app.get("/")
def index() -> FileResponse:
    # [Greg 2026-12-09] a stale tab survived a deploy and kept serving the
    # old banner; the form is a single unversioned HTML doc, so it must
    # revalidate on every load — never heuristic browser caching.
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html",
                        headers={"Cache-Control": "no-cache"})


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/seed")
def api_seed() -> dict[str, Any]:
    """Known reserved subnets + taken site codes (hardcoded seed, file-extendable)."""
    return load_seed(data_dir())


# ------------------------------------------------------- live options (#17)
@app.get("/api/options")
def api_options() -> dict[str, Any]:
    """All three sources + per-source status, occupied union, free /24s.

    Never raises: a dead or unconfigured upstream just shows up as
    ``offline``/``cached`` with the static fallback lists, so the page (which
    fetches this after render) always gets a usable answer.
    """
    try:
        return OPTIONS.snapshot(data_dir())
    except Exception:  # noqa: BLE001 - options must never 500 the form
        return {
            "generated_utc": None,
            "ttl_seconds": OPTIONS.ttl,
            "sources": {name: {"source": name, "status": "offline",
                               "updated_utc": None,
                               "error": "options unavailable", "detail": None}
                        for name in SOURCES},
            "options": {name: {} for name in SOURCES},
            "static": {},
            "lan_complete": False,
            "identity_complete": False,
            "occupied": [],
            "next_free": [],
        }


@app.get("/api/options/{source}")
def api_option_source(source: str) -> Any:
    """One source: ``{source, status, updated_utc, error, options}``."""
    if source not in SOURCES:
        raise HTTPException(status_code=404, detail=f"unknown option source '{source}'")
    try:
        return OPTIONS.source_payload(source)
    except KeyError as exc:  # defensive: source list and SOURCES stay in step
        raise HTTPException(status_code=404, detail=str(exc)) from None


# ------------------------------------------------- live LAN validation (#18)
@app.get("/api/validate/lan")
def api_validate_lan(cidr: str = "", exclude: str = "") -> Any:
    """Real-time occupied/reserved check for one candidate LAN subnet.

    Returns ``{cidr, valid, conflicts, messages, occupied, next_free}``.
    A malformed/out-of-range cidr is a 422 (FastAPI's own shape) so the
    picker can never send anything the manifest gate would reject later.

    ``exclude`` (issue #35) names one saved site to drop from the occupied
    union. The edit card passes its own code to exclude the saved LAN
    and verified appliance deployments for that site.
    """
    net, err = parse_lan(cidr)
    if err:
        raise HTTPException(status_code=422, detail=err)
    assert net is not None
    evidence = OPTIONS.lan_evidence(data_dir())
    occupied = evidence["occupied"]
    complete = evidence["lan_complete"]
    if CODE_RE.fullmatch(exclude or ""):
        occupied = [
            entry for entry in occupied
            if not (entry.get("source") == "orchestrator" and entry.get("owner_code") == exclude)
            if not (entry.get("source") == "saved"
                    and str(entry.get("label") or "") == exclude)
        ]
    conflicts = find_conflicts(net, occupied)
    verdict = "OCCUPIED" if conflicts else "FREE" if complete else "UNKNOWN"
    messages = [conflict_message(c, str(net)) for c in conflicts]
    if verdict == "UNKNOWN":
        messages.append(LAN_UNKNOWN)
    return {
        "cidr": str(net),
        "valid": verdict == "FREE",
        "verdict": verdict,
        "lan_complete": complete,
        "conflicts": conflicts,
        # ready-made messages, same wording the save gate uses
        "messages": messages,
        "occupied": occupied,
        "next_free": free_subnets(occupied) if complete else [],
    }


@app.post("/api/validate")
def api_validate(submission: SiteSubmission, exclude: str = "") -> dict[str, Any]:
    """Server-side validation -> {valid, errors, warnings} (per-site, per-field).

    Dropdowns have static fallbacks. Inventory checks require fresh evidence.

    ``exclude`` (issue #35) names one saved site to leave out of the
    saved-site union — the edit card passes its own code so the Validate
    button does not report the site as conflicting with itself.
    """
    exclude_codes = {exclude} if CODE_RE.fullmatch(exclude or "") else set()
    errors, warnings, _ = _validate_sites(submission.sites, exclude_codes)
    return {"valid": not errors, "errors": errors, "warnings": warnings}


LAN_UNKNOWN = "LAN availability UNKNOWN because inventory is incomplete"


def _validate_sites(sites: list[SiteInput], exclude_codes: set[str] | None = None):
    """One inventory snapshot for validate, create and edit, before any writes."""
    root = data_dir()
    evidence = OPTIONS.snapshot(root, validation=True)
    errors, warnings = validate_submission(
        sites, root, options=evidence["options"], occupied=evidence["occupied"],
        code_claims=evidence.get("code_claims"),
        exclude_codes=exclude_codes or set(),
    )
    for index, site in enumerate(sites):
        if not evidence["lan_complete"]:
            field = "interfaces" if site.interfaces is not None else "lan_cidr"
            errors.setdefault(str(index), {}).setdefault(field, []).append(LAN_UNKNOWN)
        if not evidence["identity_complete"]:
            errors.setdefault(str(index), {}).setdefault("code", []).append(
                "Cannot verify site identity because Mist inventory is incomplete"
            )
        if evidence.get("code_inventory_complete") is not True:
            errors.setdefault(str(index), {}).setdefault("code", []).append(
                "Cannot verify site code availability because Orchestrator inventory is incomplete"
            )
    return errors, warnings, evidence["verified"]


class GeocodeRequest(BaseModel):
    """Body for ``POST /api/geocode``: ``{"address": "..."}``."""

    #: 300 caps the urlencoded outbound request (Nominatim rejects absurd
    #: queries anyway) and keeps oversized bodies from being echoed in 404s.
    address: str = Field(default="", max_length=300)


#: Outbound geocoding is bounded: at most two concurrent fetches, everything
#: else fails fast instead of pinning the shared anyio threadpool (the whole
#: service runs sync handlers, so the pool IS the service).
_GEOCODE_SLOTS = threading.Semaphore(2)


@app.post("/api/geocode")
def api_geocode(payload: GeocodeRequest) -> Any:
    """Forward-geocode an address (Nominatim) -> {lat, lng, display_name, provenance}.

    Every failure is a 404 with a human-readable detail — network errors,
    empty addresses and no-result lookups never surface a stack trace.
    """
    address = (payload.address or "").strip()
    if not address:
        raise HTTPException(status_code=404, detail="address is required")
    if not _GEOCODE_SLOTS.acquire(blocking=False):
        # Fail fast rather than queue: keeps geocode load off the worker pool.
        raise HTTPException(
            status_code=503, detail="geocoder busy — try again shortly"
        )
    try:
        try:
            result = geocode.geocode(address)  # tests monkeypatch app.geocode.geocode
        except Exception:  # noqa: BLE001 - any transport/parse error -> clean 404
            raise HTTPException(
                status_code=404,
                detail="geocoding failed — check the address or try again later",
            ) from None
    finally:
        _GEOCODE_SLOTS.release()
    if result is None:
        raise HTTPException(
            status_code=404, detail=f"no geocode result for '{address}'"
        )
    return result


def _resolve_site_locations(
    sites: list[Any], errors: dict[str, dict[str, list[str]]]
) -> None:
    """Geocode every site that arrived without coordinates.

    [Greg 2026-12-13] a site is only buildable with a RESOLVED location —
    the orchestrator places the appliance from it.  An address that does
    not geocode is a save-time error, never a 0,0 appliance discovered
    during a build (TST1).  Both the create and the edit path run this.
    """
    for index, site in enumerate(sites):
        if site.lat is not None and site.lng is not None:
            continue
        query = validate_mod.address_query(site)
        try:
            resolved = geocode.geocode(query)
        except Exception:  # noqa: BLE001 - surfaced as a save error below
            resolved = None
        if resolved is None:
            errors[str(index)] = {
                "address": [
                    f"'{query}' does not geocode — supply a full street "
                    f"address (the orchestrator places the appliance from "
                    f"it)"
                ]
            }
            continue
        precision = str(resolved.get("precision") or "")
        if precision in ("city", "region", "country", "postcode"):
            # "Elmer, NJ" geocodes to the middle of town — a valid query,
            # not a valid SITE address.
            errors[str(index)] = {
                "address": [
                    f"'{query}' resolves only to a {precision} centroid — "
                    f"supply a street address with a number so the "
                    f"appliance is placed correctly"
                ]
            }
            continue
        site.lat = float(resolved["lat"])
        site.lng = float(resolved["lng"])


@app.exception_handler(storage.SiteConflict)
async def site_conflict(request: Request, exc: storage.SiteConflict) -> JSONResponse:
    return JSONResponse(status_code=409, content={"detail": str(exc)})


@app.post("/api/sites")
def api_save(submission: SiteSubmission) -> Any:
    """Validate the batch, then persist each site to $DATA_DIR/sites/<code>.json.

    The gate includes the live occupied union (issue #18): a LAN overlapping
    a UniFi network, a saved site or a reserved range is rejected here with
    the owning source named — the client-side picker check is convenience
    only, this is the enforcement point.
    """
    errors, warnings, _ = _validate_sites(submission.sites)
    if errors:
        return JSONResponse(
            status_code=400,
            content={"valid": False, "errors": errors, "warnings": warnings},
        )
    _resolve_site_locations(submission.sites, errors)
    if errors:
        return JSONResponse(
            status_code=400,
            content={"valid": False, "errors": errors, "warnings": warnings},
        )
    saved: list[dict[str, Any]] = []
    with ExitStack() as locks:
        # Check every reservation before writing the first site in a batch.
        for code in sorted({site.code for site in submission.sites}):
            locks.enter_context(storage.guard(data_dir(), code))
        for index, site in enumerate(submission.sites):
            path = _manifest_path(site.code)
            if path is None:
                raise HTTPException(status_code=400, detail=f"invalid site code '{site.code}'")
            existed = path.is_file()
            manifest = build_manifest(site)
            if existed:
                # A re-save over an existing record is an update, not recreation.
                site_instances.ensure_instance(
                    data_dir(), site.code,
                    existing_manifest=_read_manifest(path))
            else:
                # No saved record means a genuine creation (or recreation after
                # delete): bind a fresh immutable site-instance identity.
                site_instances.create_instance(
                    data_dir(), site.code, created_utc=manifest.get("generated_utc"))
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            tmp.replace(path)  # atomic-ish: readers never see a half-written file
            saved.append({"index": index, "code": site.code, "status": "saved"})
    return {"valid": True, "saved": saved, "warnings": warnings}


@app.put("/api/sites/{code}")
def api_update_site(code: str, submission: SiteSubmission) -> Any:
    """Replace one saved site in place (issue #35) — edit without re-entering.

    Body is the same ``{"sites": [...]}`` shape as POST but must carry
    EXACTLY ONE site whose ``code`` matches the URL (the code is the
    manifest's filename key, so v1 edits cannot rename — delete and
    re-create instead).  Validation runs the full save gate with the site
    being edited EXCLUDED from the saved-site union (and from the Mist code
    collision set), so keeping its own LAN/VLAN/code is not reported as a
    self-conflict; every other saved site, reserved range and live
    UniFi/Orchestrator network still is.  On success the manifest is
    rewritten atomically at the same path (same tmp+replace dance as the
    save endpoint, so readers never see a half-written file).
    """
    path = _manifest_path(code)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail=f"site '{code}' not found")
    with storage.guard(data_dir(), code):
        prior = storage.Snapshot.read(path, code)
    if len(submission.sites) != 1:
        raise HTTPException(
            status_code=400, detail="an edit updates exactly one site at a time"
        )
    site = submission.sites[0]
    if site.code != code:
        raise HTTPException(
            status_code=400,
            detail=(
                f"site code cannot be changed when editing "
                f"('{site.code}' does not match '{code}')"
            ),
        )
    errors, warnings, verified = _validate_sites([site], {code})
    if not errors:
        _resolve_site_locations([site], errors)
    if errors:
        return JSONResponse(
            status_code=400,
            content={"valid": False, "errors": errors, "warnings": warnings},
        )
    with storage.guard(data_dir(), code):
        prior.validate()
        # Preserve the immutable site-instance identity across edits (seeding one
        # from the existing manifest for a legacy record with no sidecar).
        site_instances.ensure_instance(
            data_dir(), code, existing_manifest=_read_manifest(path))
        if code in verified:
            site_instances.remember_devices(data_dir(), code, *verified[code])
        manifest = build_manifest(site)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)  # atomic-ish: readers never see a half-written file
    return {"valid": True, "updated": code, "warnings": warnings}


@app.get("/api/sites")
def api_list_sites() -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for path in sorted(sites_dir().glob("*.json")):
        manifest = _read_manifest(path)
        if manifest is None:
            continue
        row = summarize(manifest)
        code = str(row.get("code") or "")
        row["decommission_protection"] = (
            _decommission_service().protection_rules(code, manifest))
        row["status"] = ("decommissioned" if site_instances.is_decommissioned(data_dir(), code)
                         else "saved")
        job = _decommission_service().site_job(code)
        row["decommission_job"] = ({key: job.get(key) for key in
                                    ("job_id", "status", "active", "current_stage", "updated_at")}
                                   if job else None)
        rows.append(row)
    rows.sort(key=lambda r: str(r.get("code") or ""))
    return {"sites": rows}


@app.get("/api/sites/{code}/manifest")
def api_site_manifest(code: str) -> Any:
    path = _manifest_path(code)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail=f"site '{code}' not found")
    manifest = _read_manifest(path)
    if manifest is None:
        raise HTTPException(status_code=500, detail="stored manifest is unreadable")
    response = JSONResponse(content=manifest)
    return response


@app.delete("/api/sites/{code}")
def api_delete_site(code: str) -> dict[str, Any]:
    path = _manifest_path(code)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail=f"site '{code}' not found")
    root = data_dir()
    with storage.guard(root, code), storage.guard(root, code, lifecycle=True):
        if not path.is_file():
            raise HTTPException(status_code=404, detail=f"site '{code}' not found")
        manifest = _read_manifest(path)
        if manifest is None:
            raise HTTPException(status_code=500, detail="stored manifest is unreadable")
        service = _decommission_service()
        if service.protection_rules(code, manifest):
            raise HTTPException(
                status_code=409,
                detail="Protected site cannot be deleted directly; use the decommission workflow")
        if manifest.get("decommission_ownership") or builds.direct_delete_ownership_reasons(code):
            raise HTTPException(
                status_code=409,
                detail="Site has deployment ownership evidence; use the resumable decommission workflow")
        path.unlink()
        site_instances.remove_instance(root, code)
    return {"deleted": code, "status": "removed"}


# ------------------------------------------------------ safe decommissioning
class DecommissionRequest(BaseModel):
    """Explicit typed confirmation for a previously previewed site."""

    confirm_code: str = Field(min_length=1, max_length=16)


def _actor(request: Request) -> str:
    """Best available audit identity without inventing authentication."""
    header = (request.headers.get("x-authenticated-user") or
              request.headers.get("x-forwarded-user") or "").strip()
    if header:
        return header[:200]
    return request.client.host if request.client else "unknown"


@app.get("/api/sites/{code}/decommission/preview")
def api_decommission_preview(code: str, request: Request) -> Any:
    """Read-only dependency/ownership preview; no plane is mutated."""
    if not CODE_RE.fullmatch(code or ""):
        raise HTTPException(status_code=404, detail=f"site '{code}' not found")
    try:
        return _decommission_service().preview(code, actor=_actor(request))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except Exception as exc:  # config/upstream read failure is never absence
        raise HTTPException(status_code=503,
                            detail=builds.scrub(str(exc))) from None


@app.post("/api/sites/{code}/decommission", status_code=202)
def api_decommission_start(code: str, payload: DecommissionRequest,
                           request: Request) -> Any:
    """Start or resume the EVE→Mist→Orchestrator→record teardown."""
    if not CODE_RE.fullmatch(code or ""):
        raise HTTPException(status_code=404, detail=f"site '{code}' not found")
    try:
        return _decommission_service().start(
            code, payload.confirm_code, actor=_actor(request))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except Exception as exc:
        raise HTTPException(status_code=503,
                            detail=builds.scrub(str(exc))) from None


@app.get("/api/sites/{code}/decommission")
def api_site_decommission(code: str) -> dict[str, Any]:
    """Find the site's job without provider access or starting another worker."""
    if not CODE_RE.fullmatch(code or ""):
        raise HTTPException(status_code=404, detail=f"site '{code}' not found")
    try:
        return {"job": _decommission_service().site_job(code)}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=builds.scrub(str(exc))) from None


@app.get("/api/decommissions")
def api_decommission_list() -> dict[str, Any]:
    """Retained, read-only audit job index (newest first)."""
    try:
        return {"jobs": _decommission_service().list()}
    except Exception as exc:
        raise HTTPException(status_code=503,
                            detail=builds.scrub(str(exc))) from None


@app.get("/api/decommission/{job_id}")
def api_decommission_status(job_id: str) -> Any:
    """Read-only resumable job state, events and final verification."""
    try:
        service = _decommission_service()
        view = service.view(job_id)
        if view and view.get("status") == "running":
            service.site_job(view["code"])
            view = service.view(job_id)
    except Exception as exc:
        raise HTTPException(status_code=503,
                            detail=builds.scrub(str(exc))) from None
    if view is None:
        raise HTTPException(status_code=404,
                            detail=f"decommission job '{job_id}' not found")
    return view


# ------------------------------------------------------------- site builds (#31)
class BuildRequest(BaseModel):
    """Body for ``POST /api/build``: one saved site, by code or index."""

    #: Site code (wins when both fields are given)
    code: str | None = Field(default=None, max_length=16)
    #: Position in the GET /api/sites listing (sorted by code)
    index: int | None = None
    #: Optional deployment-lane override — pydantic rejects anything
    #: outside the two lanes with a 422 before a thread is spawned.
    lane: Literal["wizard", "preconfig_ztp"] | None = None
    #: Execute mode (issue #33 chunk 10): ``false`` (default) is the dry
    #: run — artifacts only.  ``true`` runs the live stage wiring: API
    #: calls to Orchestrator/Mist plus the SSH upload to EVE.
    execute: bool = False


def _saved_sites() -> list[tuple[str, Path, dict[str, Any]]]:
    """``(code, path, manifest)`` per readable site, sorted by code.

    Mirrors GET /api/sites exactly (same skips, same sort) so ``index``
    means the same position in both endpoints.
    """
    rows: list[tuple[str, Path, dict[str, Any]]] = []
    for path in sites_dir().glob("*.json"):
        manifest = _read_manifest(path)
        if manifest is None:
            continue
        rows.append((str((manifest.get("site") or {}).get("code") or ""),
                     path, manifest))
    rows.sort(key=lambda row: row[0])
    return rows


def _execute_env_check() -> None:
    """Pre-flight the execute env contract (issue #33 chunk 10, extended
    by the eve_start follow-up).

    Mirrors EXACTLY what ``run_build(dry_run=False)`` enforces itself —
    ``pipeline.http.build_providers`` (orch + mist), the eve SSH vars
    that ``pipeline.stages.eve_lab`` gates on, and the EVE web-API vars
    that ``pipeline.stages.eve_start`` gates on (the lab-boot stage that
    follows eve_lab in both lanes) — so a request that would die
    pre-flight inside the build thread instead answers a 422 right here,
    naming the missing vars and carrying no values.  Lazy imports: a
    dry-run request never loads ``pipeline.http`` or a stage module.
    """
    from pipeline.http import ConfigMissingError, build_providers
    from pipeline.stages.eve_lab import EVE_ENV_VARS
    from pipeline.stages.eve_start import API_ENV_VARS as EVE_API_ENV_VARS

    try:
        build_providers()
    except ConfigMissingError as exc:
        raise HTTPException(
            status_code=422, detail=builds.scrub(str(exc))
        ) from None
    missing = [name for name in EVE_ENV_VARS
               if not os.environ.get(name, "").strip()]
    if missing:
        raise HTTPException(
            status_code=422,
            detail=builds.scrub(str(ConfigMissingError("eve", missing))),
        ) from None
    missing = [name for name in EVE_API_ENV_VARS
               if not os.environ.get(name, "").strip()]
    if missing:
        raise HTTPException(
            status_code=422,
            detail=builds.scrub(
                str(ConfigMissingError("eve_api", missing))),
        ) from None


def _execute_code_admission(code: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Verify stale-code reuse against both authoritative live inventories."""
    try:
        evidence = OPTIONS.snapshot(data_dir(), validation=True, refresh_code_inventory=True)
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(status_code=409, detail="Cannot verify site identity: code inventory unavailable") from None
    if not isinstance(evidence, dict):
        raise HTTPException(status_code=409, detail="Cannot verify site identity: code inventory incomplete")
    options = evidence.get("options", {})
    if (evidence.get("identity_complete") is not True
            or evidence.get("code_inventory_complete") is not True
            or not isinstance(options, dict)
            or not isinstance(options.get("mist_codes"), list)
            or not isinstance(options.get("orchestrator_codes"), list)
            or any(not isinstance(value, str) or not CODE_RE.fullmatch(value.strip().upper())
                   for value in options["mist_codes"] + options["orchestrator_codes"])):
        raise HTTPException(status_code=409, detail="Cannot verify site identity: code inventory incomplete")

    def matches(value: Any) -> bool:
        return isinstance(value, str) and value.strip().upper() == code

    admitted_mist_site_id = None
    mist_collision = any(matches(value) for value in options["mist_codes"])
    if not mist_collision and builds.instance_provisional_mist_site_ids(code):
        raise HTTPException(
            status_code=409,
            detail=f"Safe stop: a provisional Mist site exists for this instance ({code}) "
            "but is absent from fresh Mist inventory. Inspect/reconcile it in Mist "
            "manually, then rerun admission; do not create a duplicate.",
        )
    if mist_collision:
        sites = options.get("mist_sites")
        matching = [site for site in sites if isinstance(site, dict) and matches(site.get("code"))] if isinstance(sites, list) else []
        owned_ids = builds.instance_mist_site_ids(code)
        if (len(matching) != 1
                or len(matching) != sum(matches(value) for value in options["mist_codes"])
                or not isinstance(matching[0].get("id"), str)
                or not matching[0]["id"].strip()):
            raise HTTPException(status_code=409, detail=f"Site code {code} is occupied in Mist")
        if matching[0]["id"] not in owned_ids:
            raise HTTPException(
                status_code=409,
                detail=f"Site code {code} is occupied in Mist. Inspect Mist inventory "
                "for the intended site; an operator must manually remove or "
                "reconcile it before rerunning admission. No automatic retry adoption.",
            )
        admitted_mist_site_id = matching[0]["id"]
    code_count = sum(matches(value) for value in options["orchestrator_codes"])
    code_claims = evidence.get("code_claims")
    claims = [entry for entry in code_claims if isinstance(entry, dict)
              and entry.get("source") == "orchestrator" and matches(entry.get("site_code"))] if isinstance(code_claims, list) else []
    if code_count or claims:
        if (len(claims) != code_count
                or any(entry.get("owner_code") != code for entry in claims)):
            raise HTTPException(status_code=409, detail=f"Site code {code} is occupied in Orchestrator")
    normalized = []
    for entry in claims:
        claim: dict[str, Any] = {"site_code": code, "owner_code": code}
        label = entry.get("label", "")
        registration = entry.get("registration")
        if (not isinstance(label, str)
                or (registration is not None
                    and (not isinstance(registration, list) or len(registration) != 3
                         or any(not isinstance(value, str) or not value.strip()
                                for value in registration)))):
            raise HTTPException(status_code=409, detail="Cannot verify site identity: malformed Orchestrator claim")
        claim["label"] = label.strip()
        if registration is not None:
            claim["registration"] = [value.strip() for value in registration]
            claim["registration"][2] = claim["registration"][2].lower()
        normalized.append(claim)
    normalized.sort(key=lambda claim: json.dumps(claim, sort_keys=True))
    if len({json.dumps(claim, sort_keys=True) for claim in normalized}) != len(normalized):
        raise HTTPException(status_code=409, detail=f"Site code {code} has duplicate Orchestrator claims")
    return admitted_mist_site_id, normalized


def _execute_code_inventory_check(code: str) -> str | None:
    return _execute_code_admission(code)[0]


def _rebuild_resource_admission(code: str, manifest: dict[str, Any]) -> None:
    """Admit this exact manifest only against a fresh, complete inventory."""
    evidence = OPTIONS.lan_evidence(data_dir(), refresh=True)
    if evidence.get("lan_complete") is not True:
        raise HTTPException(status_code=409, detail=LAN_UNKNOWN)
    if not isinstance(evidence.get("occupied"), list):
        raise HTTPException(status_code=409, detail=LAN_UNKNOWN)
    occupied = [row for row in evidence["occupied"]
                if not (row.get("source") == "saved" and row.get("label") == code)
                and not (row.get("source") == "orchestrator"
                         and row.get("owner_code") == code)]
    saved = [row for row in validate_mod.load_saved_index(data_dir())
             if row.get("code") != code]
    interfaces = manifest.get("interfaces")
    lans = ([row for row in interfaces
             if isinstance(row, dict) and row.get("role") == "lan"]
            if isinstance(interfaces, list) else [])
    if not lans:
        lans = [manifest.get("lan") or {}]
    for lan in lans:
        net, error = parse_lan(str(lan.get("cidr") or ""))
        if error or net is None:
            raise HTTPException(status_code=409, detail="Saved LAN is invalid")
        if find_conflicts(net, occupied):
            raise HTTPException(status_code=409, detail=f"Saved LAN {net} is occupied")
        vlan = lan.get("vlan")
        if vlan is not None and (any(row.get("vlan") == vlan for row in occupied)
                                 or any(row.get("vlan") == vlan for row in saved)):
            raise HTTPException(status_code=409, detail=f"Saved VLAN {vlan} is occupied")


def _execute_code_revalidation(
        code: str, expected_mist_site_id: str | None,
        expected_orchestrator_claims: list[dict[str, Any]]) -> None:
    try:
        admitted_id, claims = _execute_code_admission(code)
    except HTTPException as exc:
        raise ValueError(f"Execution ownership revalidation failed: {exc.detail}") from None
    if admitted_id != expected_mist_site_id:
        raise ValueError("Execution ownership revalidation failed: Mist ownership changed")
    if claims != expected_orchestrator_claims:
        raise ValueError("Execution ownership revalidation failed: Orchestrator ownership changed")


def _execute_resource_revalidation(code: str,
                                   dispatched_manifest: dict[str, Any]) -> None:
    try:
        _rebuild_resource_admission(code, dispatched_manifest)
    except HTTPException as exc:
        raise ValueError(
            f"Execution resource revalidation failed: {exc.detail}"
        ) from None


def _execute_appliances(manifest: dict[str, Any]) -> list[str]:
    """Select hold and tag roles without requiring a complete LAN context."""
    deployment = str(manifest.get("deployment_type") or "")
    if deployment not in DEPLOYMENT_TYPES:
        # v1 manifests predate deployment_type: fall back to the boolean
        # (same fallback summarize and pipeline.manifest.normalize use).
        deployment = "edge_ha" if manifest.get("edge_ha") else "standalone"
    appliances = ["ec01", "ec02"] if deployment != "standalone" else ["ec01"]
    return appliances


def _execute_tags_check(manifest: dict[str, Any]) -> None:
    """Pre-flight the chunk-3 tag contract (issue #33 app follow-up).

    Execute-mode appliance approval matches each EC-V by its Cloud Portal
    TAG — fresh EC-Vs report serial ``000000000000`` until portal
    registration, so a serial can never be staged ahead of time — and the
    approval stages (``orch_group``, ``preconfig_ztp``) refuse mid-run
    without per-appliance tags.  This check mirrors that refusal HERE,
    naming the site's missing appliance codes, so a tagless execute
    answers a legible 422 BEFORE any stage dispatches (otherwise
    ``eve_lab`` uploads to EVE — and snapshots another backup — before
    ``orch_group`` refuses, and every retry wastes another upload).
    Reads ONLY the saved manifest — no pipeline import, no live calls.
    Dry-run is never gated: the key is execute-only.
    """
    appliances = _execute_appliances(manifest)
    raw = dict(manifest.get("appliance_tags") or {})
    # [Amended 2026-12-07 per Greg: no manual tag entry — tags default to
    # the site-code convention CODE-ECn (the scripted EC-V registration
    # assigns exactly these); an explicit appliance_tags value still
    # overrides per appliance. Mirrors orch_group._expected_tags.]
    code = str((manifest.get("site") or {}).get("code") or "").strip()
    for appliance in appliances:
        if not str(raw.get(appliance) or "").strip() and code:
            raw[appliance] = f"{code}-{appliance.upper()}"
    missing = [
        appliance for appliance in appliances
        if not str(raw.get(appliance) or "").strip()
    ]
    if missing:
        raise HTTPException(
            status_code=422,
            detail=(
                "execute needs per-appliance Cloud Portal tags for "
                f"{', '.join(missing)} — fresh EC-Vs are matched by TAG, "
                "not serial (a serial is portal-assigned at registration "
                "and unknowable ahead of time), and no site code was "
                "available to derive the default CODE-ECn tag. Fix the "
                "site code and execute again; a dry run needs no tags "
                "(docs/build-api.md)"
            ),
        ) from None


@app.post("/api/build")
def api_start_build(payload: BuildRequest) -> Any:
    """Kick a background build of a saved site (issue #31, #33 chunk 10).

    Body: ``{code}`` or ``{index}`` (position in GET /api/sites), plus an
    optional ``lane`` override and an optional ``execute`` flag (default
    ``false``).  Returns the build id and its initial status (``running``,
    every stage ``pending``); poll ``GET /api/build/{id}`` for
    stage-by-stage progress.

    The pipeline runs IN-PROCESS on a daemon thread into
    ``$DATA_DIR/builds/<CODE>-<timestamp>/``.  Default is the dry run —
    artifacts only, no live API calls.  ``execute: true`` runs the live
    stage wiring (API calls to Orchestrator/Mist + the SSH upload to
    EVE); its env contract (``ORCH_*``, ``MIST_*``, ``EVE_*``) is
    pre-flighted HERE, so missing credentials are a legible 422 naming
    the vars — never a half-started thread — and the chunk-3 tag
    contract is pre-flighted right after it: a saved site missing any
    appliance's Cloud Portal tag is a 422 naming the codes, also before
    a thread spawns (approval is TAG-based, execute-only).  A second
    build for the same site while one is running is a 409 (whatever the
    mode).
    """
    if payload.code:
        path = _manifest_path(payload.code)
        if path is None or not path.is_file():
            raise HTTPException(status_code=404,
                                detail=f"site '{payload.code}' not found")
        code = payload.code
    elif payload.index is not None:
        rows = _saved_sites()
        if payload.index < 0 or payload.index >= len(rows):
            raise HTTPException(
                status_code=404,
                detail=f"site at index {payload.index} not found",
            )
        code, path, _ = rows[payload.index]
        # The code comes from the manifest BODY, not the filename, and it
        # is about to be used to build paths (out dir, site file) — so it
        # must pass the same CODE_RE gate the {code} branch gets through
        # _manifest_path().  A hand-edited manifest with a traversal-ish
        # code is an unknown site, not an invitation to write outside
        # the data dir.
        if not CODE_RE.fullmatch(code or ""):
            raise HTTPException(
                status_code=404,
                detail=f"site at index {payload.index} not found",
            )
    else:
        raise HTTPException(status_code=422, detail="code or index is required")
    with storage.guard(data_dir(), code):
        if path != _manifest_path(code):
            raise storage.SiteConflict("site filename does not match code")
        expected = storage.Snapshot.read(path, code)
        manifest = _read_manifest(path)
        if manifest is None:
            raise HTTPException(status_code=500, detail="stored manifest is unreadable")
    # lane: explicit request wins; otherwise the manifest's own value
    # (absent -> preconfig_ztp — [Greg 2026-12-10] "All should use the
    # same lane": the zero-touch lane is the default everywhere; the
    # ALP1 run silently built wizard-lane and staged no preconfig).
    lane = payload.lane or str(manifest.get("deployment_lane") or "preconfig_ztp")
    resource_admission_required = False
    if payload.execute:
        with storage.guard(data_dir(), code):
            expected.validate()
            with storage.guard(data_dir(), code, lifecycle=True):
                resource_admission_required = (
                    site_instances.requires_rebuild_resource_admission(
                        data_dir(), code))
                if resource_admission_required and lane == "wizard":
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "Retained-site Execute only supports preconfig/ZTP; "
                            "select lane 'preconfig_ztp' and execute again."
                        ),
                    )
    # Execute pre-flight: AFTER the site resolves (a bad code is a 404
    # whatever the mode) and BEFORE a thread is spawned, so a missing
    # credential or a missing appliance tag never reaches run_build (env
    # first, then the chunk-3 tag contract — site data, read from the
    # saved manifest with zero pipeline imports or live calls).
    admitted_mist_site_id = None
    owned_mist_site_ids = None
    expected_orchestrator_claims = None
    if payload.execute:
        _execute_env_check()
        _execute_tags_check(manifest)
        manifest_code = str((manifest.get("site") or {}).get("code") or "").strip().upper()
        if manifest_code != code:
            raise HTTPException(status_code=409, detail="Saved site filename does not match site identity")
        with storage.guard(data_dir(), code):
            expected.validate()
            with storage.guard(data_dir(), code, lifecycle=True):
                resource_admission_required = site_instances.requires_rebuild_resource_admission(
                    data_dir(), code)
                if resource_admission_required and lane == "wizard":
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "Retained-site Execute only supports preconfig/ZTP; "
                            "select lane 'preconfig_ztp' and execute again."
                        ),
                    )
            r9a_holds.check(data_dir(), code, r9a_holds.instance_id(expected, manifest),
                            _execute_appliances(manifest))
            admitted_mist_site_id, expected_orchestrator_claims = _execute_code_admission(manifest_code)
            if resource_admission_required:
                _rebuild_resource_admission(code, manifest)
            owned_mist_site_ids = sorted(builds.instance_mist_site_ids(manifest_code))
            expected = storage.Snapshot.read(path, code)
    try:
        return builds.start_build(code=code, lane=lane,
                                  execute=payload.execute, expected=expected,
                                  admitted_mist_site_id=admitted_mist_site_id,
                                  owned_mist_site_ids=owned_mist_site_ids,
                                  expected_orchestrator_claims=expected_orchestrator_claims,
                                  revalidate_ownership=(
                                      (lambda c, mist, claims: _execute_code_revalidation(
                                          c, mist, claims))
                                      if payload.execute else None),
                                  revalidate_resources=(
                                      (lambda c, dispatched_manifest:
                                       _execute_resource_revalidation(
                                           c, dispatched_manifest))
                                      if payload.execute and resource_admission_required
                                      else None))
    except builds.BuildConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@app.get("/api/build/{build_id}")
def api_build_status(build_id: str) -> Any:
    """Build status: ``running``/``ok``/``failed`` + stages, artifacts, times.

    Response carries ONLY stage names/statuses/summaries, artifact
    filenames, timestamps and a secret-scrubbed error — never env values
    and never full API payloads (see ``app.builds.scrub``).
    """
    view = builds.build_status(build_id)
    if view is None:
        raise HTTPException(status_code=404,
                            detail=f"build '{build_id}' not found")
    return view


@app.get("/api/builds/latest/{code}")
def api_build_latest(code: str) -> Any:
    """Latest build for a saved site: re-open a run at any time.

    Answers ``{build_id, status, execute, dry_run, started}`` — a live
    run first, else the newest persisted record — so the UI's ``View
    status`` button works after a page reload and after navigating
    away (the run panel used to be unreachable the moment you left it).
    ``404`` when the site has never been built.  Same scrub discipline
    as ``GET /api/build/{id}``: a fixed key list, never env values or
    raw API payloads (see ``app.builds.latest_build``).
    """
    view = builds.latest_build(code)
    if view is None:
        raise HTTPException(
            status_code=404, detail=f"no builds for site '{code}'")
    return view


@app.get("/api/export")
def api_export() -> Any:
    """Zip archive: one ``<CODE>_manifest.json`` per saved site."""
    paths = sorted(p for p in sites_dir().glob("*.json") if p.is_file())
    if not paths:
        raise HTTPException(status_code=404, detail="no saved sites to export")
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in paths:
            # entry names come from re-validated codes, never raw filenames
            if not CODE_RE.fullmatch(path.stem):
                continue
            content = _read_manifest(path)
            if content is None:
                continue
            archive.writestr(
                f"{path.stem}_manifest.json", json.dumps(content, indent=2) + "\n"
            )
    return Response(
        content=buffer.getvalue(),
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="sdwan-site-manifests.zip"'
        },
    )
