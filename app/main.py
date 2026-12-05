"""SD-WAN Site Builder — FastAPI app (spec capture + manifest generation).

No credentials are stored anywhere in this service.  Persisted state is JSON
manifests under ``$DATA_DIR`` (``/data`` in the container, ``./data`` locally).
"""
from __future__ import annotations

import json
import os
import re
import zipfile
from contextlib import asynccontextmanager
from io import BytesIO
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response

from .schemas import SiteSubmission, build_manifest, summarize
from .validate import load_seed, validate_submission

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
CODE_PATH_RE = re.compile(r"^[A-Z0-9]{3,6}$")


def data_dir() -> Path:
    """JSON storage root: ``/data`` in Docker, ``$DATA_DIR`` elsewhere."""
    return Path(os.environ.get("DATA_DIR", "/data"))


def sites_dir() -> Path:
    path = data_dir() / "sites"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _manifest_path(code: str) -> Path | None:
    """Resolve ``<code>.json`` safely (rejects traversal / bad codes)."""
    if not CODE_PATH_RE.fullmatch(code or ""):
        return None
    return sites_dir() / f"{code}.json"


@asynccontextmanager
async def lifespan(_: FastAPI):
    data_dir().mkdir(parents=True, exist_ok=True)
    sites_dir()
    yield


app = FastAPI(
    title="SD-WAN Site Builder",
    version="1.0.0",
    description="Spec-capture and build-manifest generation for EVE-NG/EdgeConnect site builds.",
    lifespan=lifespan,
)


# ------------------------------------------------------------------ pages/API
@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/seed")
def api_seed() -> dict[str, Any]:
    """Known reserved subnets + taken site codes (hardcoded seed, file-extendable)."""
    return load_seed(data_dir())


@app.post("/api/validate")
def api_validate(submission: SiteSubmission) -> dict[str, Any]:
    """Server-side validation -> {valid, errors, warnings} (per-site, per-field)."""
    errors, warnings = validate_submission(submission.sites, data_dir())
    return {"valid": not errors, "errors": errors, "warnings": warnings}


@app.post("/api/sites")
def api_save(submission: SiteSubmission) -> Any:
    """Validate the batch, then persist each site to $DATA_DIR/sites/<code>.json."""
    errors, warnings = validate_submission(submission.sites, data_dir())
    if errors:
        return JSONResponse(
            status_code=400,
            content={"valid": False, "errors": errors, "warnings": warnings},
        )
    saved: list[dict[str, Any]] = []
    for index, site in enumerate(submission.sites):
        manifest = build_manifest(site)
        path = sites_dir() / f"{site.code}.json"
        path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        saved.append(
            {"index": index, "code": site.code, "status": "saved", "path": str(path)}
        )
    return {"valid": True, "saved": saved, "warnings": warnings}


@app.get("/api/sites")
def api_list_sites() -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for path in sorted(sites_dir().glob("*.json")):
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        rows.append(summarize(manifest))
    rows.sort(key=lambda r: str(r.get("code") or ""))
    return {"sites": rows}


@app.get("/api/sites/{code}/manifest")
def api_site_manifest(code: str) -> Any:
    path = _manifest_path(code)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail=f"site '{code}' not found")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=500, detail="stored manifest is unreadable") from exc
    response = JSONResponse(content=manifest)
    return response


@app.delete("/api/sites/{code}")
def api_delete_site(code: str) -> dict[str, Any]:
    path = _manifest_path(code)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail=f"site '{code}' not found")
    path.unlink()
    return {"deleted": code, "status": "removed"}


@app.get("/api/export")
def api_export() -> Any:
    """Zip archive: one ``<CODE>_manifest.json`` per saved site."""
    paths = sorted(p for p in sites_dir().glob("*.json") if p.is_file())
    if not paths:
        raise HTTPException(status_code=404, detail="no saved sites to export")
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in paths:
            archive.writestr(f"{path.stem}_manifest.json", path.read_text(encoding="utf-8"))
    return Response(
        content=buffer.getvalue(),
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="sdwan-site-manifests.zip"'
        },
    )
