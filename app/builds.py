"""Background site builds (issue #31): in-process pipeline runs + registry.

``POST /api/build`` starts a build, ``GET /api/build/{id}`` reports
stage-by-stage progress.  The pipeline runs IN-PROCESS
(``pipeline.build_site.run_build``) on a daemon thread — no subprocess —
into ``$DATA_DIR/builds/<CODE>-<timestamp>/``.  The registry lives in
memory and is written through to ``$DATA_DIR/builds/<build_id>.json`` so
a status lookup survives a restart.

Hard rules (ratified design, do not relax):

* **Mode-aware (issue #33 chunk 10).**  ``start_build(code, lane,
  execute=...)``: the default is still the dry run (artifacts only, no
  live API calls — ``dry_run=True``); ``execute=True`` runs the very same
  manifest through ``run_build(..., dry_run=False)``, which performs the
  live stage wiring of chunks 1-9.  Execute mode is pre-flighted by the
  endpoint (``app.main``) so missing env answers 422 before a thread is
  spawned; a config that goes missing between pre-flight and thread start
  still surfaces as a scrubbed, var-naming failure here.
* **Responses never carry env values or API payloads** — only stage
  names, statuses, artifact FILENAMES, timestamps and scrubbed error
  text.  :func:`scrub` blanks the configured env values plus
  token-shaped fragments out of every summary/error string.
* **A failed stage stops the run** (``stop_on_failure=True``); the
  remaining stages are reported ``skipped`` and the failure is named.
"""
from __future__ import annotations

import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from pipeline import build_site
from pipeline.manifest import ManifestError
from pipeline.stages import StageResult, stages_for_lane
from . import storage
from . import instances as site_instances

#: Env vars the deployed CT sets for live option polling — their VALUES
#: must never appear in an API response, even inside an exception text.
#: Keep mirrored with ``pipeline.http.SECRET_ENV`` (import cycle — see
#: that module's docstring; the two lists must change together).
SECRET_ENV: tuple[str, ...] = (
    "ORCH_HOST", "ORCH_API_KEY", "MIST_TOKEN", "MIST_ORG_ID",
    "UNIFI_HOST", "UNIFI_API_KEY", "EVE_HOST", "EVE_USER", "EVE_PASS",
    "EVE_API_USER", "EVE_API_PASS", "EVE_SSH_USER",
    "CLOUD_PORTAL_ACCOUNT_KEY",
)

#: Build ids are uuid4 hex; anything else can never resolve to a file.
BUILD_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

#: ``key: value`` / ``key=value`` shapes that may carry a credential.
_TOKEN_ASSIGN_RE = re.compile(
    r"(?i)\b(authorization|api[_-]?key|apikey|token|secret|password|passwd)"
    r"(\s*[:=]\s*)([^\s,;\"'<>]{4,})"
)
#: ``Bearer <jwt-ish>`` — must run BEFORE the assign rule, which would
#: otherwise stop at the space after "Bearer" and leave the token.
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{4,}")

_lock = threading.Lock()
#: build_id -> record (see :func:`start_build` for the shape).
_BUILDS: dict[str, dict[str, Any]] = {}

OwnershipCheck = Callable[[str, str | None, list[dict[str, Any]]], None]
ResourceCheck = Callable[[str, dict[str, Any]], None]


class BuildConflictError(RuntimeError):
    """A build for this site is already running (HTTP 409)."""


# ------------------------------------------------------------------ storage
def data_dir() -> Path:
    """Same rule as ``app.main.data_dir`` (kept local: no import cycle)."""
    return Path(os.environ.get("DATA_DIR", "/data"))


def builds_dir() -> Path:
    """``$DATA_DIR/builds/`` — registry files + per-build artifact dirs."""
    path = data_dir() / "builds"
    path.mkdir(parents=True, exist_ok=True)
    return path


def sites_dir() -> Path:
    path = data_dir() / "sites"
    path.mkdir(parents=True, exist_ok=True)
    return path


# ------------------------------------------------------------- scrubbing
def scrub(text: Any) -> str:
    """Blank env secret values and token-shaped fragments; never raises.

    Every error/summary string stored in a record passes through here,
    so a stage exception that interpolates a credential can never reach
    a response.  Absolute server paths (the data root and the process
    cwd) are replaced with the ``DATA_DIR-REDACTED`` placeholder, so a
    filesystem path cannot ride along in an API error field either.
    """
    out = "" if text is None else str(text)
    for key in SECRET_ENV:
        value = os.environ.get(key, "")
        # >= 4 chars: a shorter value would match inside innocent words.
        if len(value) >= 4:
            out = out.replace(value, f"<{key}>")
    # Absolute server paths must not reach an API error field either:
    # the data root and the process cwd become one literal placeholder
    # (longest first, so a nested root cannot leave a prefix behind).
    for root in sorted({str(data_dir()), str(Path.cwd())},
                      key=len, reverse=True):
        if len(root) >= 4:
            out = out.replace(root, "DATA_DIR-REDACTED")
    out = _BEARER_RE.sub("Bearer ***", out)
    out = _TOKEN_ASSIGN_RE.sub(r"\1\2***", out)
    return out


# ---------------------------------------------------------------- registry
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _persist(record: dict[str, Any], *, durable: bool = False) -> None:
    """Write-through the registry file (atomic-ish, same pattern as sites)."""
    path = builds_dir() / f"{record['build_id']}.json"
    content = json.dumps(record, indent=2) + "\n"
    if durable:
        storage.durable_replace(path, content)
    else:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(path)


def new_record(code: str, lane: str, out_dir: Path, instance_id: str | None,
               stages: list[str], *, execute: bool) -> dict[str, Any]:
    return {
        "build_id": uuid.uuid4().hex, "code": code, "lane": lane,
        "status": "running", "dry_run": not execute, "started_utc": _now(),
        "finished_utc": None,
        "stages": [{"name": name, "status": "pending", "ok": None,
                    "summary": "", "artifacts": []} for name in stages],
        "artifacts": [], "error": None, "out_dir": str(out_dir),
        "site_instance_id": instance_id,
    }


def register_standalone(code: str, lane: str, out_dir: Path, instance_id: str | None,
                        stages: list[str]) -> dict[str, Any]:
    """Register under the caller's existing lifecycle and mutation locks."""
    root = data_dir() / "builds"
    guidance = (f"Standalone execute needs a new, unused {code}-<name> directory "
                "directly inside DATA_DIR/builds; choose a different --out "
                "or use web execute")
    if not instance_id:
        raise ValueError("Cannot establish the saved site instance; use web execute")
    if root.is_symlink() or out_dir.is_symlink():
        raise ValueError(guidance)
    directory = out_dir.resolve()
    if directory.parent != root.resolve() or not directory.name.startswith(f"{code}-"):
        raise ValueError(guidance)
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(f"Cannot prepare build registry: {exc}") from exc
    for path in root.glob("*.json"):
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ValueError("Cannot inspect build registry; repair it before executing") from None
        if isinstance(existing, dict) and isinstance(existing.get("out_dir"), str):
            old = Path(existing["out_dir"])
            if (old.resolve() == directory
                    or (old.name == directory.name and old.parent.name == root.name)):
                raise ValueError(guidance)
    try:
        directory.mkdir()
    except FileExistsError:
        raise ValueError(guidance) from None
    except OSError as exc:
        raise ValueError(f"Cannot prepare build output directory: {exc}") from exc
    record = new_record(code, lane, directory, instance_id, stages, execute=True)
    while (root / f"{record['build_id']}.json").exists():
        record["build_id"] = uuid.uuid4().hex
    try:
        _persist(record, durable=True)
    except OSError as exc:
        raise ValueError(f"Cannot persist build registration; no stages dispatched: {exc}") from exc
    return record


def record_stage(record: dict[str, Any], result: StageResult) -> None:
    for index, stage in enumerate(record["stages"]):
        if stage.get("name") != result.name:
            continue
        stage["status"] = "ok" if result.ok else "failed"
        stage["ok"] = bool(result.ok)
        stage["summary"] = scrub(result.summary)
        stage["artifacts"] = list(result.artifacts)
        if not result.ok:
            for later in record["stages"][index + 1:]:
                later["status"] = "skipped"
        elif index + 1 < len(record["stages"]):
            record["stages"][index + 1]["status"] = "running"
        break


def finish_record(record: dict[str, Any], status: str, artifacts: list[str],
                  error: str | None) -> None:
    record["status"] = status
    record["artifacts"] = artifacts
    record["error"] = error
    record["finished_utc"] = _now()
    if status == "failed":
        for stage in record["stages"]:
            if stage.get("status") in ("pending", "running"):
                stage["status"] = "skipped"
        if record["error"] is None:
            record["error"] = next(
                (stage["summary"] for stage in record["stages"]
                 if stage.get("status") == "failed"), "build failed")


def _stage_view(stage: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": stage.get("name"),
        "status": stage.get("status"),
        "ok": stage.get("ok"),
        "summary": stage.get("summary"),
        "artifacts": list(stage.get("artifacts") or []),
    }


def public_view(record: dict[str, Any]) -> dict[str, Any]:
    """Whitelisted projection for API responses.

    Explicit key list — the internal ``out_dir`` path and anything else
    a future edit might add to the record can never leak by accident.
    """
    return {
        "build_id": record.get("build_id"),
        "code": record.get("code"),
        "lane": record.get("lane"),
        "status": record.get("status"),
        "dry_run": record.get("dry_run", True),
        "started_utc": record.get("started_utc"),
        "finished_utc": record.get("finished_utc"),
        "stages": [
            _stage_view(stage)
            for stage in record.get("stages") or []
            if isinstance(stage, dict)
        ],
        "artifacts": list(record.get("artifacts") or []),
        "error": record.get("error"),
    }


def _update(build_id: str, mutate: Callable[[dict[str, Any]], None]) -> None:
    with _lock:
        record = _BUILDS.get(build_id)
        if record is None:
            return
        mutate(record)
        _persist(record)


def build_status(build_id: str) -> dict[str, Any] | None:
    """Public status view: memory first, then the persisted file.

    The disk fallback keeps ``GET /api/build/{id}`` working after a
    restart (terminal states are already written through).
    """
    if not BUILD_ID_RE.fullmatch(build_id or ""):
        return None
    with _lock:
        record = _BUILDS.get(build_id)
        if record is not None:
            return public_view(record)
    path = builds_dir() / f"{build_id}.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("build_id") != build_id:
        return None
    return public_view(data)


def latest_build(code: str) -> dict[str, Any] | None:
    """Latest build for one saved site — the ``View status`` lookup.

    Returns ``{build_id, status, execute, dry_run, started}`` or ``None``
    when the site has never been built.  A live run always wins: the
    in-memory registry is checked first (``_BUILDS``, status
    ``running``).  Otherwise the persisted records under
    ``builds_dir()`` are scanned and the newest one for the code is
    answered — ordered by the stored ``started_utc`` stamp (a lexically
    sortable ISO string; no mtimes, the same no-clock rule as the
    ``CODE-<UTCstamp>`` artifact-dir naming).  The scan reads the
    write-through registry records, not the artifact dirs:
    ``report.json`` carries no ``build_id`` (and ties on the second-
    collision suffix), while the record is the same source
    :func:`build_status` reads — one lookup answers id, mode, status
    and start time without a second read.

    Same response discipline as :func:`build_status`: a fixed five-key
    view, never env values, raw API payloads or paths.
    """
    instance = site_instances.read_instance(data_dir(), code) or {}
    current_id = instance.get("instance_id") if instance.get("retired_by") else None
    with _lock:
        running = [
            record for record in _BUILDS.values()
            if record.get("code") == code
            and record.get("status") == "running"
            and (not current_id or record.get("site_instance_id") == current_id)
        ]
        if running:
            # the 409 guard means at most one; newest wins regardless
            record = max(
                running,
                key=lambda rec: str(rec.get("started_utc") or ""),
            )
            return _latest_view(record)
    newest: dict[str, Any] | None = None
    for path in builds_dir().glob("*.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue  # corrupt file: never served (same rule as the sweep)
        if not isinstance(record, dict):
            continue
        if record.get("build_id") != path.stem:
            continue  # foreign/mismatched file: not ours to serve
        if record.get("code") != code:
            continue
        if current_id and record.get("site_instance_id") != current_id:
            continue
        if (newest is None
                or str(record.get("started_utc") or "")
                > str(newest.get("started_utc") or "")):
            newest = record
    return _latest_view(newest) if newest is not None else None


def _latest_view(record: dict[str, Any]) -> dict[str, Any]:
    """Fixed five-key projection for the latest-build lookup."""
    dry_run = bool(record.get("dry_run", True))
    return {
        "build_id": record.get("build_id"),
        "status": record.get("status"),
        "execute": not dry_run,
        "dry_run": dry_run,
        "started": record.get("started_utc"),
    }


def fail_interrupted_runs() -> int:
    """Startup sweep: a persisted ``running`` record is a lie.

    The thread that owned the run died with the previous process, so a
    build cannot survive a restart — any record still marked ``running``
    on disk is rewritten to ``failed`` with the scrubbed reason
    ``interrupted by restart`` (and its in-flight stages marked
    ``skipped``, exactly like :func:`_run_build`'s finalize).  Returns
    the number of records rewritten.
    """
    fixed = 0
    with _lock:
        for path in sorted(builds_dir().glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue  # corrupt file: never served, never rewritten
            if not isinstance(record, dict):
                continue
            if record.get("build_id") != path.stem:
                continue  # foreign/mismatched file: not ours to touch
            if record.get("status") != "running":
                continue
            record["status"] = "failed"
            record["error"] = scrub("interrupted by restart")
            record["finished_utc"] = _now()
            for stage in record.get("stages") or []:
                if isinstance(stage, dict) and stage.get("status") in (
                        "pending", "running"):
                    stage["status"] = "skipped"
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(record, indent=2) + "\n",
                           encoding="utf-8")
            tmp.replace(path)
            fixed += 1
    return fixed


# ------------------------------------------------------------- launching
def _site_instance_id(code: str) -> str | None:
    """The saved site's immutable instance identity, bound into this record."""
    root = data_dir()
    record = site_instances.read_instance(root, code)
    if record is not None:
        return str(record["instance_id"])
    try:
        manifest = json.loads((sites_dir() / f"{code}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(manifest, dict):
        return None
    return site_instances.legacy_instance_id(manifest.get("generated_utc"))


def instance_mist_site_ids(code: str) -> set[str]:
    """Mist IDs bound to this instance by execute-build artifacts."""
    return _instance_mist_site_ids(code, provisional_only=False)


def instance_provisional_mist_site_ids(code: str) -> set[str]:
    """Unverified POST IDs bound to this instance by identity artifacts."""
    return _instance_mist_site_ids(code, provisional_only=True)


def _instance_mist_site_ids(code: str, *, provisional_only: bool) -> set[str]:
    instance_id = _site_instance_id(code)
    if not instance_id:
        return set()
    root = data_dir() / "builds"
    if root.is_symlink():
        return set()
    ids: set[str] = set()
    for path in root.glob("*.json"):
        try:
            if path.is_symlink():
                continue
            record = json.loads(path.read_text(encoding="utf-8"))
            if (not isinstance(record, dict) or record.get("code") != code
                    or record.get("site_instance_id") != instance_id
                    or record.get("dry_run") is not False
                    or record.get("build_id") != path.stem):
                continue
            directory = Path(record["out_dir"])
            if directory.is_symlink():
                continue
            directory = directory.resolve()
            if directory.parent != root.resolve() or not directory.name.startswith(f"{code}-"):
                continue
            identity_path = directory / "mist-site-identity.json"
            if (not identity_path.is_symlink() and identity_path.is_file()
                    and identity_path.resolve().parent == directory):
                try:
                    identity = json.loads(identity_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    identity = None
                if (isinstance(identity, dict)
                        and type(identity.get("schema_version")) is int
                        and identity.get("schema_version") == 1
                        and identity.get("code") == code
                        and isinstance(identity.get("name"), str)
                        and identity["name"].strip()
                        and isinstance(identity.get("site_id"), str)
                        and identity["site_id"].strip()
                        and (not provisional_only or identity.get("provisional") is True)):
                    ids.add(identity["site_id"].strip())
            if provisional_only:
                continue
            execute_path = directory / "mist-site-execute.json"
            if (not execute_path.is_symlink() and execute_path.is_file()
                    and execute_path.resolve().parent == directory):
                artifact = json.loads(execute_path.read_text(encoding="utf-8"))
                site = artifact.get("site")
                if isinstance(site, dict) and isinstance(site.get("site_id"), str):
                    site_id = site["site_id"].strip()
                    if site_id:
                        ids.add(site_id)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
    return ids


def _replacement_build_devices(record: dict[str, Any],
                               report: dict[str, Any]) -> list[list[str]]:
    """Extract registrations only from this successful current-instance build."""
    code = record.get("code")
    build_id = record.get("build_id")
    instance_id = record.get("site_instance_id")
    if (not isinstance(code, str) or not isinstance(build_id, str)
            or not BUILD_ID_RE.fullmatch(build_id)
            or record.get("dry_run") is not False
            or report.get("ok") is not True):
        return []
    current = site_instances.read_instance(data_dir(), code) or {}
    if (current.get("instance_id") != instance_id
            or not current.get("retired_by")):
        return []

    registry_stages = record.get("stages")
    report_stages = report.get("stages")
    if not isinstance(registry_stages, list) or not isinstance(report_stages, list):
        return []
    registered_stages = [
        stage for stage in registry_stages
        if isinstance(stage, dict) and stage.get("name") == "ecv_register"
    ]
    report_registered_stages = [
        stage for stage in report_stages
        if isinstance(stage, dict) and stage.get("name") == "ecv_register"
    ]
    artifact_name = "ecv-register-execute.json"
    if (len(registered_stages) != 1 or len(report_registered_stages) != 1
            or registered_stages[0].get("status") != "ok"
            or registered_stages[0].get("ok") is not True
            or artifact_name not in (registered_stages[0].get("artifacts") or [])
            or report_registered_stages[0].get("ok") is not True
            or artifact_name not in (report_registered_stages[0].get("artifacts") or [])):
        return []

    root = data_dir() / "builds"
    raw_out_dir = record.get("out_dir")
    if not isinstance(raw_out_dir, str):
        return []
    directory = Path(raw_out_dir)
    if directory.is_symlink() or root.is_symlink():
        return []
    try:
        directory = directory.resolve()
        if directory.parent != root.resolve() or not directory.name.startswith(f"{code}-"):
            return []
        artifact = directory / artifact_name
        if artifact.is_symlink() or not artifact.is_file() or artifact.resolve().parent != directory:
            return []
        detail = json.loads(artifact.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(detail, dict) or detail.get("code") != code:
        return []
    appliances = detail.get("appliances")
    if not isinstance(appliances, list) or not appliances:
        return []

    devices: list[list[str]] = []
    seen: set[str] = set()
    for appliance in appliances:
        if not isinstance(appliance, dict) or appliance.get("registered") is not True \
                or appliance.get("tag_matches") is not True:
            return []
        nepk = appliance.get("nePk")
        serial = appliance.get("serial")
        hostname = appliance.get("hostname")
        if (not isinstance(nepk, str) or not re.fullmatch(r"[0-9]+[.]NE", nepk)
                or nepk in seen
                or not isinstance(serial, str) or not serial.strip("0:-")
                or not isinstance(hostname, str) or not hostname.strip()):
            return []
        seen.add(nepk)
        devices.append([nepk, serial.strip(), hostname.strip().lower()])
    return devices


def direct_delete_ownership_reasons(code: str) -> list[str]:
    """Evidence that this instance needs resumable, verified decommissioning."""
    reasons = []
    if instance_mist_site_ids(code):
        reasons.append("recorded Mist site ownership")
    instance = site_instances.read_instance(data_dir(), code) or {}
    if any(key == "deployed_devices"
           or key.startswith("mac_assignment_") for key in instance):
        reasons.append("instance deployment evidence")
    instance_id = _site_instance_id(code)
    if instance_id:
        for path in (data_dir() / "builds").glob("*.json"):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if (isinstance(record, dict) and record.get("build_id") == path.stem
                    and record.get("code") == code
                    and record.get("site_instance_id") == instance_id
                    and record.get("dry_run") is False):
                reasons.append("execute build bound to current instance")
                break
    return reasons


def start_build(code: str, lane: str, *, execute: bool = False,
                expected: storage.Snapshot | None = None,
                admitted_mist_site_id: str | None = None,
                owned_mist_site_ids: list[str] | None = None,
                expected_orchestrator_claims: list[dict[str, Any]] | None = None,
                revalidate_ownership: OwnershipCheck | None = None,
                revalidate_resources: ResourceCheck | None = None) -> dict[str, Any]:
    root = data_dir()
    # The worker takes the mutation lock first too, so cannot race the
    # release of this admission lease. It revalidates before dispatch.
    with storage.guard(root, code), storage.guard(root, code, lifecycle=True):
        expected = expected or storage.Snapshot.read(sites_dir() / f"{code}.json", code)
        expected.validate()
        return _register(code, lane, execute, expected,
                         admitted_mist_site_id=admitted_mist_site_id,
                         owned_mist_site_ids=owned_mist_site_ids,
                         expected_orchestrator_claims=expected_orchestrator_claims,
                         revalidate_ownership=revalidate_ownership,
                         revalidate_resources=revalidate_resources)


def _register(code: str, lane: str, execute: bool,
              expected: storage.Snapshot, *,
              admitted_mist_site_id: str | None = None,
              owned_mist_site_ids: list[str] | None = None,
              expected_orchestrator_claims: list[dict[str, Any]] | None = None,
              revalidate_ownership: OwnershipCheck | None = None,
              revalidate_resources: ResourceCheck | None = None) -> dict[str, Any]:
    """Register a build for the saved site ``code`` and launch it.

    ``execute=False`` (the default) is the dry run — artifacts only, no
    live calls.  ``execute=True`` records ``dry_run: False`` and the
    thread runs ``run_build(..., dry_run=False)``: live API calls to
    Orchestrator/Mist and the SSH upload to EVE, stage by stage, stopping
    at the first failure.  The caller (``app.main``) pre-flights the
    execute env contract BEFORE calling this, so a missing-credential
    request never reaches a thread.

    Returns the response-safe snapshot (status ``running``, every stage
    ``pending``) taken BEFORE the thread starts, so ``POST`` responses
    are deterministic no matter how fast the stages run.

    Raises :class:`BuildConflictError` when a build for the same site is
    still running (double-click protection, HTTP 409).
    """
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = builds_dir() / f"{code}-{stamp}"
    record = new_record(code, lane, out_dir, _site_instance_id(code),
                        list(stages_for_lane(lane)), execute=execute)
    build_id = record["build_id"]
    if out_dir.exists():  # two builds in the same second must not collide
        out_dir = builds_dir() / f"{code}-{stamp}-{build_id[:8]}"
        record["out_dir"] = str(out_dir)
    if execute:
        record["admitted_mist_site_id"] = admitted_mist_site_id
        record["owned_mist_site_ids"] = list(owned_mist_site_ids or [])
        record["expected_orchestrator_claims"] = expected_orchestrator_claims
    with _lock:
        for existing in _BUILDS.values():
            if existing.get("status") == "running" and existing.get("code") == code:
                raise BuildConflictError(
                    f"a build is already running for {code}"
                )
        _BUILDS[build_id] = record
        _persist(record)
        snapshot = public_view(record)
    threading.Thread(
        target=_run_build,
        args=(build_id, expected, revalidate_ownership, revalidate_resources),
        daemon=True,
        name=f"site-build-{code}-{build_id[:8]}",
    ).start()
    return snapshot


# --------------------------------------------------------------- running
def _run_build(build_id: str, expected: storage.Snapshot,
               revalidate_ownership: OwnershipCheck | None = None,
               revalidate_resources: ResourceCheck | None = None) -> None:
    """Thread target: run the pipeline in-process, recording every stage."""
    with _lock:
        record = _BUILDS.get(build_id)
        if record is None:  # registry reset while queued (test teardown)
            return
        out_dir = Path(record["out_dir"])
        code = record["code"]
        lane = record["lane"]
        # Mode comes from the record, not the caller: execute builds
        # carry dry_run=False end to end (chunk 10).
        dry_run = bool(record.get("dry_run", True))
        admitted_mist_site_id = record.get("admitted_mist_site_id")
        owned_mist_site_ids = record.get("owned_mist_site_ids")
        expected_orchestrator_claims = record.get("expected_orchestrator_claims")
        if record["stages"]:
            record["stages"][0]["status"] = "running"
            _persist(record)

    def on_stage(result: StageResult) -> None:
        """One stage finished: record it, arm the next, persist."""
        def mutate(rec: dict[str, Any]) -> None:
            record_stage(rec, result)
        _update(build_id, mutate)

    status = "ok"
    error: str | None = None
    artifacts: list[str] = []

    def before_dispatch() -> None:
        if revalidate_ownership is None or expected_orchestrator_claims is None:
            raise ValueError("Execution ownership revalidation failed: admission binding unavailable")
        revalidate_ownership(code, admitted_mist_site_id, expected_orchestrator_claims)

    try:
        seed = data_dir() / "seed.json"
        exit_code, report = build_site.run_build(
            sites_dir() / f"{code}.json",
            out_dir,
            lane=lane,
            # chunk 10: record-driven mode — execute builds run the live
            # stage wiring of chunks 1-9; the dry run stays artifacts-only.
            dry_run=dry_run,
            seed_path=str(seed) if seed.is_file() else None,
            on_stage=on_stage,
            stop_on_failure=True,
            echo=False,
            expected=expected,
            admitted_mist_site_id=admitted_mist_site_id,
            owned_mist_site_ids=owned_mist_site_ids,
            before_dispatch=before_dispatch if not dry_run else None,
            revalidate_resources=(
                (lambda manifest: revalidate_resources(code, manifest))
                if not dry_run and revalidate_resources is not None else None
            ),
        )
        artifacts = list(report.get("artifacts") or [])
        if exit_code != 0:
            status = "failed"
        elif not dry_run:
            devices = _replacement_build_devices(record, report)
            if devices:
                site_instances.remember_replacement_devices(
                    data_dir(), code, str(record.get("site_instance_id") or ""),
                    build_id, devices)
    except ManifestError as exc:
        status = "failed"
        error = scrub(f"manifest rejected: {exc}")
    except BaseException as exc:  # noqa: BLE001 - a dead thread must report
        status = "failed"
        error = scrub(f"{type(exc).__name__}: {exc}")

    def finalize(rec: dict[str, Any]) -> None:
        finish_record(rec, status, artifacts, error)

    _update(build_id, finalize)
