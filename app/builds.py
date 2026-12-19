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
import tempfile
import threading
import uuid
from copy import deepcopy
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


class BuildConflictError(RuntimeError):
    """A build for this site is already running (HTTP 409)."""


class _OwnershipRevalidationRejected(ValueError):
    """The API worker's ownership check failed before stage dispatch."""


# ------------------------------------------------------------------ storage
def data_dir() -> Path:
    """Same rule as ``app.main.data_dir`` (kept local: no import cycle)."""
    return Path(os.environ.get("DATA_DIR", "/data"))


def builds_dir() -> Path:
    """``$DATA_DIR/builds/`` — registry files + per-build artifact dirs."""
    path = data_dir() / "builds"
    path.mkdir(parents=True, exist_ok=True)
    return path


def resolve_recorded_output_dir(raw_dir: str, data_root: Path) -> Path:
    """Resolve writer paths relative to cwd, or legacy paths relative to data."""
    directory = Path(raw_dir)
    if directory.is_absolute():
        return directory
    if directory.parent.resolve() == (data_root / "builds").resolve():
        return directory
    return data_root / directory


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


def _persist(record: dict[str, Any]) -> None:
    """Write-through the registry file (atomic-ish, same pattern as sites)."""
    path = builds_dir() / f"{record['build_id']}.json"
    if any(key in record for key in
           ("pending_cleanup", "verified_cleanup", "cleanup_reconciliation",
            "cleanup_preflight_stopped_before_dispatch")):
        _persist_cleanup_record(path, record)
        return
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _persist_cleanup_record(path: Path, record: dict[str, Any]) -> None:
    temporary: str | None = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=f".{path.stem}-",
                                         suffix=".tmp", dir=path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(record, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def update_cleanup_marker(path: Path, *, build_id: str, code: str, instance_id: str,
                          out_dir: Path, expected: Any,
                          marker: dict[str, Any] | None,
                          stopped_before_dispatch: bool = False) -> None:
    """Compare and update only cleanup evidence in a durable build record."""
    with _lock:
        root = builds_dir().resolve()
        if (not BUILD_ID_RE.fullmatch(build_id or "") or path.stem != build_id
                or path.is_symlink() or path.parent.is_symlink()
                or path.parent.resolve() != root):
            raise ValueError("cleanup build record is not a regular record")
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError) as exc:
            raise ValueError("cleanup build record is unreadable") from exc
        raw_dir = record.get("out_dir") if isinstance(record, dict) else None
        directory = (resolve_recorded_output_dir(raw_dir, data_dir())
                     if isinstance(raw_dir, str) else None)
        if (not isinstance(record, dict)
                or record.get("build_id") != build_id
                or record.get("code") != code
                or record.get("site_instance_id") != instance_id
                or record.get("dry_run") is not False
                or record.get("status") != "running"
                or directory is None or directory.is_symlink()
                or out_dir.is_symlink()
                or directory.resolve().parent != root
                or out_dir.resolve().parent != root
                or directory.resolve() != out_dir.resolve()
                or (("pending_cleanup" in record or "verified_cleanup" in record)
                    if expected is None
                    else record.get("pending_cleanup") != expected)):
            raise ValueError("cleanup build record changed or is invalid")
        if stopped_before_dispatch:
            current = _BUILDS.get(build_id)
            if (expected is not None or marker is not None
                    or "cleanup_reconciliation" in record
                    or not isinstance(instance_id, str) or not instance_id
                    or instance_id != instance_id.strip()
                    or not out_dir.name.startswith(f"{code}-")
                    or current is None
                    or any(current.get(key) != record.get(key) for key in
                           ("build_id", "code", "site_instance_id", "out_dir",
                            "dry_run", "status"))):
                raise ValueError("stopped build is not the current running API worker")
            record["cleanup_preflight_stopped_before_dispatch"] = {
                "build_id": build_id, "code": code,
                "site_instance_id": instance_id,
                "out_dir": str(out_dir.resolve()),
            }
        elif marker is None:
            record.pop("pending_cleanup", None)
            # Retain row identities even if the directory fsync below fails.
            record["verified_cleanup"] = expected
        else:
            record["pending_cleanup"] = marker
        _persist_cleanup_record(path, record)
        if path.stem in _BUILDS:
            _BUILDS[path.stem] = record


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
        current = _BUILDS.get(build_id)
        if current is None:
            return
        record = deepcopy(current)
        path = builds_dir() / f"{build_id}.json"
        try:
            disk = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError) as exc:
            raise ValueError("build record is unreadable during status update") from exc
        if not isinstance(disk, dict):
            raise ValueError("build record is invalid during status update")
        for key in ("pending_cleanup", "verified_cleanup", "cleanup_reconciliation",
                    "cleanup_preflight_stopped_before_dispatch"):
            record.pop(key, None)
            if key in disk:
                record[key] = disk[key]
        mutate(record)
        _persist(record)
        _BUILDS[build_id] = record


def _fail_in_memory(build_id: str, error: str, *,
                    finalize: Callable[[dict[str, Any]], None] | None = None) -> None:
    """Release a worker slot when its durable registry cannot be updated."""
    with _lock:
        current = _BUILDS.get(build_id)
        if current is None:
            return
        record = deepcopy(current)
        if finalize is not None:
            finalize(record)
        record["status"] = "failed"
        previous = record.get("error")
        record["error"] = scrub(
            f"{previous}; {error}" if previous else error)
        record["finished_utc"] = _now()
        for stage in record.get("stages") or []:
            if stage.get("status") in ("pending", "running"):
                stage["status"] = "skipped"
        _BUILDS[build_id] = record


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
    with _lock:
        running = [
            record for record in _BUILDS.values()
            if record.get("code") == code
            and record.get("status") == "running"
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
            if any(key in record for key in
                   ("pending_cleanup", "verified_cleanup", "cleanup_reconciliation",
                    "cleanup_preflight_stopped_before_dispatch")):
                _persist_cleanup_record(path, record)
            else:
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
    resolved_root = root.resolve()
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
            directory = resolve_recorded_output_dir(record["out_dir"], data_dir())
            if directory.is_symlink():
                continue
            directory = directory.resolve()
            if (directory.parent != resolved_root
                    or not directory.name.startswith(f"{code}-")):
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
        for path in builds_dir().glob("*.json"):
            try:
                if path.is_symlink():
                    continue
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
                revalidate_ownership: OwnershipCheck | None = None) -> dict[str, Any]:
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
                         revalidate_ownership=revalidate_ownership)


def _register(code: str, lane: str, execute: bool,
              expected: storage.Snapshot, *,
              admitted_mist_site_id: str | None = None,
              owned_mist_site_ids: list[str] | None = None,
              expected_orchestrator_claims: list[dict[str, Any]] | None = None,
              revalidate_ownership: OwnershipCheck | None = None) -> dict[str, Any]:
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
    build_id = uuid.uuid4().hex
    started = datetime.now(timezone.utc)
    stamp = started.strftime("%Y%m%dT%H%M%SZ")
    out_dir = builds_dir() / f"{code}-{stamp}"
    if out_dir.exists():  # two builds in the same second must not collide
        out_dir = builds_dir() / f"{code}-{stamp}-{build_id[:8]}"
    record: dict[str, Any] = {
        "build_id": build_id,
        "code": code,
        "lane": lane,
        "status": "running",
        "dry_run": not execute,
        "started_utc": started.isoformat(),
        "finished_utc": None,
        "stages": [
            {"name": name, "status": "pending", "ok": None,
             "summary": "", "artifacts": []}
            for name in stages_for_lane(lane)
        ],
        "artifacts": [],
        "error": None,
        # internal only — public_view() never projects this key
        "out_dir": str(out_dir),
        "site_instance_id": _site_instance_id(code),
    }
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
        args=(build_id, expected, revalidate_ownership),
        daemon=True,
        name=f"site-build-{code}-{build_id[:8]}",
    ).start()
    return snapshot


# --------------------------------------------------------------- running
def _run_build(build_id: str, expected: storage.Snapshot,
               revalidate_ownership: OwnershipCheck | None = None) -> None:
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
    if record["stages"]:
        try:
            _update(build_id, lambda rec: rec["stages"][0].update(status="running"))
        except (OSError, ValueError) as exc:
            _fail_in_memory(
                build_id, f"build registry could not be updated: {exc}")
            return

    def on_stage(result: StageResult) -> None:
        """One stage finished: record it, arm the next, persist."""
        def mutate(rec: dict[str, Any]) -> None:
            for index, stage in enumerate(rec["stages"]):
                if stage.get("name") != result.name:
                    continue
                stage["status"] = "ok" if result.ok else "failed"
                stage["ok"] = bool(result.ok)
                stage["summary"] = scrub(result.summary)
                stage["artifacts"] = list(result.artifacts)
                if not result.ok:
                    for later in rec["stages"][index + 1:]:
                        later["status"] = "skipped"
                elif index + 1 < len(rec["stages"]):
                    rec["stages"][index + 1]["status"] = "running"
                break
        _update(build_id, mutate)

    status = "ok"
    error: str | None = None
    artifacts: list[str] = []
    revalidation_rejected = False

    def before_dispatch() -> None:
        try:
            if revalidate_ownership is None or expected_orchestrator_claims is None:
                raise ValueError("Execution ownership revalidation failed: admission binding unavailable")
            revalidate_ownership(code, admitted_mist_site_id, expected_orchestrator_claims)
        except Exception as exc:
            raise _OwnershipRevalidationRejected(str(exc)) from exc

    def on_cleanup_preflight_refusal() -> None:
        update_cleanup_marker(
            data_dir() / "builds" / f"{build_id}.json",
            build_id=build_id, code=code,
            instance_id=record.get("site_instance_id"), out_dir=out_dir,
            expected=None, marker=None, stopped_before_dispatch=True)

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
            api_build_id=build_id,
            on_cleanup_preflight_refusal=(
                on_cleanup_preflight_refusal if not dry_run else None),
        )
        artifacts = list(report.get("artifacts") or [])
        if exit_code != 0:
            status = "failed"
    except ManifestError as exc:
        status = "failed"
        error = scrub(f"manifest rejected: {exc}")
    except _OwnershipRevalidationRejected as exc:
        status = "failed"
        error = scrub(f"ValueError: {exc}")
        revalidation_rejected = True
    except BaseException as exc:  # noqa: BLE001 - a dead thread must report
        status = "failed"
        error = scrub(f"{type(exc).__name__}: {exc}")

    def finalize(rec: dict[str, Any]) -> None:
        rec["status"] = status
        rec["artifacts"] = artifacts
        rec["error"] = error
        rec["finished_utc"] = _now()
        if revalidation_rejected:
            rec["ownership_revalidation_rejected_before_dispatch"] = True
        if status == "failed":
            for stage in rec["stages"]:
                if stage.get("status") in ("pending", "running"):
                    stage["status"] = "skipped"
            # pre-flight failures carry no failed stage: fall back to one
            if rec["error"] is None:
                rec["error"] = next(
                    (s["summary"] for s in rec["stages"]
                     if s.get("status") == "failed"),
                    "build failed",
                )

    try:
        _update(build_id, finalize)
    except (OSError, ValueError) as exc:
        _fail_in_memory(
            build_id, f"build registry could not be updated: {exc}",
            finalize=finalize)
