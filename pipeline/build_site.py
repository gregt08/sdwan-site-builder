"""CLI driver: ``python -m pipeline.build_site --manifest M --out DIR``.

Runs the lane's stages in order against one manifest and writes, in a dry
run: ``out/plan.json`` (the BuildContext), one artifact file per stage
step, and ``out/report.json`` (final per-stage results).

:func:`run_build` is the in-process core both this CLI and the web app's
Build button (issue #31) share: the app imports it directly so a site
build runs inside the server thread with no subprocess.

The default stage set follows the manifest's ``deployment_lane`` (issue
#19): ``wizard`` = the proven run order plus ``eve_start`` (the scripted
lab boot); ``preconfig_ztp`` = every stage in ``STAGE_ORDER`` MINUS the
out-of-lane opt-ins (2026-12-09 ZTP lane redesign: ``preconfig_ztp``
stages at discovery — right after ``ecv_register``, before approval —
and ``appliance_upgrade`` is ``--stages``-only).  ``--lane`` overrides
the manifest; ``--stages`` always selects explicit stages in any lane.

Examples::

    python -m pipeline.build_site --manifest site.json --out out/SPR1 \
        --source-lab /path/Yoder-Taylor.unl --dry-run
    python -m pipeline.build_site --manifest site.json --out out \
        --stages orch_deploy,verify

Dry-run is the default (and the only mode exercised by the test suite):
the stage HTTP shim raises ``NetworkDisabled`` on any attempt to reach
the network.  ``--execute`` flips the flag for live stages (issue #33
chunks 2+): the provider registry is built once from env (missing
credentials abort pre-flight with a named ``config-missing`` error),
execute implies stop-on-failure, and every dispatched call is recorded
in the per-stage call ledger, flattened into ``report.json`` after
EVERY stage (so a hard crash still leaves an exact record).
``run_build(dry_run=False)`` is the in-process core for that too; the
app wires its Build button through it (execute flag lands in chunk 10).
Dry-run safety additionally rests on stages staying pure, which the
autouse socket-block fixture in tests/pipeline/conftest.py enforces.

``--seed PATH`` (default: the repo's ``data/seed.json``; ``none``
disables) guards CLI builds against taken site codes and occupied
subnets — the same business rules the app applies at save time.  Golden
replays of already-built sites (e.g. SPR1) pass ``--seed none``.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

from app import storage

from .ctx import BuildContext
from .manifest import LANES, ManifestError, load_manifest
from .stages import STAGE_ORDER, StageIO, StageResult, load_stage, stages_for_lane

#: Business-rule seed (taken codes + occupied subnets), same data the
#: app uses at save time.  Kept in-repo so CLI builds fail closed.
DEFAULT_SEED = Path(__file__).resolve().parents[1] / "data" / "seed.json"


def _seed_errors(manifest: dict[str, Any], seed_path: str | None
                 ) -> list[str]:
    """Taken-code / occupied-subnet guard for CLI builds.

    Mirrors the app's save-time rules (app/validate.py + data/seed.json).
    ``--seed none`` disables the guard (golden replays of built sites).
    Structural manifest validation has already run by call time.
    """
    if not seed_path or seed_path.lower() == "none":
        return []
    try:
        seed = json.loads(Path(seed_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"seed file unreadable: {exc}"]
    errors: list[str] = []
    code = str(manifest.get("site", {}).get("code", ""))
    for taken in seed.get("taken_codes", []):
        if code == str(taken):
            errors.append(f"site.code: '{code}' is already taken")
            break
    try:
        lan = ipaddress.ip_network(str(manifest.get("lan", {}).get("cidr")))
    except ValueError:
        return errors  # structural validation already flagged it
    for entry in seed.get("subnets", []):
        try:
            occupied = ipaddress.ip_network(str(entry.get("cidr")))
        except ValueError:
            continue
        if lan.overlaps(occupied):
            errors.append(
                f"lan.cidr: {lan} overlaps {occupied} ({entry.get('label')})"
            )
    return errors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m pipeline.build_site",
        description="Manifest-driven SD-WAN site build (dry-run by default).",
    )
    parser.add_argument("--manifest", required=True,
                        help="path to a schema-v2 manifest JSON")
    parser.add_argument("--source-lab", default=None,
                        help="source EVE .unl (default: template for deployment type)")
    parser.add_argument("--out", required=True,
                        help="output directory; saved-site execute requires a new "
                             "DATA_DIR/builds/CODE-<name> directory")
    parser.add_argument("--stages", default=None,
                        help=f"comma-list of stages to run (default: the "
                             f"lane's set; wizard: "
                             f"{','.join(stages_for_lane('wizard'))}; "
                             f"preconfig_ztp: every stage in "
                             f"{','.join(stages_for_lane('preconfig_ztp'))})")
    parser.add_argument("--lane", default=None,
                        help=f"deployment lane override: {', '.join(LANES)} "
                             f"(wins over the manifest's deployment_lane; "
                             f"default: the manifest's value)")
    parser.add_argument("--dry-run", dest="dry_run", action="store_true",
                        default=True,
                        help="refuse all network I/O (default)")
    parser.add_argument("--execute", dest="dry_run", action="store_false",
                        help="flip dry_run off for live stages (execute "
                             "implies stop-on-failure and requires the "
                             "ORCH_*/MIST_* env; every call is recorded "
                             "in report.json)")
    parser.add_argument("--seed", default=str(DEFAULT_SEED),
                        help="seed file for taken-codes/occupied-subnets "
                             "guard (default: repo data/seed.json; "
                             "'none' disables, for historical replays)")
    return parser


def _select_stages(raw: str | None, lane: str) -> list[str]:
    """Stage names to run: the lane's default set, or ``--stages``.

    The lane default comes from :func:`stages_for_lane`, so the ``wizard``
    lane keeps the proven run order plus ``eve_start`` (golden assertion)
    while ``preconfig_ztp`` adds the two declarative stages.  An explicit
    ``--stages`` list may name ANY stage in ANY lane (ratified #19 design).
    """
    if not raw:
        return list(stages_for_lane(lane))
    requested = [name.strip() for name in raw.split(",") if name.strip()]
    unknown = [name for name in requested if name not in STAGE_ORDER]
    if unknown:
        raise SystemExit(
            f"unknown stage(s): {', '.join(unknown)}; "
            f"choose from {', '.join(STAGE_ORDER)}"
        )
    # Keep canonical execution order regardless of how the user typed them.
    return [name for name in STAGE_ORDER if name in requested]


class SeedGuardError(ValueError):
    """Raised by :func:`run_build` when the seed guard rejects a manifest.

    Carries the individual problem lines so the CLI can print them
    exactly the way it always has.
    """

    def __init__(self, problems: list[str]) -> None:
        self.problems = list(problems)
        super().__init__("; ".join(problems))


def run_build(
    manifest_path: str | Path,
    out_dir: str | Path,
    *,
    lane: str | None = None,
    stages: str | None = None,
    dry_run: bool = True,
    source_lab: str | Path | None = None,
    seed_path: str | None = str(DEFAULT_SEED),
    on_stage: Callable[[StageResult], None] | None = None,
    stop_on_failure: bool = False,
    echo: bool = True,
    expected: storage.Snapshot | None = None,
    admitted_mist_site_id: str | None = None,
    owned_mist_site_ids: list[str] | None = None,
    before_dispatch: Callable[[], None] | None = None,
    revalidate_resources: Callable[[dict[str, Any]], None] | None = None,
    standalone_entry: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Run the pipeline in-process; returns ``(exit_code, report)``.

    Shared core behind the CLI (above) and the web app's Build button
    (issue #31): no subprocess, same stages, same ``report.json``.

    Pre-flight problems raise BEFORE any stage runs:

    * :class:`ManifestError` — schema validation failed (exit code 2),
    * :class:`SeedGuardError` — taken code / occupied subnet (exit 2),
    * ``ValueError`` — unknown deployment lane (exit 2).

    Stage-level failures never raise: each lands in ``report["stages"]``
    with ``ok: False`` and the run continues (exit code 1) — the CLI's
    historical behaviour.  With ``stop_on_failure=True`` the run stops at
    the first failed stage and the remaining stage names go into
    ``report["stages_skipped"]`` (the app's status endpoint uses this).

    ``on_stage(result)`` fires after every executed stage — the app turns
    that into live per-stage status.  ``echo=False`` silences the
    per-stage CLI lines (the server gets the status endpoint instead).
    ``before_dispatch()`` revalidates execute ownership after HTTP setup
    and before any stage is loaded; failures propagate as pre-flight errors.

    Execute mode (``dry_run=False``, issue #33 chunk 2):

    * The provider registry is built ONCE from env before any stage runs
      (:meth:`pipeline.http.ExecuteHttp.from_env`); missing credentials
      raise a pre-flight :class:`pipeline.http.ConfigMissingError` before
      a single byte is written.  Stages never read env themselves.
    * ``stop_on_failure`` is forced True — execute never continues past
      a failed stage, whatever the caller passed.
    * Every dispatched call is recorded in the ledger and flattened into
      ``report["calls"]`` with ``landed_calls`` / ``failed_calls`` counts
      (execute-only keys; dry-run reports stay byte-identical).
    * ``report.json`` is re-written after EVERY stage, so a hard crash
      mid-site still leaves an exact record of the calls that landed.
    """
    path = Path(manifest_path).resolve()
    root = storage.site_root(path)
    # Saved sites are keyed by filename. Standalone exports need a schema
    # read to discover their code before taking the corresponding lock.
    code = (path.stem if path.parent.name == "sites"
            else load_manifest(path)["site"]["code"])
    resource_admission_required = False
    with storage.guard(root, code):
        manifest = load_manifest(path)
        if manifest["site"]["code"] != code:
            raise storage.SiteConflict("manifest site code changed or mismatched")
        snapshot = storage.Snapshot.read(path, code)
        if expected is not None and expected != snapshot:
            raise storage.SiteConflict(f"site {code} changed before build")

    seed_problems = _seed_errors(manifest, seed_path)
    if seed_problems:
        raise SeedGuardError(seed_problems)

    # --lane overrides the manifest's deployment_lane (validated in both
    # directions against LANES; normalize() already defaulted the field).
    effective_lane = lane if lane is not None else str(
        manifest.get("deployment_lane") or "preconfig_ztp"
    )
    if effective_lane not in LANES:
        raise ValueError(f"deployment_lane: must be one of: {', '.join(LANES)}")
    manifest["deployment_lane"] = effective_lane

    if standalone_entry and not dry_run:
        with storage.guard(root, code):
            snapshot.validate()
            with storage.guard(root, code, lifecycle=True):
                from app import instances
                resource_admission_required = (
                    instances.requires_rebuild_resource_admission(root, code))
                if resource_admission_required and effective_lane == "wizard":
                    raise ValueError(
                        "Retained-site execute only supports preconfig/ZTP; "
                        "use --lane preconfig_ztp."
                    )

    ctx = BuildContext.from_manifest(manifest, source_lab=source_lab,
                                     manifest_path=path,
                                     admitted_mist_site_id=admitted_mist_site_id,
                                     owned_mist_site_ids=owned_mist_site_ids)
    ctx.writeback_snapshot = snapshot
    from app.instances import legacy_instance_id
    if snapshot.instance is not None:
        try:
            instance = json.loads(snapshot.instance)
        except (ValueError, UnicodeDecodeError):
            instance = None
        if isinstance(instance, dict) and isinstance(instance.get("instance_id"), str):
            ctx.site_instance_id = instance["instance_id"] or None
    else:
        ctx.site_instance_id = legacy_instance_id(manifest.get("generated_utc"))

    if standalone_entry and not dry_run and ctx.code.upper() in {"SPR1", "SUN1"}:
        raise ValueError(
            "Standalone execute cannot verify reclaimed-code ownership; "
            "use the web execute entry point"
        )

    # Execute mode (issue #33 chunk 2): build the provider registry ONCE,
    # up front, from env — stages never read env themselves.  Missing
    # credentials are a pre-flight :class:`ConfigMissingError` raised
    # before anything is written.  The import is lazy so a dry run never
    # even loads ``pipeline.http``.
    execute_http = None
    if not dry_run:
        from .http import CallLedger, ExecuteHttp

        execute_http = ExecuteHttp.from_env(CallLedger())
        # Execute always stops at the first failed stage: half-applied
        # live changes must never continue blindly (plan §4 — the app
        # already passes stop_on_failure=True; the CLI gets it here).
        stop_on_failure = True

    if standalone_entry and not dry_run:
        try:
            from fastapi import HTTPException
            from app import builds, main
        except Exception:
            raise ValueError("Execution ownership admission unavailable") from None
        try:
            admitted, claims = main._execute_code_admission(code)
            if resource_admission_required:
                main._rebuild_resource_admission(code, manifest)
            ctx.admitted_mist_site_id = admitted
            ctx.owned_mist_site_ids = tuple(sorted(builds.instance_mist_site_ids(code)))
        except HTTPException as exc:
            raise ValueError(f"Execution admission failed: {exc.detail}") from None
        except Exception:
            raise ValueError("Execution ownership admission unavailable") from None

        prior_before_dispatch = before_dispatch

        def revalidate_standalone_ownership() -> None:
            try:
                main._execute_code_revalidation(code, admitted, claims)
            except ValueError:
                raise
            except Exception:
                raise ValueError("Execution ownership revalidation unavailable") from None
            if prior_before_dispatch is not None:
                prior_before_dispatch()

        before_dispatch = revalidate_standalone_ownership
        prior_resource_check = revalidate_resources

        if resource_admission_required:
            def revalidate_standalone_resources(
                    dispatched_manifest: dict[str, Any]) -> None:
                main._execute_resource_revalidation(code, dispatched_manifest)
                if prior_resource_check is not None:
                    prior_resource_check(dispatched_manifest)

            revalidate_resources = revalidate_standalone_resources

    saved_standalone = (
        standalone_entry and not dry_run
        and path == (builds.data_dir() / "sites" / f"{code}.json").resolve()
    )
    out_path = Path(out_dir)
    if not saved_standalone:
        out_path.mkdir(parents=True, exist_ok=True)
        io = StageIO(dry_run=dry_run, out_dir=out_path, http=execute_http)
        plan_artifact = io.write_json("plan.json", ctx.to_plan())

    results: list[StageResult] = []
    skipped: list[str] = []
    stopped = False

    def _write_report() -> dict[str, Any]:
        """Snapshot the run so far as report.json (incremental, §4).

        Re-written after EVERY stage so a hard crash mid-site still leaves
        an exact record of which calls landed.  Dry-run reports keep the
        historical key set byte-identically; the flattened call ledger and
        its counts are execute-only keys.
        """
        report: dict[str, Any] = {
            "site": ctx.code,
            "name": ctx.name,
            "deployment_type": ctx.deployment_type,
            "deployment_lane": ctx.lane,
            "dry_run": dry_run,
            "stages_run": [result.name for result in results],
            "stages": [result.as_dict() for result in results],
            "stages_skipped": skipped,
            "artifacts": [plan_artifact] + [
                artifact
                for result in results
                for artifact in result.artifacts
            ],
            "ok": all(result.ok for result in results) and not skipped,
        }
        if not dry_run:
            calls = list(io.calls)
            report["calls"] = calls
            report["landed_calls"] = sum(
                1 for record in calls if record.get("ok") is True)
            report["failed_calls"] = sum(
                1 for record in calls if record.get("ok") is False)
        io.write_json("report.json", report)
        return report

    with ExitStack() as lease:
        with storage.guard(root, code):
            snapshot.validate()
            lease.enter_context(storage.guard(root, code, lifecycle=True))
        if not dry_run and before_dispatch is not None:
            before_dispatch()
        if not dry_run and revalidate_resources is not None:
            revalidate_resources(manifest)
        selected_stages = _select_stages(stages, ctx.lane)
        record = None
        if saved_standalone:
            with storage.guard(root, code):
                snapshot.validate()
                record = builds.register_standalone(
                    code, ctx.lane, out_path, ctx.site_instance_id, selected_stages)
            out_path = Path(record["out_dir"])
        try:
            if saved_standalone:
                io = StageIO(dry_run=False, out_dir=out_path, http=execute_http)
                plan_artifact = io.write_json("plan.json", ctx.to_plan())
            for name in selected_stages:
                if stopped:
                    skipped.append(name)
                else:
                    calls_before = len(io.calls)
                    try:
                        module = load_stage(name)
                        result = module.run(ctx, io)
                    except Exception as exc:  # stage bugs must not abort the report
                        result = StageResult(name, False, [],
                                             f"{type(exc).__name__}: {exc}")
                    if not result.calls:
                        result.calls = io.calls[calls_before:]
                    results.append(result)
                    if echo:
                        status = "ok" if result.ok else "FAILED"
                        print(f"[{status}] {result.name}: {result.summary}")
                    if on_stage is not None:
                        on_stage(result)
                    if not result.ok and stop_on_failure:
                        stopped = True
                report = _write_report()
                if record is not None and name not in skipped:
                    builds.record_stage(record, result)
                    builds._persist(record, durable=True)
            report = _write_report()
            if record is not None:
                if report["ok"]:
                    from app import instances
                    devices = builds._replacement_build_devices(record, report)
                    if devices:
                        with storage.guard(root, code):
                            instances.remember_replacement_devices(
                                root, code, str(record["site_instance_id"]),
                                record["build_id"], devices)
                builds.finish_record(record, "ok" if report["ok"] else "failed",
                                     list(report["artifacts"]), None)
                builds._persist(record, durable=True)
        except BaseException as exc:
            if record is not None:
                if results:
                    builds.record_stage(record, results[-1])
                artifacts = (["plan.json"] if (out_path / "plan.json").is_file() else [])
                artifacts.extend(artifact for result in results
                                 for artifact in result.artifacts)
                builds.finish_record(record, "failed", artifacts, builds.scrub(
                    f"{type(exc).__name__}: {exc}"))
                builds._persist(record, durable=True)
            raise

    return (0 if report["ok"] else 1), report


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Lazy: the dry-run CLI path never loads pipeline.http at all.
    from .http import ConfigMissingError
    try:
        exit_code, report = run_build(
            args.manifest,
            args.out,
            lane=args.lane,
            stages=args.stages,
            dry_run=args.dry_run,
            source_lab=args.source_lab,
            seed_path=args.seed,
            standalone_entry=True,
        )
    except ManifestError as exc:
        print(f"manifest rejected: {exc}", file=sys.stderr)
        for field, messages in sorted(exc.errors.items()):
            for message in messages:
                print(f"  {field}: {message}", file=sys.stderr)
        return 2
    except ConfigMissingError as exc:
        # names the missing env VARS only — never a value
        print(f"execute mode unavailable: {exc}", file=sys.stderr)
        return 2
    except SeedGuardError as exc:
        print("manifest rejected by seed guard "
              "(--seed none only for historical replays):", file=sys.stderr)
        for problem in exc.problems:
            print(f"  {problem}", file=sys.stderr)
        return 2
    except ValueError as exc:  # bad --lane (unknown --stages SystemExit passes)
        print(str(exc), file=sys.stderr)
        return 2
    print(f"report: {Path(args.out) / 'report.json'} "
          f"({'ok' if report['ok'] else 'FAILED'})")
    return exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
