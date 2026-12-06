"""CLI driver: ``python -m pipeline.build_site --manifest M --out DIR``.

Runs the lane's stages in order against one manifest and writes, in a dry
run: ``out/plan.json`` (the BuildContext), one artifact file per stage
step, and ``out/report.json`` (final per-stage results).

:func:`run_build` is the in-process core both this CLI and the web app's
Build button (issue #31) share: the app imports it directly so a site
build runs inside the server thread with no subprocess.

The default stage set follows the manifest's ``deployment_lane`` (issue
#19): ``wizard`` = the proven seven-stage run, ``preconfig_ztp`` = every
stage in ``STAGE_ORDER`` (adds the EC preconfig YAML stage and the Mist
switch template).  ``--lane`` overrides the manifest; ``--stages`` always
selects explicit stages in any lane.

Examples::

    python -m pipeline.build_site --manifest site.json --out out/SPR1 \
        --source-lab /path/Yoder-Taylor.unl --dry-run
    python -m pipeline.build_site --manifest site.json --out out \
        --stages orch_deploy,verify

Dry-run is the default (and the only mode exercised by the test suite): the
stage HTTP shim raises ``NetworkDisabled`` on any attempt to reach the
network.  ``--execute`` flips the flag for future live stages — no stage
performs HTTP today, so it is currently a no-op (issue #6 review note);
dry-run safety additionally rests on stages staying pure, which the
autouse socket-block fixture in tests/pipeline/conftest.py enforces.

``--seed PATH`` (default: the repo's ``data/seed.json``; ``none``
disables) guards CLI builds against taken site codes and occupied
subnets — the same business rules the app applies at save time.  Golden
replays of already-built sites (e.g. SPR1) pass ``--seed none``.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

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
                        help="source EVE .unl (default: proven Yoder-Taylor lab)")
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument("--stages", default=None,
                        help=f"comma-list of stages to run (default: the "
                             f"lane's set; wizard: "
                             f"{','.join(stages_for_lane('wizard'))}; "
                             f"preconfig_ztp: every stage in "
                             f"{','.join(STAGE_ORDER)})")
    parser.add_argument("--lane", default=None,
                        help=f"deployment lane override: {', '.join(LANES)} "
                             f"(wins over the manifest's deployment_lane; "
                             f"default: the manifest's value)")
    parser.add_argument("--dry-run", dest="dry_run", action="store_true",
                        default=True,
                        help="refuse all network I/O (default)")
    parser.add_argument("--execute", dest="dry_run", action="store_false",
                        help="flip dry_run off for future live stages "
                             "(no stage performs HTTP yet)")
    parser.add_argument("--seed", default=str(DEFAULT_SEED),
                        help="seed file for taken-codes/occupied-subnets "
                             "guard (default: repo data/seed.json; "
                             "'none' disables, for historical replays)")
    return parser


def _select_stages(raw: str | None, lane: str) -> list[str]:
    """Stage names to run: the lane's default set, or ``--stages``.

    The lane default comes from :func:`stages_for_lane`, so the ``wizard``
    lane keeps the exact proven seven-stage run (golden assertion) while
    ``preconfig_ztp`` adds the two declarative stages.  An explicit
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
    """
    manifest = load_manifest(manifest_path)

    seed_problems = _seed_errors(manifest, seed_path)
    if seed_problems:
        raise SeedGuardError(seed_problems)

    # --lane overrides the manifest's deployment_lane (validated in both
    # directions against LANES; normalize() already defaulted the field).
    effective_lane = lane if lane is not None else str(
        manifest.get("deployment_lane") or "wizard"
    )
    if effective_lane not in LANES:
        raise ValueError(f"deployment_lane: must be one of: {', '.join(LANES)}")
    manifest["deployment_lane"] = effective_lane

    ctx = BuildContext.from_manifest(manifest, source_lab=source_lab)
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    io = StageIO(dry_run=dry_run, out_dir=out_path)

    plan_artifact = io.write_json("plan.json", ctx.to_plan())

    results: list[StageResult] = []
    skipped: list[str] = []
    stopped = False
    for name in _select_stages(stages, ctx.lane):
        if stopped:
            # stop_on_failure: remaining stages are reported, never executed
            skipped.append(name)
            continue
        try:
            module = load_stage(name)
            result = module.run(ctx, io)
        except Exception as exc:  # stage bugs must not abort the report
            result = StageResult(name, False, [],
                                 f"{type(exc).__name__}: {exc}")
        results.append(result)
        if echo:
            status = "ok" if result.ok else "FAILED"
            print(f"[{status}] {result.name}: {result.summary}")
        if on_stage is not None:
            on_stage(result)
        if not result.ok and stop_on_failure:
            stopped = True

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
    io.write_json("report.json", report)
    return (0 if report["ok"] else 1), report


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        exit_code, report = run_build(
            args.manifest,
            args.out,
            lane=args.lane,
            stages=args.stages,
            dry_run=args.dry_run,
            source_lab=args.source_lab,
            seed_path=args.seed,
        )
    except ManifestError as exc:
        print(f"manifest rejected: {exc}", file=sys.stderr)
        for field, messages in sorted(exc.errors.items()):
            for message in messages:
                print(f"  {field}: {message}", file=sys.stderr)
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
