"""CLI driver: ``python -m pipeline.build_site --manifest M --out DIR``.

Runs the seven stages in order against one manifest and writes, in a dry run:
``out/plan.json`` (the BuildContext), one artifact file per stage step, and
``out/report.json`` (final per-stage results).

Examples::

    python -m pipeline.build_site --manifest site.json --out out/SPR1 \
        --source-lab /path/Yoder-Taylor.unl --dry-run
    python -m pipeline.build_site --manifest site.json --out out \
        --stages orch_deploy,verify

Dry-run is the default (and the only mode exercised by the test suite): the
stage HTTP shim raises ``NetworkDisabled`` on any attempt to reach the
network.  ``--execute`` flips the flag for a future live run — live execution
is out of scope for issue #6 and never performed here.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .ctx import BuildContext
from .manifest import ManifestError, load_manifest
from .stages import STAGE_ORDER, StageIO, StageResult, load_stage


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
                        help=f"comma-list of stages to run "
                             f"(default: all in order: {','.join(STAGE_ORDER)})")
    parser.add_argument("--dry-run", dest="dry_run", action="store_true",
                        default=True,
                        help="refuse all network I/O (default)")
    parser.add_argument("--execute", dest="dry_run", action="store_false",
                        help="allow live HTTP (not exercised by tests)")
    return parser


def _select_stages(raw: str | None) -> list[str]:
    if not raw:
        return list(STAGE_ORDER)
    requested = [name.strip() for name in raw.split(",") if name.strip()]
    unknown = [name for name in requested if name not in STAGE_ORDER]
    if unknown:
        raise SystemExit(
            f"unknown stage(s): {', '.join(unknown)}; "
            f"choose from {', '.join(STAGE_ORDER)}"
        )
    # Keep canonical execution order regardless of how the user typed them.
    return [name for name in STAGE_ORDER if name in requested]


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
    except ManifestError as exc:
        print(f"manifest rejected: {exc}", file=sys.stderr)
        for field, messages in sorted(exc.errors.items()):
            for message in messages:
                print(f"  {field}: {message}", file=sys.stderr)
        return 2

    ctx = BuildContext.from_manifest(
        manifest, source_lab=args.source_lab
    )
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    io = StageIO(dry_run=args.dry_run, out_dir=out_dir)

    plan_artifact = io.write_json("plan.json", ctx.to_plan())

    results: list[StageResult] = []
    for name in _select_stages(args.stages):
        try:
            module = load_stage(name)
            result = module.run(ctx, io)
        except Exception as exc:  # stage bugs must not abort the report
            result = StageResult(name, False, [],
                                 f"{type(exc).__name__}: {exc}")
        results.append(result)
        status = "ok" if result.ok else "FAILED"
        print(f"[{status}] {result.name}: {result.summary}")

    report: dict[str, Any] = {
        "site": ctx.code,
        "name": ctx.name,
        "deployment_type": ctx.deployment_type,
        "dry_run": args.dry_run,
        "stages_run": [result.name for result in results],
        "stages": [result.as_dict() for result in results],
        "artifacts": [plan_artifact] + [
            artifact
            for result in results
            for artifact in result.artifacts
        ],
        "ok": all(result.ok for result in results),
    }
    io.write_json("report.json", report)
    print(f"report: {out_dir / 'report.json'} "
          f"({'ok' if report['ok'] else 'FAILED'})")
    return 0 if report["ok"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
