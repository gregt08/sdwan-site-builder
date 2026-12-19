"""Offline operator reconciliation of retained R9a cleanup evidence."""
from __future__ import annotations

import argparse
import json

from app import builds, instances, storage
from app.validate import CODE_RE
from pipeline.ctx import BuildContext
from pipeline.stages.ecv_register import _cleanup_evidence, _reconcile_cleanup_locked


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("code")
    parser.add_argument("build_id")
    parser.add_argument("--attest", action="store_true")
    parser.add_argument("--operator", default="")
    parser.add_argument("--id", action="append", default=[])
    parser.add_argument("--tag", action="append", default=[])
    args = parser.parse_args()
    if not CODE_RE.fullmatch(args.code) or not builds.BUILD_ID_RE.fullmatch(args.build_id):
        parser.error("invalid site code or build ID")
    root = builds.data_dir()
    path = root / "sites" / f"{args.code}.json"
    try:
        with storage.guard(root, args.code):
            with storage.guard(root, args.code, lifecycle=True):
                manifest = json.loads(path.read_text(encoding="utf-8"))
                ctx = BuildContext.from_manifest(manifest, manifest_path=path)
                instance = instances.read_instance(root, args.code)
                ctx.site_instance_id = (instance["instance_id"] if instance else
                                        instances.legacy_instance_id(manifest.get("generated_utc")))
                if ctx.code != args.code or not ctx.site_instance_id:
                    raise ValueError("saved site instance is unavailable")
                evidence = _cleanup_evidence(ctx)
                matches = [value for record, value in evidence.items()
                           if record.stem == args.build_id]
                if len(matches) != 1:
                    raise ValueError("no matching cleanup evidence for this site instance")
                print(json.dumps(matches[0], indent=2, sort_keys=True))
                if args.attest:
                    _reconcile_cleanup_locked(ctx, args.build_id, ids=args.id,
                                              tags=args.tag, operator=args.operator)
                    print("Operator reconciliation recorded.")
                elif args.operator or args.id or args.tag:
                    raise ValueError("--operator, --id and --tag require --attest")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Reconciliation failed: {exc}\n")


if __name__ == "__main__":
    main()
