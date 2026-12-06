# Build API

The web app can run the deterministic site-build pipeline for any saved site, in-process, from a button.

## Endpoints

### `POST /api/build`

Body: `{"code": "RVB1"}` **or** `{"index": 0}` (index follows the same code-sorted order as `GET /api/sites`), plus optional `"lane": "wizard" | "preconfig_ztp"`.

- Kicks a background in-process pipeline run for that site's saved manifest and returns `{"build_id": "..."}` immediately.
- `409` if a build for the same site is already running (the first one wins; you can build again once it finishes).
- `404` unknown site; `422` malformed body or unknown lane.

### `GET /api/build/{build_id}`

Returns the whitelisted public view:

- `status`: `running | ok | failed`
- `lane`, `dry_run`, `code`
- `stages`: name-by-name `status` (`running|ok|failed|skipped`), `ok`, `summary`, artifact names — live while running
- `artifacts`: full artifact filename list on completion
- `started_utc` / `finished_utc`, `error` (secret-scrubbed)

Registry entries persist under `DATA_DIR/builds/<build_id>.json` and artifacts under `DATA_DIR/builds/<code>-<timestamp>/`, so status survives an app restart. `out_dir` is never exposed, and every response passes a scrubber that blanks env secret values and `Bearer`/`key=value` patterns before anything is returned.

## The button is honestly labeled "dry run"

The pipeline's `--execute` flag has never performed live API calls — every stage currently produces artifacts only (that predates the button; tracked as follow-up). Rather than print "Build" and fake execution, the UI button is labeled **Build (dry run)** and the build report records `dry_run: true`. Everything the pipeline *can* do today — every artifact, plan, payload, and stage-by-stage status — is produced and surfaced; the moment stages gain real execution, the label changes.

## UI

Per-site **Build (dry run)** button in the saved-sites actions (next to the test/validate button). A confirm dialog precedes the run; the status panel polls once per second (bounded at ~120 tries) showing stage-by-stage progress, the artifact list on completion, or the scrubbed error on failure.
