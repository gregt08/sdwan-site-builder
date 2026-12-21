# Build API

The web app can run the deterministic site-build pipeline for any saved site, in-process, from a button — in two modes (issue #33 chunk 10):

- **dry run** (default): artifacts only, zero network.
- **execute**: the same manifest through the live stage wiring — real API calls to the Aruba EdgeConnect Orchestrator and Mist clouds, an SSH upload of the transformed lab to the EVE-NG server, a **scripted boot of that lab via the EVE web API** (the `eve_start` stage: staggered node starts, and every EC-V / vEX console must reach a login prompt before the run proceeds), and then the **scripted EC-V registration** (the `ecv_register` stage: each EC-V's console is driven through `system registration <key> "<account>" <group> <TAG>` with the derived `CODE-EC0n` site tag, and Orchestrator discovery is polled until rows carrying those tags appear).

## Endpoints

### `POST /api/build`

Body: `{"code": "RVB1"}` **or** `{"index": 0}` (index follows the same code-sorted order as `GET /api/sites`), plus optional `"lane": "wizard" | "preconfig_ztp"` and optional `"execute": true | false` (default `false`).

- Kicks a background in-process pipeline run for that site's saved manifest and returns `{"build_id": "..."}` immediately.
- `409` if a build for the same site is already running, whatever the mode (the first one wins; you can build again once it finishes).
- `404` unknown site; `422` malformed body or unknown lane.

**Retained-site Execute lane.** A saved site whose validated instance has a
completed retirement and no verified replacement can be rebuilt only with
`preconfig_ztp` (preconfig/ZTP). An Execute request selecting `wizard` is
rejected before dispatch with guidance to use preconfig/ZTP. This check uses
the saved instance and teardown evidence, not the site-list lifecycle label or
failed build records; an incomplete retry does not make wizard Execute
available. Dry runs and ordinary wizard builds are unchanged.

**Execute mode (`"execute": true`)** runs `run_build(..., dry_run=False)`: every stage dispatches its live calls after its artifacts are written. Before a thread is spawned the endpoint pre-flights the env contract — a missing credential answers:

```json
HTTP 422
{"detail": "config-missing: provider 'orch' needs ORCH_HOST, ORCH_API_KEY set in the environment before execute mode can run"}
```

The detail names the missing vars and never carries a value. Zero stages are dispatched in that case — no build record exists at all. The pre-flight mirrors exactly what `run_build(dry_run=False)` enforces (the same var sets: `pipeline.http.build_providers` for orch/mist, plus the two `EVE_*` gates — the ssh vars `eve_lab` needs and the web-API vars `eve_start` needs). The two paths fail differently, though: called directly (a bare `run_build(dry_run=False)` inside the app), an unset `EVE_*` surfaces as a failed `eve_lab`/`eve_start` stage in the build record with the later stages skipped — while this endpoint's 422 pre-empts that before any stage runs. Either way nothing live is dispatched without the env.

**Appliance tags (execute only).** Execute-mode appliance approval matches each EC-V by its *Cloud Portal tag*, never by serial — a fresh EC-V reports serial `000000000000` until the portal registers it, so a serial can never be staged ahead of time (issue #33 chunk-3 contract). **[Amended 2026-12-07: no manual tag entry]** tags DEFAULT to the site-code convention **`CODE-EC01` / `CODE-EC02`** (exactly what the scripted EC-V registration assigns); the site-form tag fields prefill those defaults, and a manifest with no `appliance_tags` at all derives them at execute time (app pre-flight, `orch_group`, and `preconfig_ztp` all derive identically — an explicit value always overrides). Tags are not secrets — they are written into records/reports by design. The 422 below is now reachable only when a manifest carries **no usable site code** to derive from (e.g. a v1 legacy record) — still before any stage dispatches:

```json
HTTP 422
{"detail": "execute needs per-appliance Cloud Portal tags for ec01, ec02 — fresh EC-Vs are matched by TAG, not serial ... and no site code was available to derive the default CODE-ECn tag. Fix the site code and execute again; a dry run needs no tags (docs/build-api.md)"}
```

Dry-run is **never** gated on tags: `appliance_tags` is an execute-only manifest key, and a site saved without tags produces a byte-identical manifest to before (the key is simply absent, not null — derivation happens at execute time only, so dry-run bytes never change).

### `GET /api/build/{build_id}`

Returns the whitelisted public view — identical shape for both modes:

- `status`: `running | ok | failed`
- `lane`, `dry_run` (`false` = execute), `code`
- `stages`: name-by-name `status` (`running|ok|failed|skipped`), `ok`, `summary`, artifact names — live while running
- `artifacts`: full artifact filename list on completion
- `started_utc` / `finished_utc`, `error` (secret-scrubbed)

Registry entries persist under `DATA_DIR/builds/<build_id>.json` and artifacts under `DATA_DIR/builds/<code>-<timestamp>/`, so status survives an app restart. `out_dir` is never exposed, and every response passes a scrubber that blanks env secret values and `Bearer`/`key=value` patterns before anything is returned. In execute mode the same whitelist applies — the per-call ledger (calls, response ids) lives in the on-disk `report.json`, not the API response.

### `GET /api/builds/latest/{code}`

The **View status** lookup — re-open a site's run at any time, from any page state (after a reload, after navigating away, an hour into a long execute build):

- `200` `{build_id, status, execute, dry_run, started}` — the site's newest build. A live run answers from the in-memory registry first (`status: "running"`); otherwise the newest persisted record for the code is answered, ordered by the stored `started_utc` stamp (no mtimes). The scan reads the write-through registry records (`<build_id>.json`) — not the artifact dirs: `report.json` carries no `build_id`, while the record is the same source `GET /api/build/{id}` reads.
- `404` `{"detail": "no builds for site '<code>'"}` when the site has never been built.

The view is a fixed five-key whitelist — no stage summaries, no env values, no paths, same scrub discipline as `GET /api/build/{id}`. A registered-but-unresolved id is a plain 404; corrupt or foreign files in the registry are never served. The UI uses it to re-attach the existing 1s poll loop for a running build, or to render the finished panel directly.

## Execute env requirements

Execute mode reads its provider config from the environment (docker-compose passes all of these through); any missing var is a named 422 before a build starts:

| Provider | Vars | Used by |
|---|---|---|
| Orchestrator | `ORCH_HOST`, `ORCH_API_KEY` | orch_group, orch_deploy, preconfig_ztp, orch_extras, **ecv_register** (portal config + discovery poll) |
| Mist | `MIST_TOKEN`, `MIST_ORG_ID` | mist_site, mist_switch_template |
| EVE (SSH) | `EVE_HOST`, `EVE_SSH_USER`, `EVE_SSH_KEY` | eve_lab (first stage in both lanes), **ecv_register** (console-port `ps` read) |
| EVE (web API) | `EVE_HOST`, `EVE_API_USER`, `EVE_API_PASS` | eve_start (boots the uploaded lab; both lanes) |

`CLOUD_PORTAL_ACCOUNT_KEY` is **fetched, not configured**: `ecv_register` reads it in-process from `GET /gms/rest/spPortal/config` right before use and sets it into the environment itself, so the existing scrubber blanks it from every downstream record. Compose passes the variable through only so an operator *may* pre-seed it; the stage's fetch overwrites whatever is present, and the value never reaches a record, summary, artifact, or log either way.

`EVE_SSH_KEY` is a path to the private key inside the container; the key value is only ever read by paramiko at connect time and never reaches a record, summary, or log line. `EVE_API_USER` / `EVE_API_PASS` are the EVE web-API login (the dedicated API identity, sourced once from the operator vault — the container never reads the vault itself); the password rides the in-process login body only, and the session cookies it buys live in memory for the duration of the stage — cookie *names* appear in the execute artifact, cookie *values* never reach a record, summary, or log line. The EVE host presents a self-signed certificate: TLS verification is disabled for the EVE web API only, as a documented lab-only exception (it is never disabled for the Orchestrator or Mist).

## The `ecv_register` stage (EC-V activation 2/2)

Runs in **both lanes**, right after `eve_start`, before `orch_group` (approval needs discovery, and discovery needs registration). Per appliance:

1. `GET /gms/rest/spPortal/config` — in-process only; `registration.key` / `registration.account` never recorded.
2. Console login (`admin`/`admin` factory; two attempts, then a loud refusal — no guessing), `show system registration` pre-check (skip every write when the expected tag is already set), `configure terminal`, `system registration <KEY> "<Account Name>" <group> <TAG>` — the tag is the derived `CODE-EC0n` value and rides LAST — then `write memory` and a redacted verify (`show system registration` **echoes the key**: its output is never recorded verbatim, only booleans).
3. Poll `GET /gms/rest/appliance/discovered` (15 s cadence, 10-minute shared budget) until each appliance's row shows `applianceInfo.site == TAG` with a real serial. A fresh EC-V reports serial `000000000000` until the Cloud Portal assigns one — such rows are seen but **never treated as success**.

**Discovery-poll side effect:** every `GET /appliance/discovered` triggers a server-side discovery refresh before returning — a read with a documented side effect, acceptable at the 15 s poll cadence.

**Calibration caveat (first live run):** the tag mechanism — the console registration's Site argument becoming `applianceInfo.site` — is the operator-confirmed hypothesis (live-verified on approved rows: `Pittsgrove2` / `Orlando1` / `yoder`; the Orchestrator exposes no write that sets the field). The **first live `ecv_register` run is the end-to-end calibration**: if a discovered row's `applianceInfo.site` does not equal the derived tag, the stage **stops and reports the observed non-secret fields instead of approving**. Never approve through a calibration mismatch.

## Stop-on-failure semantics (execute)

Execute always stops at the first failed stage — half-applied live changes are never continued past blindly:

- The failed stage is reported `failed` with its scrubbed summary; every later stage is reported `skipped` and never dispatched.
- `report.json` in the build's artifact dir is re-written after EVERY stage (not just at the end), so a hard crash mid-site still leaves an exact record of which calls landed.
- Execute reports additionally carry the flattened call ledger: `calls` (every dispatched call in order: stage, provider, method, scrubbed path/params, status, `response_id`, scrubbed error), plus `landed_calls` / `failed_calls` counts. Dry-run reports keep the historical key set and stay byte-identical to pre-execute runs.
- `report["ok"]` is true only when every stage ran clean and nothing was skipped.

## UI

Per-site actions offer **Build (dry run)** (default; dispatches immediately — it writes artifacts only) and **Build & execute** (styled as a destructive action). Execute refuses to dispatch until the user confirms a dialog naming exactly what will happen:

> EXECUTE build for `<CODE>` — this performs REAL changes:
> live API calls to the Aruba EdgeConnect Orchestrator (group create, appliance approval + deployment, overlays, preconfigs, licensing); live API calls to the Mist cloud (site create, ECV registration, switch template + site vars); SSH upload of the transformed lab to the EVE-NG server, then a scripted boot of that lab via the EVE web API (staggered node starts; EC-V + vEX consoles must reach a login prompt before the run proceeds).
> This is NOT a dry run: real configuration will land on live systems. The run stops at the first failed stage. Continue?

The status panel is mode-aware (`<CODE> — build (execute)` vs `— build (dry run)`) and polls once per second (bounded at ~120 tries), showing stage-by-stage progress, the artifact list on completion, or the scrubbed error on failure — including the legible `config-missing` text if a credential disappears between pre-flight and thread start.

**View status (reopen a run).** Every saved row also carries a **View status** button next to the build buttons. The run panel used to be reachable only while you stayed on it — after a reload or a navigation there was no way to find a run again, so a long execute build was invisible the moment you walked away. The button asks `GET /api/builds/latest/{code}` server-side (never page state): a running build re-attaches the existing 1s poll loop, a finished one renders the final panel directly, and a site that has never been built gets a small inline "no builds yet for `<CODE>`" note instead of a modal. When the saved table renders, any row with a build running right now is relabeled **View status (running)** — fire-and-forget, corrected on the next refresh; the click always answers fresh from the server.

**Test runs were removed (issue #33 chunk 10).** The old `POST /api/sites/{code}/testrun` / `GET /api/testruns*` endpoints and their dispatch-queue helpers are gone: the flow duplicated the build button, produced no stage-level output, and a consumer check (repo grep + the deployed CT host: crontab, `/data/dispatch`, `/data/testruns`, `/opt` scripts) found no reader of the queue anywhere. The routes now 404.
