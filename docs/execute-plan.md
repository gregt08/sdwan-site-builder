# Issue #33 — Real execution (`--execute`) implementation plan

Repo: `sdwan-site-builder` @ acd90ea. READ-ONLY research; nothing in the repo was modified.
All live probing was GET/OPTIONS only (Orchestrator + Mist). No secrets are recorded in this
document; probes printed status codes and paths only.

Legend: **[V]** verified live (GET/OPTIONS, 2026-12-06) · **[U]** UNVERIFIED (payload/provenance-derived
best guess) · **[X]** provenance says the stage's current shape is wrong or the route is absent.

### R9a failed-deny retry safety

Before the first R9a deny, execute durably records all affected row IDs,
tags and device identities in
`$DATA_DIR/edgeconnect-cleanup/<CODE>/<sha256(instance_id)>/<BUILD_ID>.json`,
separate from the general build registry.
Under the registry lock the writer rechecks its exact build ID, running execute
status, saved site instance and output directory, then atomically writes and
fsyncs the scoped evidence and its directories. Cleanup is refused if that
write fails. Standalone executions without that API binding cannot issue these
denies. Clean first builds and unchanged reruns do not require a marker.
When ownership cannot be proven, execute instead records a refusal for every
candidate in the scoped record and issues no denies. Refusal
evidence is only a retry barrier, never proof of ownership or permission to
adopt a row. If it cannot be persisted, execution fails with an explicit
manual-reconciliation warning. Before any deny, candidate IDs must also be
unique across the entire discovery response, including newer and unrelated rows;
ambiguous keyed identities are refused.
The same ownership gate applies to every discovery read used by registration,
including post-deny readbacks, polls and convergence retries. A newly appearing
pre-assignment candidate is not adopted or used for a dependent write before
that gate; an unproven candidate is recorded as a refusal.
If discovery or the cleanup-decision readback is ambiguous or fails, no deny
is issued and a non-authorizing, tag-only refusal is recorded for the affected
configured tags. Conflicting keys are not used to guess an ID. A failure during
post-deny readback instead leaves the original pending evidence intact.

Before dispatch and registration, a **local-only** guard checks retained
same-instance pending and verified markers, including when `report.json` or
the general build JSON is damaged. It also checks legacy build records and
prior execute reports for failed R9a deny IDs. Invalid scoped records stop
only their own site instance; they do not participate in Mist admission.
Malformed legacy ledger entries and deny calls with unproven stage or provider
attribution are unresolved, not evidence that no deny needs reconciliation.
An unreadable or malformed legacy build JSON cannot be attributed to any site
or instance from its filename or UUID. Unless a valid independently scoped
record certifies that build used the new contract, this uncertainty requires a
conservative stop for **all saved-instance EdgeConnect retries**, not a
site-specific accusation. Restore and inspect the legacy record before retrying.
An unambiguous same-instance legacy record with a corrupt report, or a missing
report for a non-running build without a marker or valid prior attestation, stops
that instance. An in-progress build may not yet have a report. A valid marker
or previously attested evidence remains retained if its legacy report is
missing. Missing whole files cannot be detected or reconstructed from nothing;
restore known lost evidence rather than assuming it was clean. There is no
verified passive complete
discovery read in this repository: `/appliance/discovered` triggers a refresh,
and the approved list cannot prove discovery absence. The retry guard therefore
does not call either endpoint or change remote configuration. In-run readback
immediately after a deny remains separate and retains exact-ID and ambiguity
checks. A pre-dispatch refusal creates its plan and report only if absent;
existing files and symlinks in a reused output directory are left untouched.
The failure details remain available in the returned report and stage status.

An operator must inspect and reconcile the relevant discovered and approved
state in Orchestrator, including exact IDs regardless of tag, and tag-only
refusals when no ID was recorded. Do not retry until that inspection and any
necessary manual cleanup are complete. With `DATA_DIR` set to the application's
volume, inspect each blocked build locally:

```
python -m pipeline.reconcile_cleanup CODE BUILD_ID
```

Then explicitly attest to **every** listed ID and tag-only refusal, for example:

```
python -m pipeline.reconcile_cleanup CODE BUILD_ID --attest --operator NAME --id 701 --tag CODE-EC02
```

Repeat `--id` and `--tag` as needed. The command takes the site lifecycle
lock, rejects running builds, never contacts Orchestrator, and records the
operator, time and a digest of the exact evidence without deleting it. A
changed marker or additional failed ID requires a new attestation; previously
acknowledged markers, tag-only refusals and exact IDs from markers and
failed-deny reports remain retained, even if the original marker changes or
is removed before re-attestation. Malformed evidence
requires administrator repair of the retained record; do not simply remove it.
Reconciled legacy failed IDs are retained with their evidence in the same build
record even if its report later disappears or becomes unreadable; they are
blocking evidence, not ownership or deny authorization. Legacy failures absent
from readable reports before reconciliation cannot be reconstructed and need
manual investigation; neither an ID nor a filename establishes ownership.

Even previously verified markers need an operator attestation. Attestation
lifts only the local pre-dispatch stop: during registration, the existing
discovered and approved reads are checked for every retained exact ID,
regardless of tag, before cleanup or adoption and on subsequent registration
reads. Ambiguous IDs fail closed. A reappearing ID requires manual
reconciliation; a different ID with the same tag is not blocked by this check.
Reconciled tag-only refusals likewise do not block same-tag replacements.
Selected earlier stages may run after attestation, before registration performs
this check. Runs that omit registration do not perform the exact-ID check.
Successful same-instance build identity evidence must come from the recorded
build's uniquely associated output directory under `builds`, with a matching
registry filename/build ID and no symlink traversal. Relative registry and
writer artifact paths remain supported. Every execute artifact used as identity
evidence must itself embed the matching site code. For older records, the directory
timestamp must match the recorded start second or the preceding second;
unusual larger clock or scheduling gaps require manual reconciliation.

---

## 0. What exists today (facts from source)

- `pipeline/build_site.py::run_build(manifest, out, lane, stages, dry_run, on_stage, stop_on_failure, echo)`
  → writes `plan.json`, runs stages in `STAGE_ORDER`, writes `report.json` with
  `stages_run / stages / stages_skipped / artifacts / ok / dry_run`. Stage exceptions are caught into
  `StageResult(name, False, [], err)`; with `stop_on_failure=True` later stages go to `stages_skipped`.
- `pipeline/stages/__init__.py`:
  - `STAGE_ORDER = (eve_lab, eve_start, ecv_register, preconfig_ztp, orch_group, appliance_upgrade,
    orch_deploy, orch_extras, swg_enable, mist_site, mist_switch_template, console_plan,
    vex_console_apply, verify)`; `wizard` lane drops `preconfig_ztp` + `mist_switch_template` +
    the `LANE_ZTP_ONLY_STAGES` + the out-of-lane opt-ins.
    **[Amended 2026-12-07, issue #33 follow-up: `eve_start` (scripted lab boot via the EVE web API)
    and `ecv_register` (scripted EC-V console registration + discovery poll) joined BOTH lanes —
    the order is now `eve_lab → eve_start → ecv_register → …` (see the
    ecv-activation spec §1 and the `ecv_register` section below).]**
    **[Amended 2026-12-09, ZTP lane redesign (Greg: "preconfig as soon as they are discovered"):
    `preconfig_ztp` moved to IMMEDIATELY after `ecv_register` and BEFORE `orch_group` — the
    staged YAML is what approval auto-applies, image upgrade included via
    `applianceInfo.softwareVersion`. The preconfig validator rejects a YAML whose group has no
    tree node (live probe 2026-12-09: 400 "Appliance group does not exist"), so `preconfig_ztp`
    ENSURES the group first (create-if-absent; `orch_group` then fast-paths to `existing` and
    only approves). `appliance_upgrade` left BOTH default lanes the same day — it duplicated the
    preconfig's upgrade pin; it remains loadable only via an explicit `--stages` list
    (`OPT_IN_STAGES`), and the wizard lane's golden composition is untouched.]**
  - `HttpShim.request(method, url, headers, body, timeout=30)` — dry-run raises `NetworkDisabled`;
    live path is `urllib` with JSON body only (no query params, no form-urlencoded). **Error mapping gap:**
    `urllib.error.HTTPError` is a subclass of `URLError`, so today a 4xx/5xx collapses into
    `RuntimeError("... failed: <reason>")` — no status code, no response body. Needs typed mapping.
  - `StageIO(dry_run, out_dir)` owns `io.http` — this is the `io.http` contract stages already receive.
  - `StageResult(name, ok, artifacts, summary)` — **no per-call field yet**; `as_dict()` feeds report.json.
- `app/builds.py`: `start_build(code, lane)` → `_run_build` hard-codes `dry_run=True`, `stop_on_failure=True`,
  `on_stage` per-stage status, `scrub()` on every summary/error, `public_view()` whitelist.
- `app/main.py`: `POST /api/build {code|index, lane}` + `GET /api/build/{id}`; separately
  `POST /api/sites/{code}/testrun` queues a dispatch-job file (legacy lane-D mechanism, `dispatch_dir()`).
  **[Amended 2026-12-07] superseded by chunk 10 (PR #47): the Test-run button, the
  `POST /api/sites/{code}/testrun` endpoint and the `GET /api/testruns*` routes were REMOVED after
  the documented consumer check (no consumer reads `dispatch/`, repo or deployed CT) — a real Build
  (now with the `execute` flag end-to-end) is the only dispatch path.**
- UI (`app/static/index.html` ~L1665): row buttons **Build (dry run)** (`data-act=build`) and
  **Test run** (`data-act=testrun`) — Greg's note: the two effectively duplicate. *(Amended
  2026-12-07, chunk 10: replaced by the single mode-aware **Build** confirm — "Build (dry run)"
  default vs "Build & execute" with a second confirm naming the live providers.)*
- `tests/conftest.py` autouse fixture blocks ALL AF_INET/AF_INET6 sockets + DNS for the whole suite
  (network fence). Any execute-path test must stub at the HttpShim layer.
- `docker-compose.yml` passes `ORCH_HOST, ORCH_API_KEY, MIST_TOKEN, MIST_ORG_ID, UNIFI_*` plus the
  EVE-NG transport variables `EVE_HOST`, `EVE_SSH_USER`, and `EVE_SSH_KEY` (the in-container SSH key
  PATH) for the `eve_lab` execute stage.

## 1. Target endpoints — per stage

Base notes (verified live):
- **Orchestrator** `https://aruba-se-taylor2-orch-useast2.silverpeak.cloud/gms/rest` + header `X-Auth-Token`.
  Discriminators used: `OPTIONS` → 403 = route exists (auth layer), 404 = route absent; `GET` 405 = POST-only route.
- **Mist** `https://api.mistsys.com/api/v1` + header `Authorization: Token …`, org
  `4ae173e5-0d90-4022-92d6-39a5e3e79c1e`. Rate limit observed: `GET /self/usage` → 5000/5000 window.
- **EVE** bare metal `192.168.1.151` (ssh root, hermes ed25519 key); labs live in `/opt/unetlab/labs/Lab/`
  (Orlando-Taylor.unl, Yoder-Taylor.unl present). No documented EVE file-upload REST contract
  (`eve-ng` skill: "lacks a complete contract for file upload/download").

### Stage 1 — `eve_lab` (file operation, not HTTP)
- **Real op:** upload the transformed `out/<SITE-NAME>.unl` to EVE `/opt/unetlab/labs/Lab/<SITE-NAME>.unl`,
  ownership `www-data:www-data`, mode `644`, keep a pre-existing backup (`.bak-<ts>`), then read back
  (sha256 round-trip + node/uuid count). Historical procedure = **Phase 4 step 5** of the
  `eve-edgeconnect-lab-build` skill ("Install as www-data:www-data mode 644, keeping the pre-identity
  backup; read back via MCP: node count, fresh QEMU UUIDs, unique MAC bases, stopped state. Do not start nodes").
  Transport: `eve_lab` uses `paramiko` (already in `requirements.txt`) with `EVE_HOST`, `EVE_SSH_USER`,
  and `EVE_SSH_KEY` — a PATH to the SSH private key inside the CT, passed by `docker-compose.yml`; the
  key VALUE never enters a log, record, or artifact. Alternative: EVE REST `POST /api/auth/login` +
  undocumented upload — not recommended for v1.
- **Idempotency:** output is deterministic (uuid5/firstmac per code) → re-run is a byte-identical overwrite.
  MAC bases use `52:01:<site-hi>:<node>:<site-lo>:00`, reserving the last octet for each node's interfaces.
  Dry runs write `identity-map.dry-run.json`; only verified executes write the ownership `identity-map.json`.
  Semantics: if the target lab is currently running the upload is SKIPPED (a running lab is never
  overwritten, and the chain proceeds against the live lab — the orchestrator/Mist stages need it
  up); overwrite with backup otherwise; never add bridge networks (stage already asserts 0 adds, no id remap).
- **report.json:** one call record `{op: "eve.upload", dest: "/opt/unetlab/labs/Lab/<SITE-NAME>.unl", sha256,
  bytes, status: uploaded|skipped-running|failed, error}`.
  **[Amended 2026-12-07] superseded by chunk 9 (PR #46) and the running-skip follow-up (PR #52): the
  shipped implementation is the chunk-2 call ledger (shared record shape) plus an `eve-lab-execute.json`
  detail artifact. A lab that is currently running is a recorded SKIP, not a refusal — the upload is
  skipped (zero writes; a running lab is never overwritten), `skipped: "running"` +
  `running_check: {live_process_lines: N}` ride the detail, and the chain proceeds against the live lab
  (the natural resume path once EC-Vs are registered).**

### Stage 1b — `ecv_register` (issue #33 follow-up, EC-V activation 2/2)

Runs in BOTH lanes right after `eve_start`, before `orch_group` — approval needs discovery, and
discovery needs registration. Authoritative spec: `ecv-activation-spec.md` §1.2 (calls R1-R10).

| # | call | status |
|---|---|---|
| R1 | `GET {base}/spPortal/config` → `registration.key` + `registration.account` (+ `registration.group`) | **[V]** route + field shapes (probe 2). In-process ONLY: the response body is never recorded/printed/written; the key is immediately set into `os.environ["CLOUD_PORTAL_ACCOUNT_KEY"]` so the existing `scrub()` blanks it in every downstream string. |
| R2 | expected tags | shared `BuildContext.expected_tags` (manifest `appliance_tags` override > `CODE-EC0n` default) — ONE derivation shared with orch_group + preconfig_ztp. |
| R3-R4 | console port via ssh `ps -eo args \| grep qemu_wrapper` (re-read every run — ports change per start, probe 16); telnet console via the shared IAC client; factory `admin`/`admin`, 2 attempts max then a LOUD refusal (pitfalls #21 — no guessing) | **[V]** ps/console shapes; factory credential per pitfalls #21. |
| R5-R7 | `configure terminal` → `system registration <KEY> "<Account Name>" <group> <TAG>` (key FIRST, quoted account second, tag LAST — pitfalls #21) → `write memory` | **[U]** exact ECOS reply shapes; echo suppression MANDATORY: every echoed line containing `system registration` is dropped (whitespace-normalized, pitfalls #18) and >=16-char alnum tokens redacted before anything is logged. Empty-string args are rejected by ECOS — trailing empty tokens are omitted, and an empty portal group refuses loudly (the tag rides positionally after it). |
| R8 | `show system registration` verify | echoes the KEY — redacted on capture, booleans only. **[U]** exact output shape; first live run calibrates. |
| R9 | poll `GET {base}/appliance/discovered` (15 s, 10 min shared budget) until `applianceInfo.site == TAG` | **[V]** the tag carrier: `applianceInfo.site` (probes 4+5; approved rows carry `Pittsgrove2`/`Orlando1`/`yoder`). NEVER a `000000000000` serial as success. **SIDE EFFECT: every GET triggers a server-side discovery refresh before returning** — a documented read with a side effect, acceptable at 15 s cadence. |
| R10 | artifact `ecv-register-execute.json` | per appliance: console port, tag, `registered`, `tag_matches`, `discovery_id`, `serial`, `poll_attempts`, `elapsed_s`, `already_registered`. |

Idempotency: discovery already shows the tag → ZERO console writes; the console pre-check
(`show system registration`) already shows the tag → the registration line is never sent; a
DIFFERENT tag on the console → `no system registration` then re-set (the documented clear path).

**Calibration caveat (the first live run):** the tag mechanism — the registration Site argument
becoming `applianceInfo.site` — is the operator-confirmed hypothesis (Greg 2026-12-07: "The tag
is set on the appliance"). The FIRST LIVE RUN is the end-to-end calibration: if a discovered
row's `applianceInfo.site` does not equal the derived tag, the stage STOPS and reports the
observed non-secret fields (site/hostname/serial/model) instead of approving. Never approve
through a calibration mismatch. Note also: `orch_group._tag_of` reads the same
`applianceInfo.site` carrier (after the historical top-level spellings), so what ecv_register
waits for is exactly what orch_group approves by.

### Stage 2 — `orch_group`
| artifact | real endpoint | status |
|---|---|---|
| group-create | `POST {base}/gms/group/new` body `{"name": <title>, "parentId": 6}` |  **[X]** stage writes path `/group/new` → live `GET /group/new` = nginx 404, `OPTIONS /group/new` = 404, but `GET /gms/group/new` = **405 → route exists**. Proven recipe (`eve-edgeconnect-lab-build` pipeline.md Phase 8.4) also says `POST /gms/group/new`. **Correct the path in the execute wiring.**
  Idempotency gate **[V]**: `GET {base}/gms/group` → 200 tree of `{"id":"13.Network","name":"Orlando","parentId":"6.Network",…}` — skip create when a node with `name == <title>` exists (parent 6 = `6.Network`). |
| appliance-approve | `POST {base}/appliance/discovered/approve?id=<discoveryId>` body `{"id":"<group>.Network","latitude":…,"longitude":…,"networkRole":0}` | **[X]** stage writes `/discovered/approve` + body `{"nePks":[…]}` → live `GET /appliance/discovered/approve` = 405 (route exists at `/appliance/discovered/…`); stage body has no provenance capture ("confirm at execution"). Proven per-appliance recipe exists in pipeline.md. First-execute caution: discover `id` from `GET /appliance/discovered` (verified 200, currently `[]`), match by **TAG** — virtual EC-Vs have no knowable serial before Cloud Portal registration (fresh EC-Vs report `000000000000`; tags are set during provisioning and supplied via the execute-only `appliance_tags` manifest mapping) — approve one at a time, re-read. **[Amended 2026-12-07 per Greg: tag, never serial, for a virtual EC.]** |
| site-code | *(no method/path — wizard identity input)* | **[U]** applied in wizard lane by stage-3 `POST /gms/applianceWizard/apply?nePk=`; also `/appliance/networkRoleAndSite?nePk=` exists (route **[V]**, 500 without valid nePk) for site/role. |
| region-assign | `POST {base}/regions/appliances` body **`[{"nePk":…,"regionId":1}]`** (array, one entry per appliance) | **[X]** stage emits object `{"regionId","regionName","nePks"}` — proven recipe (skill + pipeline.md Phase 9.7) is the array shape. Route **[V]** (`OPTIONS` 403; `GET` returns map `{nePk:{regionId,regionName}}`). Region ids **[V]**: `GET /regions` → `[{0,Default},{1,NorthAmerica},…]` (stage's REGION_IDS matches). |
- **Idempotency:** group create → **re-run creates a duplicate or 400** [U]: gate with a group-tree read first
  (tree path `GET /gms/group` **[U]** — `GET /group` is 404; pipeline.md says "GET /gms/group (tree + roles)",
  probe pending) and skip when `<title>` already exists under parent 6. Approve → appliance leaves
  `/discovered` after approval → re-run naturally skips (read `/appliance/discovered`, match serials).
  Region assign → association write, re-POST of same mapping is idempotent [U] (verify by GET readback).
- **report.json:** `groupId` returned by create (or `existing:true`), per-appliance approve results
  (discovery id, nePk assigned), region readback `{nePk → regionName}`, plus error text per call.

### Stage 3 — `orch_deploy`
| artifact | real endpoint | status |
|---|---|---|
| wizard envelope | `POST {base}/gms/applianceWizard/apply?nePk=<pk>` body `{"wizardData":{…}}` | **[V]** route: `GET …/gms/applianceWizard/apply?nePk=1.NE` → 200 `{"actionGroupId":""}` (GET tolerated; POST is the write). Stage path correct. |
| deployment (proven apply path) | `POST {base}/deployment/validate?nePk=` until `err` null, then `POST {base}/appliance/rest?nePk=&url=deployment` | **[V]** both routes (`deployment/validate` OPTIONS 403; `appliance/rest?…url=deployment` → 500 "Unable to find NE" for a fake pk). `GET /deployment?nePk=` → 400 "Invalid nePk" (route live). |
| vrrp | `POST {base}/appliance/rest?nePk=<pk>&url=vrrp` body = **one-element array** (stage's `vrrp-<appliance>.json` rows) | **[V]** route; body shape matches `17.NE.vrrp.apply.json` provenance + skill's one-element contract. |
| cluster-init | `POST {base}/cluster/initForEdgeHA` | **[V]** route (OPTIONS 403). **[X] caution:** stage body = list of nePks; proven recipe says pass **management IP addresses** — nePk body returns `true` but leaves the pair Stand-alone. Verify with `GET /cluster?clusterName=<site>` (verified live, SPR1 exists, `inSync:true`). |
| (missing) saveChanges | `POST {base}/appliance/saveChanges` `{"nePks":[…]}` | **[V]** route (OPTIONS 403) — proven Phase 9.5 step, not emitted by the stage; add at execute time. |
- **Idempotency:** wizard/deployment apply are full replaces → re-run converges (validate-first makes it safe);
  VRRP POST one-element list — re-run [U] likely replaces/creates duplicate instance → **read `GET /appliance/rest?nePk=&url=vrrp` first** and skip when identical; cluster init is NOT idempotent → `GET /cluster?clusterName=` gate (verified), skip when members present.
- **report.json:** per call: path+query (nePk), status, response id (`actionGroupId`, validate `err`,
  cluster readback `inSync`), error body (scrubbed).

### Stage 4 — `preconfig_ztp`
- **Real ops:** per appliance, FORM-urlencoded `POST {base}/gms/appliance/preconfiguration/validate`
  then `POST {base}/gms/appliance/preconfiguration` with fields `name, serialNum, tag, comment, autoApply,
  configData` (base64 YAML) — pyedgeconnect 0.16.0a1 contract.
- **Status:** both routes **[V]** (`GET …/preconfiguration` → 200 `[]` list route; `GET …/validate` → 405
  POST-only). **HttpShim gap:** must support `Content-Type: application/x-www-form-urlencoded` bodies.
- **YAML shape verification (2026-12-06, per Greg's review ask):** the rendered
  `ec_preconfig.jinja2` was compared section-by-section against the UPSTREAM template
  `aruba/pyedgeconnect/examples/generate_preconfig/templates/ec_preconfig_template.jinja2`
  (fetched from the source repo): `applianceInfo` (hostname/group/site/networkRole/region/
  location{address,address2,city,state,zipCode,country,latitude,longitude}/contact), `templateGroups.groups`
  list, and `deploymentInfo` (deploymentMode/totalOutboundBandwidth/totalInboundBandwidth/
  shapeInboundTraffic/passThroughShapedTraffic.outboundMaxBandwidth) all match the upstream shapes.
  Upstream sections we deliberately omit — `deploymentInfo.deploymentInterfaces`, `haConfig`,
  `businessIntentOverlays`, `virtualTunnelInterface`, `bridgeGroups`, `linkAggregation`, ospf,
  `managementIp`, `interfaceConfig` — are staged POST-APPROVAL by other stages (deployment
  interfaces/VRRP/DHCP-failover/cluster-init → orch_deploy; overlay association → orch_extras;
  each omission is documented in the template header). The upstream template's own header names
  ground truth for field validity: the Orchestrator UI's Preconfiguration → New reference file
  (heavily commented, all possible fields). Execute enforcement: the `validate` endpoint is the
  authoritative gate — a validate pass before create is the contract that our YAML is field-correct
  for this Orchestrator build; any validate error stops before the create call lands.
- **Idempotency:** create with the same `name` on re-run → **[U]** likely duplicate error or upsert; gate with
  `GET /gms/appliance/preconfiguration` (verified, returns list) → skip when `<hostname>` present.
  Validate is pure/read-only-ish → always safe to re-run.
- **report.json:** per appliance: validate status + error message (a validate failure names the bad content,
  e.g. missing template group), create status + preconfig id if returned.

### Stage 5 — `orch_extras`
| artifact | endpoint | status |
|---|---|---|
| overlay-association | `POST {base}/gms/overlays/association` body `[{nePk,overlayId}]` ×5 | **[V]** route + GET readback shape `{"1":[nePks…],…}`. Idempotent association [U] → readback-gated. |
| ids-state | `PUT {base}/ids/state` body `{nePks, ids, disabled, ips_lookaside, ips_inline}` | **[V]** route + GET shape matches (union-of-4-arrays). **Idempotent by full replace**, BUT re-run must re-read current state (baseline file can be stale) → read-merge-write. |
| hpe-sse | `POST {base}/thirdPartyServices/axis/applianceAssociation` — **merge**: GET current, keep rows + `lastUpdateTime`, append site rows | **[V]** GET returns `{"enabled":[{nePk,priority,lastUpdateTime}]}` — note the envelope key `enabled`, which the stage's `mode:"merge"` note doesn't name; execute must GET `.enabled`, merge, POST. |
| appexpress | `POST {base}/applicationDefinition/appExpressGroup/association` — full replacement (baseline + 4 groups × site) | **[V]** GET returns the exact list shape the POST body uses → GET-then-POST is idempotent. |
| license-grant | `POST {base}/license/portal/appliance/ec/account/license?nePk=<nePk>` | **[V-corrected 2026-12-06]** Earlier probing in this plan hit 404s on `/license/portal/ec/account/license` etc. because the path was MISSING the `/appliance/` segment — the proven route is `/license/portal/appliance/ec/account/license?nePk=`, used successfully in the Sunnyvale-Taylor build (site-assignment gate item 4). Two-step: (1) stage the `licenseRequest` — same endpoint with body `{"license":{"license":{"tier":{...},"boost":{...},"mini":{...},"plus":{...},"feature":{"adv_sec_unlimited":{"display":"Advanced Security","reqValue":1}}}}}` mirroring an already-licensed appliance's tier shape (manifest base_license_tier maps to the tier block); (2) grant — same endpoint with `{"action":"grant"}`. Verify with `GET /license/portal/appliance` → per-row `licenseRequest...adv_sec_unlimited.reqValue == 1`. Portal-side `licenses.fx` never flips through the API (UI Licensing page only) — record that as the known open item at closeout, never re-issue the grant. |
| template-groups | `POST {base}/template/templateGroups` body `{"templates":[…]}` | **[V]** GET route verified (returns full group list). Re-run on existing group name → **[U]** duplicate error → gate with GET and skip. |
- **report.json:** per call: path, mode (merge/full-replacement), rows-before/rows-after counts, status,
  error; license executed per the corrected two-step route above (portal-side completion
  recorded as the known UI-only open item).

### Stage 6 — `mist_site`
| artifact | endpoint | status |
|---|---|---|
| site create | `POST {base}/orgs/{org}/sites` body `{name,address,country_code,timezone,latlng,notes}` | **[V]** `Allow: POST, OPTIONS, GET`; GET list verified. **Guarded create:** GET list first, skip when same name exists (proven Phase 5). Readback-compare every field. |
| ecv enable | `POST {base}/broadcastCli` `{"nePks":[…],"cmdList":["hpe-integration mist enable"]}` | **[V]** route (GET 405 / OPTIONS 403). Idempotent-ish (managed CLI) [U]. |
| registration code | `POST {base}/mist/registration-code` | **[V]** route; `GET` on it returns a `registrationCode` JWT (live) — **never log the value**; fresh code per appliance, never reused. |
| registration apply | `POST {base}/appliance/rest?nePk=&url=mist/registration` `{"code": "<JWT>"}` | **[V]** route family (appliance/rest verified); per-appliance fresh code. |
| inventory assign | `PUT {base}/orgs/{org}/inventory` `{"op":"assign","site_id":…,"macs":[…]}` | **[V]** `Allow: POST, GET, PUT` (no DELETE). **Idempotent** (op=assign) — safe re-run; gate on GET inventory for MACs already assigned. |
| vex outbound fetch | `GET {base}/orgs/{org}/ocdevices/outbound_ssh_cmd` | **[V]** `Allow: GET` (deliberately NOT called during probing — each call mints a fresh per-generation secret). |
| vex console apply / rename | console sessions + `GET-MERGE-PUT /orgs/{org}/sites/{id}/devices/{id}` | **NOT HTTP-automatable for the console part** — keep as runbook artifact in v1; device rename is a GET-merge-PUT (execute later, needs device id from inventory pattern `00000000-0000-0000-1000-<mac12>` **[V]** per skill). |
- **report.json:** site_id from create/readback, per-call status, registration code **recorded as
  `code_received: true/false` only — never the value**, inventory assign result per MAC.

### Stage 7 — `mist_switch_template`
| artifact | endpoint | status |
|---|---|---|
| template create | `POST {base}/orgs/{org}/networktemplates` body `{"network_template":{name,networks,port_usages}}` | **[V]** `Allow: POST, OPTIONS, GET`; live list shows the `{{site_vlan}}`/`{{site_code}}` variable pattern already in use. Re-run duplicate name → **gate with GET, skip when `<CODE>-vEX-Baseline` exists**. |
| site vars | `GET` site → merge `vars` → `PUT {base}/orgs/{org}/sites/{site_id}` | **[V]** PUT-on-site pattern verified in mist-api skill (GET-merge-PUT is the only safe shape); site_id comes from stage-6 readback → **dependency: mist_site must have run in the same build (or site looked up by name)**. |
- **report.json:** template id (from POST response or GET readback), vars merge result.

### Stage 8 — `console_plan`
- **No execute path** — pure runbook artifact (console sessions incl. the vEX adoption sequence).
  Execute mode: still runs, records `calls: []`, summary notes "runbook only".

### Stage 9 — `verify`
- Today: checklist artifact, "live probes out of scope". **Recommended v1:** keep artifact-only;
  **v1.1 optional:** execute the read-only GETs only (all probes listed above are GETs — safe):
  `GET /appliance/approved`, `/regions/appliances`, `/gms/overlays/association`, `/ids/state`,
  `/cluster?clusterName=`, `/vrrp`, Mist `GET /orgs/{org}/sites` + `/inventory`, each recorded in the
  ledger as `check: pass|fail` with observed vs expected. Never POST from verify.
  All candidate reads are **[V]** live: `GET /deployment?nePk=19.NE` → 200 (real readback works),
  `GET /regions/appliances` → 200 map, Mist `GET /orgs/{org}/sites` → 200 with 6 sites
  (Yoder-Taylor, Spring-Taylor, Sunnyvale-Taylor, Pittsgrove-Taylor (Hub), Orlando-Taylor, Towson-Sanford)
  — site lookup by name for id plumbing is viable.

### Cross-cutting dependency notes
- **Lane-order conflict — RESOLVED 2026-12-09 (ZTP lane redesign, Greg: "preconfig as soon as
  they are discovered"):** `preconfig_ztp` now sits between `ecv_register` and `orch_group` in
  `STAGE_ORDER` itself, so the canonical order IS the ZTP order (dry-run and execute agree; no
  execute-only reordering was needed). The preconfig validator rejects a YAML whose `group:` has
  no tree node (live probe: 400 "Appliance group does not exist"), so `preconfig_ztp`'s execute
  block ensures the group exists before its first validate POST — the minimal split chosen over
  a split-out group-create stage, which would have changed the wizard lane's golden composition.
  `orch_group` running afterwards finds the group (`existing`), skips its own create and only
  approves; approval auto-applies the staged YAML (upgrade included via
  `applianceInfo.softwareVersion`). The wizard lane never runs `preconfig_ztp`, so its golden
  run is untouched.
- nePk: pipeline pre-allocates `19.NE/20.NE` from `ne_pk_start=19`; live Orchestrator already has
  10–20.NE in use. Approve assigns the real nePk → **execute must reconcile nePk from
  `GET /appliance/approved` after approval** before wizard/deployment/VRRP calls (payload nePks are
  build-time guesses). This is the single biggest first-execute risk; mark every downstream call
  `nePk_source: allocated|reconciled`.

## 2. Design

### (1) HttpShim wiring
New `pipeline/http.py` (or extend `HttpShim` in `pipeline/stages/__init__.py`):
- **Provider registry** — `providers = {"orch": Provider(base=os.environ["ORCH_HOST"].rstrip("/") + "/gms/rest", headers={"X-Auth-Token": key}), "mist": Provider(base=ctx.mist_base, headers={"Authorization": f"Token {mist_token}"}), "eve": …}`.
  Built lazily from env (`ORCH_HOST`, `ORCH_API_KEY`, `MIST_TOKEN`, `MIST_ORG_ID`, `EVE_*`); missing env in
  execute mode → stage fails with a named `config-missing` error (dry-run never touches env).
- **Request features to add:** `params` (query string), `form=` (urlencoded body for preconfig),
  `json=` (existing), per-call `timeout` (default 30 s, upload timeout 120 s).
- **Error mapping:** catch `HTTPError` separately → typed `HttpError(status, method, url, body_snippet)`;
  map 401/403 → `AuthError`, 404 → `NotFound`, 409 → `Conflict`, 5xx → `ServerError`, `URLError`/timeout →
  `TransportError`. Body snippet scrubbed with the same rules as `app.builds.scrub` (token-shaped fragments,
  env values) — **secrets never logged** (hard rule already in the module docstring).
- **Ledger hook:** every call, before dispatch, appends an intent record; on completion it is updated
  (status/response-id/error) — so a crash mid-call still leaves an accurate report.

### (2) Per-stage execute gate (`io.http` contract)
- Stages keep writing every artifact unconditionally (dry-run parity preserved).
- Execution block guarded by `if not io.dry_run:` and structured as:
  `result = io.http.call(provider, method, path, params=…, json=…/form=…, intent={…})` →
  `io.calls.append(record)` (StageIO-level list) → raise `StageAbort(summary)` on mapped error when the
  stage says `required=True`.
- Contract additions to `StageIO`: `.calls: list[dict]`, `.call(...)`, `.dry_run`, plus provider config
  injected once by `run_build` (stages never read env themselves).

### (3) Ordering / dependencies
- Dry-run order: unchanged (`STAGE_ORDER`) — golden tests must stay byte-identical.
- Execute order: `eve_lab → eve_start → ecv_register → [preconfig_ztp if lane: group-ensure → stage YAML
  by tag] → orch_group (create-if-missing → approve → region) → orch_deploy → orch_extras → mist_site →
  mist_switch_template → console_plan → verify` (the vEX/swg preconfig-lane stages sit at their
  canonical positions; `appliance_upgrade` is out-of-lane opt-in only since 2026-12-09). **[Amended
  2026-12-07: eve_start (lab boot) and ecv_register (console registration + discovery poll) precede
  orch_group in both lanes — approval matches by the tag ecv_register assigns.]**
  **[Amended 2026-12-09, ZTP lane redesign: preconfig_ztp stages at DISCOVERY (before orch_group)
  so approval auto-applies the staged YAML — see the resolved lane-order note above.]**
  Dependencies: group before approve; approve (real nePk) before deploy; deploy before extras;
  mist_site (site_id) before mist_switch_template vars; mist chain independent of the orch chain
  except ECV registration needs nePks → run mist_site after orch approve.

### (4) Failure semantics + landed-calls ledger
- Execute runs always use `stop_on_failure=True` (app already does; CLI `--execute` implies it).
- `StageResult` gains `calls: list[dict]`; `as_dict()` exports them; `run_build` additionally flattens
  `report["calls"]` (all calls, in order) and `report["landed_calls"]` / `report["failed_calls"]` counts.
- **Incremental report write:** re-write `report.json` after every stage (not only at the end) so a hard
  crash mid-site still leaves a precise record of exactly which calls landed.
- Record shape: `{seq, stage, provider, method, path, params(non-secret), status, ok, response_id,
  error, ts}`. `response_id` examples: groupId, discoveryId→nePk, actionGroupId, mist site_id,
  networktemplate id, eve sha256. Values of tokens/JWTs/registration codes are never stored — booleans only.

### (5) App button: Build (real) vs dry run; Test run consolidation
- `BuildRequest` gains `execute: bool = False`; `builds.start_build(code, lane, execute=…)`;
  record keeps `dry_run: not execute`; `run_build(dry_run=not execute)`.
- UI: replace the single "Build (dry run)" with a mode-aware confirm:
  **"Build (dry run)"** (default) and **"Build & execute — makes live Orchestrator/Mist/EVE changes"**
  (second confirm listing the provider targets; button disabled + 422 if required env missing).
  Relabel panel headers ("build (dry run)" → "build (execute)") once chunk 10 lands.
- **Test run: recommend removal (consolidation).** It queues a `dispatch_dir()` job file for a legacy
  lane-D consumer and produces no stage-level output — with a real Build it is pure duplication.
  Before deleting the button + `POST /api/sites/{code}/testrun` + `GET /api/testruns*`, confirm no
  external consumer still reads `dispatch/` (grep the CT host; if one exists, keep the endpoints one
  release behind a deprecation flag and remove only the button). If no consumer: delete button,
  endpoints, `testruns_dir`/`dispatch_dir` helpers and their tests in the same PR.

### (6) Test strategy — mocked transport, no live calls in CI
- Keep the autouse socket fence untouched (it already fails any real INET attempt).
- New fixture `fake_transport` (in `tests/conftest.py`): a `HttpShim` subclass whose `request()`
  records `(method, url, headers-names, body)` and replays scripted responses/errors from a dict —
  injected via `StageIO(dry_run=False, http=FakeHttp(...))` (StageIO gains an http override param).
- Per-stage execute tests (each stage gets one):
  1. happy path → assert exact call sequence (method/path/params/body), artifacts still written,
     `report["calls"]` all `ok`, `response_id` captured;
  2. dry-run parity → same stage with `dry_run=True` writes byte-identical artifacts (golden);
  3. failure at call N → `StageResult.ok False`, calls 1..N-1 landed, call N `status:"failed"` with
     mapped error, later stages in `stages_skipped`, `report["landed_calls"]` exact;
  4. idempotency gates → pre-seeded GET responses (group exists / site exists / preconfig exists /
     cluster inSync) → zero POSTs issued.
- App tests: `POST /api/build {execute:true}` with the transport faked at `run_build`'s shim factory;
  assert `dry_run:false` in the record, confirm/422-on-missing-env paths, scrub still applied.
- CI rule: no test may construct a real socket (fence) — live smoke tests (if any) are manual,
  script-gated, and never part of pytest.

### (7) PR-sized chunks (ordered, with estimates)
| # | Chunk | Files (est. LOC) |
|---|---|---|
| 1 | HttpShim 2.0: provider registry, params/form bodies, typed error mapping, ledger hook, env-based provider config | `pipeline/stages/__init__.py` (+180), new `pipeline/http.py` (~150), `tests/test_http_shim.py` (~200) |
| 2 | Ledger plumbing: `StageIO.calls`, `StageResult.calls`, incremental `report.json`, `report["calls"]`/`landed_calls` | `pipeline/stages/__init__.py`, `pipeline/build_site.py` (+90), `tests/test_build.py` (+120) |
| 3 | `orch_group` execute + path/body corrections (`/gms/group/new`, approve `?id=`, region array) + group-tree readback gate | `pipeline/stages/orch_group.py` (+130), `tests/pipeline/test_orch_group_execute.py` (~150) |
| 4 | `orch_deploy` execute: validate→apply, wizard apply, VRRP (read-gated), cluster init (IP-body + `GET /cluster` gate), saveChanges, nePk reconciliation from `GET /appliance/approved` | `pipeline/stages/orch_deploy.py` (+160), `tests/pipeline/test_orch_deploy_execute.py` (~220) |
| 5 | `preconfig_ztp` execute: form-urlencoded support, validate→create with list-gate | `pipeline/stages/preconfig_ztp.py` (+90), `tests/pipeline/test_preconfig_execute.py` (~130) |
| 6 | `orch_extras` execute: GET-merge patterns (SSE `.enabled`, appexpress), ids read-merge-write, templateGroups gate, license two-step (stage `adv_sec_unlimited` → `{"action":"grant"}` per the corrected `/license/portal/appliance/ec/account/license` route) | `pipeline/stages/orch_extras.py` (+160), `tests/pipeline/test_orch_extras_execute.py` (~180) |
| 7 | `mist_site` execute: guarded site create + readback, broadcastCli, registration-code (value never logged), registration apply, inventory assign; console steps stay runbook | `pipeline/stages/mist_site.py` (+130), `tests/pipeline/test_mist_site_execute.py` (~160) |
| 8 | `mist_switch_template` execute: template create gate + GET-merge-PUT site vars (needs site_id plumbing) | `pipeline/stages/mist_switch_template.py` (+80), `tests/pipeline/test_mist_switch_execute.py` (~110) |
| 9 | `eve_lab` execute: paramiko upload to `/opt/unetlab/labs/Lab/<SITE-NAME>.unl`, www-data:www-data 644, backup, sha256 readback, skip-when-running (PR #52); compose gains `EVE_*` passthrough | `pipeline/stages/eve_lab.py` (+110), `requirements.txt` (+1), `docker-compose.yml`, `tests/pipeline/test_eve_execute.py` (~130) |
| 10 | App + UI: `execute` flag end-to-end, mode-aware confirm, relabel, Test run removal (after consumer check), docs | `app/builds.py`, `app/main.py`, `app/static/index.html`, `docs/build-api.md` (+200), `tests/test_build.py`/`test_api.py` (+220) |
| 11 | (follow-up) `verify` execute of read-only GET checks + `stages_skipped` semantics for preconfig_ztp ordering | `pipeline/stages/verify.py` (+120), tests (~150) |

Chunks 1–2 are prerequisites; 3–6 (orch chain) and 7–8 (mist) are independently reviewable;
9 needs the compose/env decision; 10 ships last so the UI only ever offers what works.

## 2b. Probe log (read-only, 2026-12-06) — condensed
Orch (`GET`, base `…/gms/rest`): 200 — `/regions`, `/template/templateGroups`, `/appliance/discovered`,
`/appliance/approved`, `/appliance`, `/regions/appliances`, `/gms/overlays/association`,
`/gms/overlays/config`, `/ids/state`, `/thirdPartyServices/axis/applianceAssociation`,
`/applicationDefinition/appExpressGroup/association`, `/cluster?clusterName=SPR1`, `/edge-ha/groups`,
`/template/applianceAssociation`, `/gms/appliance/preconfiguration`, `/gms/applianceWizard/apply?nePk=`,
`/mist/registration-code`, `/action/status` · 405 (route, POST-only) — `/gms/appliance/preconfiguration/validate`,
`/appliance/discovered/approve`, `/broadcastCli`, `/gms/group/new` · 400/500/404-with-reason (route live, bad pk) —
`/deployment`, `/appliance/rest?…url=deployment`, `/vrrp`, `/interfaceState`, `/appliance/networkRoleAndSite` ·
`OPTIONS 403 = route exists` — `/regions/appliances`, `/ids/state`, overlays, SSE, appexpress, `/template/templateGroups`,
`/broadcastCli`, `/mist/registration-code`, `/cluster/initForEdgeHA`, `/appliance/saveChanges`,
`/gms/appliance/preconfiguration(+validate)`, `/deployment/validate`, `/appliance/rest?url=deployment|vrrp` ·
**404 route absent** — `/group`, `/group/new`, `/license/portal/ec/account/license` (+ `/license/portal/ec/account`,
`/license/ec/account/license`, `/license`), `/mist/status`. **CORRECTION (2026-12-06):** the license 404s above were
wrong-path probes — the real route includes the `/appliance/` segment: `GET /license/portal/appliance` → **200**
(verified live, per-row `licenses.fx` data present). `/mist/status` remains route-absent (poll via
`mist/status` family is appliance-level, handled by `mist_site`'s runbook instead). Upgrades from round 2: `GET /gms/group` → **200 group tree**
(`{"id":"13.Network","name":"Orlando","parentId":"6.Network",…}`); `GET /deployment?nePk=19.NE` → **200** real readback.
Mist: 200 — `/orgs/{org}/sites` (Allow POST/GET, **6 live site names confirmed**), `/networktemplates` (Allow POST/GET), `/inventory`
(Allow POST/PUT/GET), `/devices` (GET only), `/orgs/{org}`, `/self/usage` (5000/5000), `/vars/search` (empty, known gotcha);
`OPTIONS 200 Allow:GET` — `/ocdevices/outbound_ssh_cmd` (GET intentionally not called: mints a fresh secret).
