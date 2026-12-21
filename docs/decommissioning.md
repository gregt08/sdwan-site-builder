# Deterministic site decommissioning

Decommissioning is evidence-gated and resumable. It removes only resources
whose identity was recorded by the site's own successful build and whose live
identity agrees with that record. Presence, a hostname, or a naming pattern is
never ownership evidence.

Teardown is deliberately ordered. EVE node processes are identified by their
runtime-directory `cwd` or by a case-insensitive `qemu_wrapper -t` prefix using
both the site code and site-name stem. Processes are stopped (TERM, verification,
then KILL when necessary) and a fresh sweep must read zero survivors before
mounts, the lab file, or the runtime directory are removed. EVE verification
records zero survivors, runtime directories, and mounts plus an absent lab file;
EVE has no per-lab database rows to query.

When a process from the original sweep is missing from its ownership recheck,
teardown separately confirms that its PID/starttime has exited or that the PID
has been reused. A still-live original process, an unreadable identity, or a
failed scan refuses teardown; neither a replacement nor a process that has
lost ownership is signaled. The final sweep still checks previously owned
identities for survivors.

The orchestrator first denies every matching discovery row by its own row `id`.
The denied row is retained permanently: deleting it would discard the registration
wall. After recorded managed appliances and their delete queue are drained, the
service observes a 90-second quiet window. Any late matching registration is
denied and restarts that clock, bounded by a five-minute polling budget. Only then
are preconfigurations and the group removed. Mist unassignment, inventory, site,
and template removal follow. The saved definition is retained.

## Preconditions and ownership proof

The site needs a saved manifest and immutable build artifacts. A fresh
`GET /api/sites/{code}/decommission/preview` performs read-only checks on every
plane; the operator must then submit the exact site code within ten minutes.
The authorizing preview is retained in the job.

EVE ownership is the recorded lab UUID and node ids, names, and UUIDs. Mist
ownership is the site id, the recorded builder-ownership device list (EC-V MACs
from `mist-site-execute.json` and the vEX MAC from
`vex-adopt-execute.json`), and each site-owned switch-template
id and name. Orchestrator ownership is the group id and every appliance's recorded
`portalObjectId`, `nePk`, serial, and recorded tag; approval/discovery ids and live-only attributes
are not substitutes. Every recorded identity must agree with live state.
The opaque-serial exception is limited to Mist EC-V inventory rows whose live
token is 32-hex and whose recorded EC-V serial has the 12-hex hardware-serial
shape. The qualifying token is pinned at preview/authorization and must remain
present and unchanged through execution; a blank/missing serial blocks deletion.
Hardware-serial mismatches otherwise continue to refuse.

Artifact-derived ownership must belong to the same saved site instance.
Registry records bind builds to the instance; legacy unbound directories use
the instance creation timestamp or the manifest's `generated_utc` as their
boundary. The timestamp must be valid ISO-8601 with a timezone. If Mist
artifacts exist and that boundary cannot be established, preview refuses.
After retirement only explicitly instance-bound build records are eligible,
never legacy timestamp fallback.
The Mist site, EC-V registration, and switch-template evidence come from one
evidence directory, and a vEX artifact must carry that same Mist site id.
Conflicting or unlinkable in-instance artifacts are ambiguous ownership and the
preview refuses them for operator review.

Preconfigurations staged by `preconfig_ztp` are site-owned resources: they are
recorded in `preconfig-execute.json` (one row per appliance, name = the
appliance hostname), listed in the preview, deleted with
`DELETE /gms/appliance/preconfiguration?preconfigId=<id>`, and confirmed absent.
A live preconfiguration that carries this site's tag but is absent from the
build record is a refusal, never a delete.

## Partial builds — proving absence

A build that fails mid-pipeline never reaches `orch_group` or `ecv_register`, so
`group-execute.json` and `ecv-register-execute.json` do not exist and the record
holds no group id, no appliance identity and no Mist evidence. Decommissioning
must still be possible, so for a plane whose record carries **no evidence at
all** the preview first *proves live absence* and records the readback:

- **EVE:** no lab file for the code and a stem-only survivor sweep
  (`qemu_wrapper -t <code>-`) that finds no process. No recorded lab UUID means
  the runtime directory is not addressable; the readback says so.
- **Mist:** no live site whose name equals the site's name (and the existing
  shared-template rules still apply).
- **Orchestrator group:** no live group named after the site — `ctx.title` (the
  site name up to its first dash), which is what the build creates — under the
  build's parent. When `preconfig-execute.json` records that the preconfig stage
  itself created the group (`existed: false`), that name is build-attested
  ownership: the live node is resolved by name and deleted. A group that
  `existed: true` before the build is not ours and refuses.
- **Orchestrator appliances:** no live appliance tagged with the site code
  (`applianceInfo.site`, dash-delimited so `TST1-` never matches `TST10-…`).

An absent plane is re-verified live before any write and again at final
verification; if anything appears in between, the plane fails closed and nothing
is deleted. A same-named live resource is ambiguous ownership and refuses — this
path only ever converts "nothing exists" into "nothing to remove".

## Strict procedure

Planes run EVE, Orchestrator, Mist, then the local transition. Any failure stops
the job before the next plane.

1. **EVE:** stop the recorded lab, unmount its runtime tree deepest-first, and
   delete the lab. Sweep for survivors matching `qemu_wrapper -t <lab-stem>-`;
   stop each exact node name with TERM, wait, KILL, and require a zero-count
   resweep. Remove `/opt/unetlab/tmp/<pod>/<lab_uuid>`, confirm it is absent,
   and reconfirm the lab is absent from `GET /folders/Lab`.
2. **Orchestrator:** decommission deletes the recorded appliances, waits for
   the deletion queue to drain, deletes every recorded site-owned
   preconfiguration and confirms each id is gone, then deletes the group.
   Appliance, preconfiguration and group readbacks must be empty before
   continuing.
3. **Mist:** the preview lists the exact recorded device targets and refuses any
   unreviewed device bound to the site. Immediately before mutation, recheck
   every target's recorded identity and current binding and stop for review on
   an unknown device, identity disagreement, or changed assignment. Unassign
   and delete only the confirmed target MACs; the target list is never expanded
   during execution. Identity, assignment, and unknown-device checks run again
   on the fresh readback immediately before either inventory-delete path.
   Re-read inventory before `delete-site` and stop if any
   device is bound to the site or any target remains. Delete the site, then
   delete only templates whose id and name are in this site's build evidence
   and confirm their ids are absent from the network-template readback.
4. **Builder:** retain the saved definition, remove deployment-specific MACs
   and migrated ownership evidence, and rotate the site instance. The local
   transition is recorded before writing and can be resumed after interruption.

The job records EVE process names and pids before and after, runtime and lab
checks, both Mist inventory readbacks, deleted template ids and template
readback, and the Orchestrator appliance/group readbacks.
On resume, the fresh preview is re-compared with the authorized job across the
full effective Mist MAC set, recorded device identities, and Mist template ids.

## Refusal and preservation rules

`Yoder-Taylor`, `Pittsgrove-Taylor`, `Orlando-Taylor`, `Towson-Sanford`, and
`SE-WAN` are protected. Groups `0.Network`, `5.Network`, `6.Network`,
`7.Network`, `13.Network`, and `14.Network` are protected.
`Client-Site-Switch-Baseline` is always preserved.

The operation fails closed for missing evidence that live state cannot prove
absent, recorded/live disagreement,
unreadable verification data, foreign appliances in the group, a MAC assigned
elsewhere, a template matching only by pattern, a template bound to another
live site, surviving EVE processes or runtime, or any failed absence readback.
Shared and foreign resources are preserved.

## Idempotency, resume, and clean state

On resume, the fresh preview's immutable site/lab/group ids and Mist and
orchestrator target identities are compared with the job's stored authorization;
any difference stops for review without changing the job. Completed planes are
then freshly reverified. Incomplete planes read
current state and skip already-absent resources. A destructive response is
not proof; these readbacks define clean:

- EVE: no matching process, runtime directory, or lab.
- Orchestrator: no recorded appliance portal id, no recorded preconfiguration
  id or name, or no recorded group id.
- Mist: no recorded MAC, site id, or site-owned template id.
- Builder: the saved definition remains, with a new instance and no retired
  deployment-specific MACs or embedded ownership evidence.

After all verification succeeds, the saved-sites row shows **Decommissioned**.
Its LAN and VLAN are released from local reservations, while the saved code
continues to identify that definition. Build & execute uses the saved data,
rechecks current code, LAN and VLAN availability, and starts with a fresh
instance rather than adopting the retired deployment's evidence. A failed
execute remains deployment evidence and requires the normal teardown checks.
Historical builds and teardown jobs remain available for audit. Delete is a
separate action and cannot use an old teardown to authorize a newer deployment.
Failed or interrupted teardowns retain their reservations until safely resumed.
After confirmation and instance/ownership checks, a resume durably marks the
same job `running` before provider work, preserving checkpoints and audit history.
The lifecycle lease is held continuously from reservation through the worker.
Saved-site rows show the job id, stage, and last activity; **View decommission
status** reconnects to the existing job. An open running panel records the site
in the URL fragment so reload restores it through the job API, retrying after
connection loss; closing the panel or reaching a terminal state clears it.
A duplicate Decommission
click, including a lifecycle conflict, reopens the active teardown instead of
starting another worker. Build status remains a separate action.

`GET /api/sites/{code}/decommission` discovers the site's retained job without
provider access; `active` requires both a running record and a held lifecycle
lease. No-job and non-running site status reads take no lifecycle or write locks.
Only a running record triggers reconciliation: acquire lifecycle then teardown
guards and re-read the latest job before marking it interrupted. On lifecycle
contention, re-read without mutation and report a still-running job as active.
Job reads and site discovery mark an abandoned running record `failed`
when the lease is free, without clearing its reservation or restarting work.
Re-preview and typed confirmation are still required to resume it.
Jobs started by older versions retain their original deletion behavior on resume;
a missing manifest is never recreated.
