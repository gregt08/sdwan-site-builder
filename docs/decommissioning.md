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

The orchestrator first denies every matching discovery row by its own row `id`.
The denied row is retained permanently: deleting it would discard the registration
wall. After recorded managed appliances and their delete queue are drained, the
service observes a 90-second quiet window. Any late matching registration is
denied and restarts that clock, bounded by a five-minute polling budget. Only then
are preconfigurations and the group removed. Mist unassignment, inventory, site,
and template removal follow, and the builder record is removed last.

## Preconditions and ownership proof

The site needs a saved manifest and immutable build artifacts. A fresh
`GET /api/sites/{code}/decommission/preview` performs read-only checks on every
plane; the operator must then submit the exact site code within ten minutes.
The authorizing preview is retained in the job.

EVE ownership is the recorded lab UUID and node ids, names, and UUIDs. Mist
ownership is the site id, MACs (the EC-V inventory rows plus the adopted vEX
device recorded in `vex-adopt-execute.json`), and each site-owned switch-template
id and name. Orchestrator ownership is the group id and every appliance's recorded
`portalObjectId`, `nePk`, serial, and recorded tag; approval/discovery ids and live-only attributes
are not substitutes. Every recorded identity must agree with live state.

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

Planes run EVE, Orchestrator, Mist, then the builder record. Any failure stops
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
3. **Mist:** only recorded-owned MACs in the preview are targets. Refuse before
   any Mist mutation when the preview MAC set differs from current build
   evidence, when a recorded target MAC is bound to another site (or its binding
   changes before a mutation), or when any device not recorded for this site is
   bound to the target site. Re-read and verify the bindings immediately before
   each `PUT` / delete. Unassign the recorded MACs with inventory `PUT`; require
   `GET .../inventory?site_id=<site-id>` to be empty. Delete those MACs with a
   second inventory `PUT`; require the org-wide inventory readback to contain
   none. Refuse before `delete-site` if any device is still bound to the
   recorded site id or a recorded MAC remains in inventory. Delete the site,
   then delete only templates whose id and name are in this site's build
   evidence and confirm their ids are absent from the network-template readback.
4. **Builder:** remove the saved site record last and verify it is absent.

The job records EVE process names and pids before and after, runtime and lab
checks, both Mist inventory readbacks, deleted template ids and template
readback, and the Orchestrator appliance/group readbacks.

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

On resume, completed planes are freshly reverified. Incomplete planes read
current state and skip already-absent resources. A destructive response is
not proof; these readbacks define clean:

- EVE: no matching process, runtime directory, or lab.
- Orchestrator: no recorded appliance portal id, no recorded preconfiguration
  id or name, or no recorded group id.
- Mist: no recorded MAC, site id, or site-owned template id.
- Builder: no saved site record.
