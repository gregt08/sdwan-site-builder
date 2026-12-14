# Deterministic site decommissioning

Decommissioning is evidence-gated and resumable. It removes only resources
whose identity was recorded by the site's own successful build and whose live
identity agrees with that record. Presence, a hostname, or a naming pattern is
never ownership evidence.

## Preconditions and ownership proof

The site needs a saved manifest and immutable build artifacts. A fresh
`GET /api/sites/{code}/decommission/preview` performs read-only checks on every
plane; the operator must then submit the exact site code within ten minutes.
The authorizing preview is retained in the job.

EVE ownership is the recorded lab UUID and node ids, names, and UUIDs. Mist
ownership is the site id, MACs, and each site-owned switch-template id and
name. Orchestrator ownership is the group id and every appliance's recorded
`portalObjectId` plus `nePk`; approval/discovery ids and live-only attributes
are not substitutes. Every recorded identity must agree with live state.

## Strict procedure

Planes run EVE, Orchestrator, Mist, then the builder record. Any failure stops
the job before the next plane.

1. **EVE:** stop the recorded lab, unmount its runtime tree deepest-first, and
   delete the lab. Sweep for survivors matching `qemu_wrapper -t <lab-stem>-`;
   stop each exact node name with TERM, wait, KILL, and require a zero-count
   resweep. Remove `/opt/unetlab/tmp/<pod>/<lab_uuid>`, confirm it is absent,
   and reconfirm the lab is absent from `GET /folders/Lab`.
2. **Orchestrator:** the build flow denies obsolete discovery entries, deletes
   its denied entries, and removes its staged preconfigurations. Decommission
   deletes the recorded appliances, waits for the deletion queue to drain,
   then deletes the recorded group. Appliance and group readbacks must be
   empty before continuing.
3. **Mist:** refuse a target MAC bound to another site. Unassign the recorded
   MACs with inventory `PUT`; require `GET .../inventory?site_id=<site-id>` to
   be empty. Delete those MACs with a second inventory `PUT`; require the
   org-wide inventory readback to contain none. Delete the site, then delete
   only templates whose id and name are in this site's build evidence and
   confirm their ids are absent from the network-template readback.
4. **Builder:** remove the saved site record last and verify it is absent.

The job records EVE process names and pids before and after, runtime and lab
checks, both Mist inventory readbacks, deleted template ids and template
readback, and the Orchestrator appliance/group readbacks.

## Refusal and preservation rules

`Yoder-Taylor`, `Pittsgrove-Taylor`, `Orlando-Taylor`, `Towson-Sanford`, and
`SE-WAN` are protected. Groups `0.Network`, `5.Network`, `6.Network`,
`7.Network`, `13.Network`, and `14.Network` are protected.
`Client-Site-Switch-Baseline` is always preserved.

The operation fails closed for missing evidence, recorded/live disagreement,
unreadable verification data, foreign appliances in the group, a MAC assigned
elsewhere, a template matching only by pattern, a template bound to another
live site, surviving EVE processes or runtime, or any failed absence readback.
Shared and foreign resources are preserved.

## Idempotency, resume, and clean state

On resume, completed planes are freshly reverified. Incomplete planes read
current state and skip already-absent resources. A destructive response is
not proof; these readbacks define clean:

- EVE: no matching process, runtime directory, or lab.
- Orchestrator: no recorded appliance portal id or recorded group id.
- Mist: no recorded MAC, site id, or site-owned template id.
- Builder: no saved site record.
