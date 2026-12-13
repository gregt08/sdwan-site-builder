# Review request — sdwan-site-builder

Purpose: build a complete SD-WAN lab site (EVE-NG lab file → EC-V appliances registered in
Silver Peak Orchestrator → Mist site/switch template → vEX adopted into Mist → verify) from a
site manifest, with a **dry-run by default** and an explicit `--execute` that refuses partial
state.

This bundle is code only. `data/` (site manifests are fine to share, but builds/ and .env are
not), `.git`, and the local venv are excluded.

## Layout

```
pipeline/
  build_site.py        CLI: --manifest --out --stages --lane --execute --seed
  ctx.py               BuildContext (typed manifest + env), lane definitions
  http.py              provider clients (orch, mist, eve), execute/dry-run seam
  manifest.py          schema-v2 validation
  eve_xml.py           .unl (EVE lab XML) generation + safe archive/rewrite
  telnet_console.py    telnet client (IAC WILL ECHO/SGA), used for EC-V and vEX consoles
  stages/              one module per stage; __init__.py holds ZTP_LANE_STAGES,
                       OPT_IN_STAGES, StageResult, StageIO, stage registry
app/                   FastAPI dashboard (build list/detail, stage re-run, artifacts)
tests/                 pytest suite (681 tests); fake HTTP transport + fake console
```

## Lane contract (the part most worth reviewing)

`ZTP_LANE_STAGES` for `preconfig_ztp`:

```
preconfig_ztp, eve_lab, eve_start, mac_assign, orch_group, ecv_register,
swg_enable, mist_site, mist_switch_template, console_plan, vex_console_apply, verify
```

Invariants the code asserts (and the tests encode):

1. **The preconfig YAML owns configuration and software install.** `preconfig_ztp` renders
   `applianceInfo` (hostname/group/site/region/location/contact/license/`softwareVersion`),
   `templateGroups`, `businessIntentOverlays`, `deploymentInfo` (interfaces/HA/DHCP), `ecLicensing`,
   `idsIpsConfig`, `vrrp`, `appExpressGroups` — and PUTs nothing over rows an operator already
   applied (`list-gate` skip when content is identical).
2. **Stages own only what the YAML cannot express.** `appliance_upgrade` is OPT_IN (manual
   recovery), *not* in the lane: the YAML's `softwareVersion` already triggers the orchestrator's
   own install. `ecv_register`'s version branch is error handling: it reads
   `/appliancesSoftwareVersions` per partition and, when the pinned build is installed on the
   inactive partition, posts the box's own reboot with `next_partition=true` (the orch's apply
   pipeline reboots with `next_partition=false`, so a fresh ZTP box comes back on the old bank).
3. **No blind writes.** Every mutation is readback-verified; `verify` re-checks preconfig
   sections, appexpress association, Mist EC-V registration/connection, switch trunk.
4. **Secrets never reach artifacts.** Console lines matching password/secret/ssh-rsa/ssh-ecdsa/
   device-id are dropped from records; artifacts carry counts, not values.
5. **EV E lab files are archived, never deleted** while the lab may be running.

## Known open issues (please be harsh here)

- **Determinism / idempotency under partial state.** This week's builds each surfaced a *new*
  live-environment fact, and each was fixed as it appeared. There is no single "preflight" pass
  that asserts the whole world (lab running, boxes on the right partition, vEX config committed,
  Mist row present) before the lane starts, so a re-run can still discover a new failure mode
  mid-lane. That is the main thing to redesign.
- `vex_console_apply` polls Mist for a new unassigned VJUNOS row for 600 s. If the console commit
  was rejected (e.g. a leftover `system login user mist` without a `class` → `commit failed:
  (missing mandatory statements)` → rollback), the stage burns the full budget instead of failing
  fast. A post-commit readback gate is designed but **not shipped**.
- `ecv_register`'s partition readback retries 6×20 s on non-JSON; the failure text for
  "installed but never activated" vs "never installed" is only as good as that readback.
- Tests are fixture-heavy (fake transport + fake console with scripted replies); ordering
  assumptions in those fakes have been fragile.
- The dashboard (`app/`) has thinner coverage than the pipeline.

## What I want from a review

1. Any place the lane can pass while the site is wrong (silent success).
2. Any place it can fail while the site is right (false negative) — especially gates that assert
   a state another stage is supposed to create.
3. The preflight/state-assertion redesign: what should be asserted, where, and what should be
   retried vs failed.
4. Secret hygiene and artifact content.
5. Test design: replacing order-dependent scripted fakes with a stateful simulator of the four
   APIs (EVE, Orchestrator, Mist, console).
