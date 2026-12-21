# Manifest schema (v2)

Exported per site by `GET /api/sites/{code}/manifest`. The build pipeline consumes this shape directly.

## v2 — edge_ha / traditional_ha / standalone

```json
{
  "schema_version": 2,
  "generated_utc": "2026-12-05T20:00:00Z",
  "site": {
    "name": "Spring-Taylor",
    "code": "SPR1",
    "address": "1701 E Mossy Oaks Rd, Spring, TX 77389",
    "country_code": "US",
    "timezone": "America/Chicago",
    "lat": 30.0927438,
    "lng": -95.4546079,
    "geocode_needed": false,
    "notes": ""
  },
  "lan": {
    "cidr": "192.168.248.0/24",
    "vlan": 248,
    "gateway": "192.168.248.1",
    "ec01_ip": "192.168.248.2",
    "ec02_ip": "192.168.248.3"
  },
  "edge_ha": true,
  "deployment_type": "edge_ha",
  "vrrp": {
    "instances": [
      { "side": "lan", "vlan": 248, "vip": "192.168.248.1", "group": 248 }
    ],
    "ec01_priority": 200,
    "ec02_priority": 128
  },
  "wan_labels": { "ec01": ["LOCAL_INET", "LOCAL_INET2"], "ec02": ["LOCAL_INET2", "LOCAL_INET"] },
  "region": "NorthAmerica",
  "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
  "base_license_tier": { "display": "Unlimited", "bandwidth": 1000000000 },
  "advanced_security_license": true,
  "ids_mode": "ips_lookaside",
  "hpe_sse": true,
  "mist_onboarding": true
}
```

Key order (contract): `schema_version, generated_utc, site, lan, edge_ha, deployment_type, vrrp, wan_labels, region, template_groups, base_license_tier, advanced_security_license, ids_mode, hpe_sse, mist_onboarding`.

### `deployment_type` (replaces the v1 `edge_ha` boolean input)

| value | appliances | `edge_ha` (derived) | `vrrp` | `lan.ec02_ip` |
|---|---|---|---|---|
| `edge_ha` | both, cross-connect HA on wan1 (169.254.1.x/30) + VRRP on the LAN (lan0.248) | `true` | required, ≥1 instance | kept |
| `traditional_ha` | both, each with its own WAN, VRRP on the shared WAN VLANs | `false` | required, ≥1 instance | kept |
| `standalone` | ec01 only | `false` | `null` | `null` |

- `edge_ha` is now **derived**: `true` only when `deployment_type == "edge_ha"`. It stays in the manifest for pipeline compatibility — new pipelines should read `deployment_type`.
- Standalone EC01 owns the LAN gateway: `lan.ec01_ip == lan.gateway` (default `.1`), with `lan.ec02_ip: null`. Legacy standalone manifests with EC01 `.2` normalize to the gateway on load. HA deployments retain gateway/VIP `.1` and EC01/EC02 `.2`/`.3`.
- Legacy input (v1 API clients): a bare `edge_ha: true` maps to `edge_ha`, `edge_ha: false` maps to `standalone`; an explicit `deployment_type` always wins. An HA payload with **no** `vrrp.instances` is not rejected — a default lan-side instance is derived (VIP = LAN gateway `.1`, `group` = legacy `vrrp_group` else the LAN VLAN), exactly as the UI prefills.

### `vrrp` instance list

```json
{ "instances": [ { "side": "lan|wan", "vlan": 248, "vip": "192.168.248.1", "group": 248 } ],
  "ec01_priority": 200, "ec02_priority": 128 }
```

- `side` is per instance: `lan` **or** `wan`. VRRP is **not** WAN-exclusive — either HA type may carry lan-side and/or wan-side instances.
- `group` defaults to the instance `vlan` when omitted on input (always present in the manifest).
- `vip` must be a valid IPv4 address; HA types require at least one instance with a valid vip.
- Priorities default to 200/128 (range 1-255).
- `standalone` drops `vrrp` entirely (`null`) and ignores any instances supplied.

## Traditional-HA example (modeled on PITT1)

PITT1 runs traditional HA: no cross-connect; each appliance has its own WAN, and VRRP runs on the WAN VLANs of a shared L2 segment (both peers resolve to their wan0 sub-interfaces — wan0.10/wan0.11 — priorities 200/128; per-peer wan1 mapping is not modeled, see `orch_deploy._vrrp_interface`):

```json
{
  "schema_version": 2,
  "generated_utc": "2026-12-05T20:00:00Z",
  "site": {
    "name": "Pittsgrove",
    "code": "PITT1",
    "address": "100 Main St, Pittsgrove, NJ",
    "country_code": "US",
    "timezone": "America/New_York",
    "lat": 39.55,
    "lng": -75.12,
    "geocode_needed": false,
    "notes": "Traditional HA — each appliance has its own WAN"
  },
  "lan": {
    "cidr": "192.168.3.0/24",
    "vlan": 3,
    "gateway": "192.168.3.1",
    "ec01_ip": "192.168.3.2",
    "ec02_ip": "192.168.3.3"
  },
  "edge_ha": false,
  "deployment_type": "traditional_ha",
  "vrrp": {
    "instances": [
      { "side": "wan", "vlan": 10, "vip": "10.254.0.1", "group": 10 },
      { "side": "wan", "vlan": 11, "vip": "10.254.0.10", "group": 11 }
    ],
    "ec01_priority": 200,
    "ec02_priority": 128
  },
  "wan_labels": { "ec01": ["LOCAL_INET", "LOCAL_INET2"], "ec02": ["LOCAL_INET", "LOCAL_INET2"] },
  "region": "NorthAmerica",
  "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
  "base_license_tier": { "display": "Unlimited", "bandwidth": 1000000000 },
  "advanced_security_license": true,
  "ids_mode": "ips_lookaside",
  "hpe_sse": true,
  "mist_onboarding": true
}
```

## Field semantics for the pipeline

- `deployment_type`: read this, not the derived `edge_ha`. `standalone` → single-appliance site: `lan.ec02_ip` and `vrrp` are `null`; no DHCP failover, no cluster init.
- `vrrp.instances[].side` decides where each instance lives: `lan` (SPR1-style VRRP on lan0.248) or `wan` (PITT1-style VRRP on wan0.10/wan0.11). Never assume wan-only.
- `ids_mode`: `off` | `ids` | `ips_lookaside` (IPS-Performant) | `ips_inline`. Anything but `off` requires `advanced_security_license: true` (warning).
- `wan_labels` behavior depends on HA type: `edge_ha` mirrors an identical pair by reversing EC02's list; `traditional_ha` keeps the same label per VLAN on both peers. Deliberate asymmetries are preserved. Labels are names: 1-2 per appliance, each 2-32 chars of `A-Z 0-9 _ -`.
- `geocode_needed: true` → the pipeline must resolve lat/lng (Nominatim) before Orchestrator approval.
- `template_groups` must match the reference site set exactly.
- `deployment_lane`: `wizard` (default) | `preconfig_ztp`. Selects how EdgeConnect config is delivered. `wizard` emits the appliance-approval wizard payloads (`wizard-ec0N.json`). `preconfig_ztp` stages the same config on the Orchestrator as preconfig YAML **before** appliance approval (ZTP): `POST /gms/appliance/preconfiguration/validate` + `POST /gms/appliance/preconfiguration` (form data, `configData` = base64 of the YAML, `autoApply: false`). **[2026-12-09 ZTP lane redesign]** in the `preconfig_ztp` lane the stage runs immediately after discovery (`ecv_register`) and BEFORE approval (`orch_group`), so approval auto-applies the staged YAML — the ECOS image upgrade rides the YAML's `applianceInfo.softwareVersion` pin (manifest `ecos_version`); there is no separate upgrade stage in either default lane. VRRP, DHCP failover, and cluster-init remain post-approval steps in both lanes (documented in the YAML header). The CLI can override the manifest with `--lane`.
  A retained saved instance (completed retirement without a verified replacement) may Execute only with `preconfig_ztp`; web and saved-manifest CLI wizard Execute refuse with guidance to use preconfig/ZTP. Dry runs and ordinary wizard builds remain supported.

## Interfaces mode (issue #15)

A site may carry an optional `interfaces` list instead of the single-LAN
fields. **1+ rows = interface mode**: the payload switches over completely;
with no `interfaces` key the legacy single-LAN path above runs unchanged
(byte-identical manifest, no `interfaces` key).

### Input rows (`SiteInput.interfaces`, max 16)

| field | type | applies to | meaning |
|---|---|---|---|
| `role` | `lan` \| `wan` | both | segment role (default `lan`) |
| `name` | string | both | EdgeConnect interface name `lan0`…`wan3` — the role derives from its prefix (`lan*` → lan, `wan*` → wan), a prefix that contradicts `role` is rejected; blank = first free `lan{N}`/`wan{N}` of the row's role |
| `vlan` | int 1-4094 | both | required, unique per site |
| `cidr` | string | both | the segment's /24 (LAN rows use the live picker, WAN rows free text — see scope note) |
| `dhcp` | bool | both | DHCP server on this segment |
| `gateway` | IPv4 | LAN only | optional override of the derived `.1` |
| `label` | string | WAN only | WAN label **name** (live list, `A-Z 0-9 _ -`) |
| `vrrp` | bool | both | enable VRRP on this segment |
| `vip` | IPv4 | WAN only | explicit WAN-side VRRP address |

A site needs **>= 1 interface, >= 1 of them a LAN**; `[]` is rejected
("at least one interface is required").  `name` is checked per row under the
same `interfaces` key: it must look like `lan0`/`wan1`, its prefix must match
the row's `role`, and no name may be used by more than one interface of the
site.

### Derived values (never user-entered)

Appliance addresses are computed from the row's `cidr` at manifest build
time, with standalone LAN addresses following each row's gateway:

- **LAN rows**: gateway `.1`; standalone EC01 owns the gateway, while HA
  EC01 and EC02 use `.2` and `.3`. A gateway override also sets the
  standalone EC01 address.
- **WAN rows**: nexthop `.1`, ec01 `.30`, ec02 `.31` — e.g.
  `192.168.92.0/24` → nexthop `192.168.92.1`, ec01 `.30`, ec02 `.31`.
- A **LAN row's VRRP VIP is always its gateway** (`.1`, or the `gateway`
  override); a **WAN row's VIP is the explicit `vip`** field.
- `gateway` is only meaningful on a LAN row, `label`/`vip` only on a WAN
  row; the pipeline reads the derived values, never raw user input.

### Manifest shape

`interfaces` is inserted **immediately after `lan`**; every other key keeps
the v2 contract order:

`schema_version, generated_utc, site, lan, interfaces, edge_ha, deployment_type, vrrp, wan_labels, region, template_groups, base_license_tier, advanced_security_license, ids_mode, hpe_sse, mist_onboarding`

```json
"lan":    { "cidr": "192.168.40.0/24", "vlan": 40, "gateway": "192.168.40.1",
            "ec01_ip": "192.168.40.2", "ec02_ip": "192.168.40.3" },
"interfaces": [
  { "role": "lan", "name": "lan0", "vlan": 40, "cidr": "192.168.40.0/24",
    "dhcp": false,
    "gateway": "192.168.40.1", "ec01_ip": "192.168.40.2",
    "ec02_ip": "192.168.40.3", "vip": "192.168.40.1", "vrrp": true },
  { "role": "wan", "name": "wan0", "vlan": 92, "cidr": "192.168.92.0/24",
    "dhcp": false,
    "label": "LOCAL_INET", "nexthop": "192.168.92.1",
    "ec01_ip": "192.168.92.30", "ec02_ip": "192.168.92.31",
    "vip": "", "vrrp": false }
]
```

- The legacy `lan` block is derived from the **first LAN interface**, so
  every pipeline stage that reads `lan` keeps working unchanged.
- **`name` drives the rendered interface names** (issue #30) — but only a
  **fully named** manifest (every row carrying a resolved `name`) renders
  **one `modeIfs` entry per row**: the first LAN row is `rtr1`, the first
  WAN row `rtr2`, and every later row takes the next free `rtr5`/`rtr6`/…
  `devNum` **in manifest order**, each with exactly one `applianceIPs`
  entry (the `rtr5+` entries are appended **before** edge_ha's `rtr3`/
  `rtr4`; a site with no WAN rows still ships `rtr2` with an empty
  `applianceIPs`). If **any** row lacks a `name`, the historic stacked
  roster renders instead — `rtr1`/`rtr2` hold every address — so the two
  shapes are never mixed, and VRRP falls back to the positional
  `<role>0.<vlan>` derivation. On a fully named manifest each VRRP
  instance renders as `<name>.<vlan>` on its own row's interface
  (`lan1.40`, `wan2.93`).
- Every row always carries a resolved `name` — an explicit pick, else the
  first free `lan{N}`/`wan{N}` of the row's role — **skipping whatever the
  deployment type reserves**: under `edge_ha`, `wan1` is the HA
  cross-connect (`rtr3`/`rtr4`), so blank WAN rows resolve `wan0`, `wan2`,
  … and validation rejects an explicit `wan1` pick with
  *"interface name 'wan1' is reserved for the edge_ha HA link"*.
  `traditional_ha`/`standalone` reserve nothing and keep `wan1`.
- `wan_labels` still comes from the legacy `wan_labels` pair (the peer
  18/19 swap); WAN rows carry their own `label` name for the address rows.
- `vrrp.instances` are derived from the per-row `vrrp` toggles when the
  input sends an empty list (LAN VIP = gateway, WAN VIP = the row's `vip`);
  an explicit instance list always wins. `standalone` drops `vrrp` to
  `null` and `ec02_ip` to `null` on every row, exactly as before.
- **Cross-site dedup is LAN-only**: WAN rows skip the reserved list only
  (lab WANs legitimately live inside `192.168.92/93.0/24`); duplicate IPs
  are checked **per site**, duplicate VLANs across the whole submission.

### Legacy fields in interface mode

The UI sends `lan_cidr: ""`, `vlan: null`, `gateway_ip/ec01_ip/ec02_ip:
null` and `vrrp.instances: []` — the server **ignores** them and derives
everything from the rows. Sending neither the legacy fields nor any
interface row is the legacy path (blank `lan_cidr` then errors under
`lan_cidr` as always).

### Errors

Every interface-mode message — row rules, VRRP derivation failures, and the
HA "needs a VRRP-enabled interface" gate — is keyed under the single
visible section name **`interfaces`**
(`{"interfaces": ["interface 2 (wan): ..."]}`), never under `lan_cidr`,
`vlan`, `vrrp` or the IP fields.

### Scope note

`cidr` on an interface row is still validated as an IPv4 /24 (LAN rows
additionally inside `192.168.0.0/16`), but the control behind it now
differs by role:

- **LAN rows use the live next-free picker** (issue #18/#30): the subnet
  is a `<select>` of the server-computed free /24s — the same list the
  legacy LAN field offers — with the current value kept visible if it is
  no longer on it.
- **WAN rows stay free text by design**: lab uplinks
  (`192.168.92/93.0/24`) are reserved and therefore never appear in the
  free list, so a typed WAN subnet is the only way to express them.

## v1 (deprecated)

v1 manifests had `schema_version: 1`, a boolean `edge_ha` as input, and `vrrp: {group, ec01_priority, ec02_priority}` (single group, LAN side only). They remain readable: `summarize()` maps `edge_ha: false` to `deployment_type: "standalone"` for the saved-sites table, but new saves always emit v2.

## Pipeline stages driven by this manifest

1. EVE-NG lab clone (identity transform) — name, code
2. Orchestrator group/approval/site — code, lat/lng, region
3. Deployment (LAN/WAN/HA/DHCP) — lan, deployment_type, vrrp, wan_labels
4. Overlays, tunnels — region
5. Templates — template_groups
6. Licensing (base tier + AAS) — base_license_tier, advanced_security_license
7. IDS/IPS — ids_mode
8. HPE SSE — hpe_sse
9. Mist (WAN Assurance, registration, site assignment) — mist_onboarding
10. Mist switch template (`preconfig_ztp` lane) — renders a Juniper Mist org-level switch template (`POST /orgs/{org}/networktemplates`, name `<CODE>-vEX-Baseline`) with LAB-CORE 254 as a literal, the site VLAN as the site-scoped `site_vlan` var, and port usages mirroring the console sequence (trunk ge-0/0/0-1, access ge-0/0/2-4 `stp_edge`, trunk-native-labcore ge-0/0/9). Artifacts: `mist-switch-template.json`, `mist-site-vars.json` (GET-then-PUT `vars` merge on the site), `mist-switch-template-assign.json`. The 19-command `vex-base` console runbook stays as an explicitly-labeled fallback artifact.
11. Preconfig ZTP (`preconfig_ztp` lane, runs right after deployment) — per-appliance `preconfig-ec0N.yaml`, `preconfig-validate-ec0N.json`, `preconfig-create-ec0N.json`. In this lane the wizard payloads (`wizard-ec0N.json`) are omitted; `deploy-ec0N.json`, `vrrp-*`, and `cluster-init.json` remain as data artifacts in both lanes.
