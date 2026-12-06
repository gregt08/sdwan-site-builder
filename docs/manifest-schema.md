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

## Field semantics for the pipeline

- `deployment_type`: read this, not the derived `edge_ha`. `standalone` → single-appliance site: `lan.ec02_ip` and `vrrp` are `null`; no DHCP failover, no cluster init.
- `vrrp.instances[].side` decides where each instance lives: `lan` (SPR1-style VRRP on lan0.248) or `wan` (PITT1-style VRRP on wan0.10/wan0.11). Never assume wan-only.
- `ids_mode`: `off` | `ids` | `ips_lookaside` (IPS-Performant) | `ips_inline`. Anything but `off` requires `advanced_security_license: true` (warning).
- `wan_labels` pairs are swapped between HA peers by design — never "fix" the asymmetry. Labels are names: 1-2 per appliance, each 2-32 chars of `A-Z 0-9 _ -`.
- `geocode_needed: true` → the pipeline must resolve lat/lng (Nominatim) before Orchestrator approval.
- `template_groups` must match the reference site set exactly.
- `deployment_lane`: `wizard` (default) | `preconfig_ztp`. Selects how EdgeConnect config is delivered. `wizard` emits the appliance-approval wizard payloads (`wizard-ec0N.json`). `preconfig_ztp` stages the same config on the Orchestrator as preconfig YAML **before** appliance approval (ZTP): `POST /gms/appliance/preconfiguration/validate` + `POST /gms/appliance/preconfiguration` (form data, `configData` = base64 of the YAML, `autoApply: false`). VRRP, DHCP failover, and cluster-init remain post-approval steps in both lanes (documented in the YAML header). The CLI can override the manifest with `--lane`.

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
