# Manifest schema (v1)

Exported per site by `GET /api/sites/{code}/manifest`. The build pipeline consumes this shape directly.

```json
{
  "schema_version": 1,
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
  "vrrp": { "group": 248, "ec01_priority": 200, "ec02_priority": 128 },
  "wan_labels": { "ec01": ["18", "19"], "ec02": ["19", "18"] },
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

- `edge_ha: false` → single-appliance site: `lan.ec02_ip` and `vrrp` are `null`; no DHCP failover, no cluster init.
- `ids_mode`: `off` | `ids` | `ips_lookaside` (IPS-Performant) | `ips_inline`. Anything but `off` requires `advanced_security_license: true` (warning).
- `wan_labels` pairs are swapped between HA peers by design — never "fix" the asymmetry.
- `geocode_needed: true` → the pipeline must resolve lat/lng (Nominatim) before Orchestrator approval.
- `template_groups` must match the reference site set exactly.

## Pipeline stages driven by this manifest

1. EVE-NG lab clone (identity transform) — name, code
2. Orchestrator group/approval/site — code, lat/lng, region
3. Deployment (LAN/WAN/HA/DHCP) — lan, vrrp, wan_labels
4. Overlays, tunnels — region
5. Templates — template_groups
6. Licensing (base tier + AAS) — base_license_tier, advanced_security_license
7. IDS/IPS — ids_mode
8. HPE SSE — hpe_sse
9. Mist (WAN Assurance, registration, site assignment) — mist_onboarding
