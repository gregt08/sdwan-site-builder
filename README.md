# SD-WAN Site Builder

Web interface for specifying, validating, and exporting **TI Solutions client-site build manifests** for the lab pipeline: EVE-NG topology clones → HPE EdgeConnect Orchestrator configuration → Mist WAN Assurance onboarding.

## What it does

- Input **N sites** per submission with per-site options:
  - Name, site code, full address, lat/lng, country, timezone
  - LAN subnet (/24), VLAN, gateway/EC01/EC02 addressing (auto-derived)
  - **Edge HA** on/off (VRRP priorities when on)
  - **HPE SSE** on/off, **Mist onboarding** on/off
  - **IDS/IPS mode** (off / IDS / IPS-Performant / IPS-Inline)
  - **Advanced Security license** on/off, base license tier
  - Template groups, region, WAN labels, notes
- Server-side validation: site-code collisions, LAN subnet collisions against known lab subnets and saved sites, VLAN uniqueness, addressing sanity, IPS-without-license warnings
- Export **build manifests** in the exact JSON shape the build pipeline consumes (schema_version 1) — per-site download or bulk zip
- **Build (dry run)** button: run the full pipeline in-process for any saved site with live stage-by-stage status, artifacts on disk, and secret-scrubbed responses — see [docs/build-api.md](docs/build-api.md)
- Evidence-gated, resumable teardown of a built site — see [docs/decommissioning.md](docs/decommissioning.md)

## Architecture

- **Backend:** Python 3.12, FastAPI + uvicorn, pydantic v2 validation
- **Frontend:** single self-contained page (vanilla JS, no build tooling)
- **Storage:** JSON files on a mounted volume (`/data`) — no database server
- **Deployment:** Docker (docker-compose), hosted on the lab's `docker-services` LXC behind traefik at `sitebuilder.lab.taylordit.com`
- **No credentials in the app** — it captures specs and generates manifests; the build pipeline (Hermes + EVE/Orchestrator/Mist APIs) executes them

## Development workflow

- `main` is protected; changes land via PR with CI green (pytest)
- Issues + milestones track the backlog; labels: `feature` / `infra` / `bug` / `docs`
- Releases are tagged `vX.Y.Z` with generated notes

## Local development

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8100
python -m pytest tests/
```

## Deployment

```bash
docker compose up -d --build   # binds 8100:8100, volume ./data:/data
```

Traefik route: `sitebuilder.lab.taylordit.com` → `http://192.168.254.64:8100` (file provider, `dynamic.yml` on traefik CT).

## Reference sites (seed data)

Known LAN subnets and taken site codes are seeded in `data/seed.json` — extend as sites are built.

| Site  | Code | LAN              |
|-------|------|------------------|
| Pittsgrove-Taylor | PITT1 | 192.168.3.0/24   |
| Yoder-Taylor     | YOD1  | 192.168.253.0/24 |
| Sunnyvale-Taylor  | SUN1  | 192.168.249.0/24 |
| Spring-Taylor     | SPR1  | 192.168.248.0/24 |

Reserved: `192.168.92.0/24` (lab WAN), `192.168.254.0/24` (lab mgmt), `169.254.0.0/16` (HA links).
