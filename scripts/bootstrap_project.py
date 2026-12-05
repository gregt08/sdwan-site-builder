#!/usr/bin/env python3
"""Bootstrap repo project management: labels, milestones, and the initial backlog.

Run once when a Contents+Issues-write token is available:
    GH_TOKEN=<token> python3 scripts/bootstrap_project.py
Idempotent: existing labels/milestones are skipped.
"""
import json, os, sys, urllib.request, urllib.error

TOKEN = os.environ.get("GH_TOKEN")
REPO = "gregt08/sdwan-site-builder"
if not TOKEN:
    sys.exit("Set GH_TOKEN (fine-grained PAT with Issues/Labels/Milestones write)")

def api(method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/{path}", data=data,
                                 method=method,
                                 headers={"Authorization": f"token {TOKEN}",
                                          "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            body = r.read().decode() or "{}"
            return r.status, json.loads(body)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:200]

LABELS = [
    ("feature", "0e8a16", "New capability"),
    ("bug", "d73a4a", "Something is broken"),
    ("infra", "1d76db", "Deployment / hosting / traefik / docker"),
    ("docs", "0075ca", "Documentation"),
    ("pipeline", "5319e7", "EVE/Orchestrator/Mist build-pipeline integration"),
    ("needs-review", "fbca04", "Waiting on Hermes review gate"),
]

MILESTONES = [
    ("v1.0 — MVP form + manifests", "Form, validation, manifest export, deploy to CT 116 + traefik"),
    ("v1.1 — pipeline integration", "Dispatch manifests into the build pipeline; geocode integration"),
]

BACKLOG = [
    # (title, body, labels, milestone_idx)
    ("Initial code drop: app + tests from coder session",
     "Commit the FastAPI app, schemas, validators, frontend, Dockerfile, compose, and pytest suite.\n\n"
     "DoD: pytest green locally; app boots; /health 200.", ["feature"], 0),
    ("Deploy to docker-services (CT 116) behind traefik",
     "/opt/sdwan-site-builder on CT 116 (192.168.254.64), port 8100.\n\n"
     "Traefik route sitebuilder.lab.taylordit.com -> http://192.168.254.64:8100 via dynamic.yml on CT 106 "
     "(file provider; backup outside conf.d; validate YAML before push; journalctl check).\n\n"
     "DoD: curl https://sitebuilder.lab.taylordit.com/ returns the form page.", ["infra"], 0),
    ("Release v1.0.0",
     "Tag v1.0.0 with generated notes once MVP is verified in production.", ["infra"], 0),
    ("Geocode integration (Nominatim) for blank lat/lng",
     "Auto-resolve lat/lng from address when left blank; store provenance note (street-level centroid caveat).",
     ["feature"], 1),
    ("Dispatch manifests to the build pipeline",
     "POST/queue validated site specs to the Hermes pipeline that executes EVE/Orchestrator/Mist builds "
     "(Kanban card or watched directory). Keep the app credential-free.", ["pipeline"], 1),
    ("Auth via authentik (OIDC) before external exposure",
     "If the page is ever exposed beyond the lab network, put it behind authentik SSO like the other lab apps.",
     ["infra"], None),
]

def main():
    for name, color, desc in LABELS:
        st, _ = api("POST", "labels", {"name": name, "color": color, "description": desc})
        print(f"label {name}: {st}")
    ms_ids = []
    for title, desc in MILESTONES:
        st, body = api("POST", "milestones", {"title": title, "description": desc})
        ms_ids.append(body.get("number") if isinstance(body, dict) else None)
        print(f"milestone {title}: {st}")
    for title, body, labels, ms_idx in BACKLOG:
        payload = {"title": title, "body": body, "labels": labels}
        if ms_idx is not None and ms_ids[ms_idx]:
            payload["milestone"] = ms_ids[ms_idx]
        st, body = api("POST", "issues", payload)
        print(f"issue '{title}': {st}")

if __name__ == "__main__":
    main()
