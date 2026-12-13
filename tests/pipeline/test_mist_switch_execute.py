"""Issue #33 chunk 8 — mist_switch_template execute: guarded template
create (GET list gate, id from POST response or GET readback) and the
GET-merge-PUT site vars merge (never PUT without the fresh GET; foreign
vars preserved; identical merged body skips the PUT).  Mocked transport
only: the autouse socket fence stays untouched — every HTTP attempt is
faked at the pipeline.http transport seam, so no test constructs a real
socket.

Covers the chunk-8 acceptance criteria:

1. happy path — exact call sequence (templates gate GET -> create POST
   -> sites lookup GET -> site GET -> merged PUT), exact bodies,
   template id + vars-merge result in the detail;
2. idempotent re-run — template exists (skip, keep id), vars already
   merged (PUT body identical to the fresh GET) -> no POST, no PUT, skip
   reasons recorded, exact dispatch list;
3. foreign ``vars`` keys PRESERVED in the PUT body;
4. unrecognized readback shapes — including non-dict rows inside a
   recognized envelope — refuse loudly before any POST/PUT, for both
   the template list and the site list/row;
5. site absent -> legible failure naming the site before any PUT
   (mist_site owns creation);
6. failure at call N -> prior calls in ``report["landed_calls"]``,
   stage ``ok: False``, later stages skipped;
7. dry-run parity — byte-identical artifacts + summary, no calls, no
   execute artifact;
8. MIST_TOKEN VALUE absent from every record/artifact/report JSON.

No env VALUE is ever printed; fake tokens are obvious placeholders.
"""
from __future__ import annotations

import email.message
import io as _io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from pipeline import build_site
from pipeline import http as http_module
from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO
from pipeline.stages import mist_switch_template, orch_deploy, orch_extras

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk8",
    "MIST_TOKEN": "fake-mist-token-chunk8",
    "MIST_ORG_ID": "org-uuid-chunk8",
}

MIST_ORG = "org-uuid-chunk8"
MIST_BASE = "https://api.mistsys.com/api/v1"

TEMPLATES_URL = MIST_BASE + f"/orgs/{MIST_ORG}/networktemplates"
SITES_URL = MIST_BASE + f"/orgs/{MIST_ORG}/sites"
# [Live 2026-12-09, run 0710d815] site-DETAIL endpoints are
# top-level /sites/{id} — org-scoped 404s.
SITE_URL = MIST_BASE + "/sites/{site_id}"

TEMPLATE_ID = "tpl-uuid-chunk8"
TEMPLATE_NAME = "SPR1-vEX-Baseline"

SITE_ID = "f21a1c72-0000-4000-8000-00000000c808"

#: Foreign site vars already live in the org (the site-code/vlan
#: variable pattern) — the merge must PRESERVE both, never clobber.
FOREIGN_VARS: dict[str, str] = {
    "site_code": "SPR1",
    "partner_gateway": "192.168.99.1",
}

#: wizard-order stages after this one: skipped when the stage fails.
STAGES_AFTER_MIST_SWITCH = ["console_plan", "verify"]


def site_detail_url() -> str:
    return SITE_URL.format(site_id=SITE_ID)


# ------------------------------------------------------------- fixtures
def spring_manifest() -> dict[str, Any]:
    """Spring-Taylor shaped manifest (chunk-7 spec shape — the tags /
    mgmt-IP / MAC mappings are mist_site/orch inputs, unused here)."""
    return {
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
            "geocode_needed": False,
            "notes": "",
        },
        "lan": {
            "cidr": "192.168.248.0/24",
            "vlan": 248,
            "gateway": "192.168.248.1",
            "ec01_ip": "192.168.248.2",
            "ec02_ip": "192.168.248.3",
        },
        "edge_ha": True,
        "deployment_type": "edge_ha",
        "vrrp": {
            "instances": [
                {"side": "lan", "vlan": 248, "vip": "192.168.248.1",
                 "group": 248},
            ],
            "ec01_priority": 200,
            "ec02_priority": 128,
        },
        "wan_labels": {
            "ec01": ["LOCAL_INET", "LOCAL_INET2"],
            "ec02": ["LOCAL_INET2", "LOCAL_INET"],
        },
        "region": "NorthAmerica",
        "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
        "base_license_tier": {"display": "Unlimited",
                              "bandwidth": 1000000000},
        "advanced_security_license": True,
        "ids_mode": "ips_lookaside",
        "hpe_sse": True,
        "mist_onboarding": True,
    }


def write_manifest(tmp_path: Path, manifest: dict[str, Any]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays scripted
    outcomes — the same seam the chunk-1..7 suites fake."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self.outcomes: list[Any] = []

    def add(self, *outcomes: Any) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    def __call__(self, request: Any, timeout: float) -> Any:
        headers = {key.lower(): value for key, value in request.header_items()}
        self.seen.append({
            "method": request.get_method(),
            "url": request.full_url,
            "headers": headers,
            "body": request.data,
            "timeout": timeout,
        })
        if not self.outcomes:
            return 200, b"{}"
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        _tag, status, body = outcome
        return status, body


def http_error(code: int, body: bytes = b"") -> urllib.error.HTTPError:
    """A REAL HTTPError (fp-backed) — the type ExecuteHttp must map."""
    return urllib.error.HTTPError(
        "https://api.mistsys.com/api/v1/x", code, f"HTTP {code}",
        email.message.Message(), _io.BytesIO(body),
    )


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def make_io(tmp_path: Path, fake: FakeTransport) -> StageIO:
    """Direct StageIO seam: the mist provider registered (every chunk-8
    call is mist-routed; org id rides in ctx, never env-read here)."""
    ledger = CallLedger()
    providers = {
        "orch": Provider(name="orch", base="https://orch.example/gms/rest",
                         headers={"X-Auth-Token": ENV["ORCH_API_KEY"]}),
        "mist": Provider(name="mist", base=MIST_BASE,
                         headers={"Authorization":
                                  f"Token {ENV['MIST_TOKEN']}"},
                         org_id=MIST_ORG),
    }
    return StageIO(dry_run=False, out_dir=tmp_path / "out",
                   http=ExecuteHttp(providers, ledger, transport=fake))


def make_ctx(**manifest_overrides: Any) -> BuildContext:
    manifest = spring_manifest()
    manifest.update(manifest_overrides)
    ctx = BuildContext.from_manifest(manifest)
    # org id rides in ctx (execute env is injected once by run_build);
    # stage tests pin it directly so no env coupling is needed.
    ctx.mist_org_id = MIST_ORG
    return ctx


# ------------------------------------------------------- scripted worlds
YODER_ROW: dict[str, Any] = {
    "id": "site-yoder", "name": "Yoder-Taylor",
    "address": "500 Yoder Rd", "country_code": "US",
    "timezone": "America/New_York",
    "latlng": {"lat": 39.9, "lng": -75.3},
}


def site_row(ctx: BuildContext) -> dict[str, Any]:
    """The site LIST row (name-matched lookup target)."""
    return {"id": SITE_ID, "name": ctx.name, "org_id": MIST_ORG}


def current_site_row(ctx: BuildContext,
                     **var_overrides: Any) -> dict[str, Any]:
    """The FRESH ``GET /orgs/{org}/sites/{site_id}`` row — full site
    object carrying the live foreign vars map (no ``site_vlan`` yet)."""
    site = ctx.manifest.get("site") or {}
    row: dict[str, Any] = {
        "id": SITE_ID,
        "name": ctx.name,
        "address": site.get("address") or "",
        "country_code": site.get("country_code") or "",
        "timezone": site.get("timezone") or "",
        "latlng": {"lat": site.get("lat"), "lng": site.get("lng")},
        "notes": ctx.site_notes,
        "org_id": MIST_ORG,
        "vars": dict(FOREIGN_VARS),
    }
    row["vars"].update(var_overrides)
    return row


def bound_site_row(ctx: BuildContext) -> dict[str, Any]:
    """A FRESH site row already carrying the template binding + vars —
    the fully-converged re-run world (zero PUTs)."""
    row = current_site_row(ctx, site_vlan=str(ctx.lan_vlan))
    row["networktemplate_id"] = TEMPLATE_ID
    return row


def template_row(ctx: BuildContext | None = None) -> dict[str, Any]:
    """The live template row: carries what this build RENDERS, so an
    idempotent re-run sees no drift (a bare {id, name} would now trigger the
    update PUT added 2026-12-13 for Greg's "make sure all the templates are
    fixed")."""
    row: dict[str, Any] = {"id": TEMPLATE_ID, "name": TEMPLATE_NAME}
    if ctx is not None:
        body = mist_switch_template.build_switch_template(ctx)["body"]
        row["networks"] = body["networks"]
        row["port_usages"] = body["port_usages"]
    return row


def happy_outcomes(ctx: BuildContext) -> tuple[Any, ...]:
    """Full first-run world: template absent, site present with foreign
    vars only -> create + lookup + fresh GET + merged PUT."""
    return (
        ok([]),                                   # 1 templates gate GET
        ok({"id": TEMPLATE_ID, "name": TEMPLATE_NAME}),  # 2 create POST
        ok([YODER_ROW, site_row(ctx)]),           # 3 sites lookup GET
        ok(current_site_row(ctx)),                # 4 fresh site GET
        ok(True),                                 # 5 merged PUT (+ binding)
    )


def rerun_outcomes(ctx: BuildContext) -> tuple[Any, ...]:
    """Idempotent re-run world: template exists, vars already merged
    (fresh GET body == the merged body) -> no POST, no PUT."""
    return (
        ok([template_row(ctx)]),                 # 1 templates gate — hit
        ok([YODER_ROW, site_row(ctx)]),           # 2 sites lookup GET
        ok(bound_site_row(ctx)),                  # 3 fresh: bound + merged
    )


def _section_blob(ctx: BuildContext) -> str:
    """BASE64 preconfig YAML carrying every section verify asserts."""
    import base64 as _b64

    lan = (ctx.manifest.get("lan") or {})
    vlan = lan.get("vlan") or 0
    vip = str(lan.get("gateway") or "")
    if not vip:
        for inst in ((ctx.manifest.get("vrrp") or {}).get("instances") or []):
            if isinstance(inst, dict) and inst.get("vip"):
                vip = str(inst["vip"])
                break
    body = {
        "deploymentInfo": {"haConfig": {}},
        "dhcpInfo": {"dhcpType": "server",
                     "dhcpInterfaceName": f"lan0.{vlan}"},
        "businessIntentOverlays": {"overlays": [{"name": "RealTime"}]},
        "appExpressGroups": ["common", "criticalapps",
                             "videoconferencing", "email"],
        "vrrp": {"vrrpEntries": [{"groupId": vlan or 1,
                                  "virtualIpAddress": vip}]},
    }
    return _b64.b64encode(json.dumps(body).encode()).decode()


def _verify_read_only_outcomes(ctx: BuildContext) -> list[Any]:
    """Chunk-11 verify: the post-build read-only world (every check
    passes; the ecv check skips — this manifest carries no
    ``appliance_macs``, the builder never guesses a MAC)."""
    payloads = {app: orch_deploy.build_deployment(ctx, app)
                for app in ctx.appliances}
    return [
        ok([{"nePk": ctx.ne_pk(app), "uuid": f"uuid-{app}",
             "applianceInfo": {"hostname": ctx.hostnames[app]}}
            for app in ctx.appliances]),                    # approved
        ok([{"nePk": ctx.ne_pk(app), "hostName": ctx.hostnames[app]}
            for app in ctx.appliances]),            # GET /appliance tree join
        ok([{"id": "6.Network", "name": "Network",
             "parentId": "0.Network"},
            {"id": "16.Network", "name": ctx.title,
             "parentId": "6.Network"}]),                    # group tree
        ok({pk: {"regionId": 1, "regionName": "NorthAmerica"}
            for pk in ctx.ne_pks}),                         # regions
        ok({ctx.code: {"clusterName": ctx.code, "inSync": True,
                       "members": list(ctx.ne_pks)}}),      # cluster
        # [Greg 2026-12-11] NO vrrp readback outcomes: verify dropped
        # the VRRP check with the preconfig-only lane
        ok({oid: list(ctx.ne_pks)
            for oid in orch_extras.OVERLAY_IDS}),           # overlays
        ok({"nePks": ["3.NE"] + ctx.ne_pks, "ids": [],
            "disabled": ["3.NE"], "ips_lookaside": list(ctx.ne_pks),
            "ips_inline": []}),                             # ids state
        ok([{"nePk": ctx.ne_pk(app),
             "licenseRequest": {"fx": orch_extras.build_license_desired_fx(
                 ctx, app)["fx"]}}
            for app in ctx.appliances]),                       # license
        ok({"enabled": [                                   # hpe sse
            {"nePk": pk, "priority": 1, "lastUpdateTime": 1700000000000}
            for pk in ctx.ne_pks]}),
        ok([YODER_ROW, current_site_row(ctx)]),             # sites
        ok([{"name": ctx.vex_hostname, "site_id": SITE_ID,
             "mac": "02:00:04:aa:bb:cc"}]),                 # inventory (vEX)

        # ---- verify's 2026-12-13 section readbacks (preconfig sections,
        # AppExpress association, switch template trunk) ----------------
        ok([{ "id": 60, "tag": f"{ctx.code}-EC01",
             "configData": _section_blob(ctx)},
            { "id": 61, "tag": f"{ctx.code}-EC02",
             "configData": _section_blob(ctx)}]),               # preconfig
        ok([{"nePk": pk, "appExpressGroupName": group}
            for pk in ctx.ne_pks
            for group in ("common", "criticalapps",
                          "videoconferencing", "email")]),   # appExpress
        ok([{"id": "tmpl-1", "name": f"{ctx.code}-vEX-Baseline",
             "port_usages": {"trunk": {
                 "mode": "trunk",
                 "networks": ["LAB-CORE", ctx.code],
                 "stp_edge": False}}}]),                     # switch trunk
    ]


def execute_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads(
        (tmp_path / "out" / "mist-switch-template-execute.json")
        .read_text(encoding="utf-8"))


# ------------------------------------------------------------ happy path
def test_execute_happy_path_call_sequence(tmp_path: Path) -> None:
    """AC1 + AC3: exact dispatch list, exact bodies, template id +
    vars-merge result in the detail, foreign vars PRESERVED in the PUT
    body, no secret VALUE anywhere."""
    ctx = make_ctx()
    fake = FakeTransport().add(*happy_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    seen = fake.seen
    assert [(call["method"], call["url"]) for call in seen] == [
        ("GET", TEMPLATES_URL),       # guarded-create gate
        ("POST", TEMPLATES_URL),      # create
        ("GET", SITES_URL),           # site lookup BY NAME
        ("GET", site_detail_url()),   # fresh row (never PUT without it)
        ("PUT", site_detail_url()),    # the merged vars+binding PUT
    ]
    assert seen[0]["headers"]["authorization"] == \
        f"Token {ENV['MIST_TOKEN']}"

    # ---- bodies -------------------------------------------------------
    # the create body is exactly the dry-run artifact's (FLAT — the
    # nested network_template envelope 400s live, run a2cede1c)
    assert json.loads(seen[1]["body"]) == \
        mist_switch_template.build_switch_template(ctx)["body"]
    # the PUT body is the FRESH row with the stage var merged in — every
    # foreign var survives and every site field rides along untouched
    put_body = json.loads(seen[4]["body"])
    assert put_body["vars"] == dict(FOREIGN_VARS, site_vlan="248")
    assert put_body["timezone"] == "America/Chicago"
    assert put_body["name"] == "Spring-Taylor"
    assert put_body["id"] == SITE_ID

    # ---- ledger -------------------------------------------------------
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 6))
    assert all(call["ok"] for call in calls)
    assert all(call["stage"] == "mist_switch_template" for call in calls)
    assert calls[1]["response_id"] == TEMPLATE_ID    # id_field lift
    for call in calls:
        assert "json" not in call and "body" not in call and "form" not in call

    # ---- execute-only artifact ----------------------------------------
    detail = execute_detail(tmp_path)
    assert detail["template"] == {
        "name": TEMPLATE_NAME, "template_id": TEMPLATE_ID, "created": True,
    }
    site = detail["site_vars"]
    assert site["put"] is True
    assert site["site_id"] == SITE_ID
    assert site["merged_vars"] == ["partner_gateway", "site_code",
                                  "site_vlan"]
    assert site["preserved_foreign_vars"] == ["partner_gateway",
                                             "site_code"]

    assert "template 'SPR1-vEX-Baseline' created" in result.summary
    assert f"id {TEMPLATE_ID}" in result.summary
    assert "site vars merged into 'Spring-Taylor'" in result.summary
    assert "2 foreign preserved" in result.summary
    assert result.artifacts[-1] == "mist-switch-template-execute.json"

    # ---- no secret VALUE reaches any record or artifact --------------
    for text in (json.dumps(io.calls), result.summary, json.dumps(detail)):
        assert ENV["MIST_TOKEN"] not in text
    for path in (tmp_path / "out").glob("*.json"):
        assert ENV["MIST_TOKEN"] not in path.read_text(encoding="utf-8")


# ------------------------------------------------------------ idempotency
def test_execute_idempotent_re_run(tmp_path: Path) -> None:
    """AC2: template exists (skip, keep id), vars already merged (PUT
    body identical to the fresh GET) -> zero POSTs, zero PUTs, skip
    reasons recorded, EXACT dispatch list asserted."""
    ctx = make_ctx()
    fake = FakeTransport().add(*rerun_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    seen = fake.seen
    # EXACT dispatch list: no template POST, no site PUT
    assert [(call["method"], call["url"]) for call in seen] == [
        ("GET", TEMPLATES_URL),
        ("GET", SITES_URL),
        ("GET", site_detail_url()),
    ]
    assert all(call["method"] == "GET" for call in seen)

    detail = execute_detail(tmp_path)
    assert detail["template"] == {
        "name": TEMPLATE_NAME, "template_id": TEMPLATE_ID, "created": False,
        "skip_reason": "same-name template exists (guarded create)",
    }
    site = detail["site_vars"]
    assert site["put"] is False
    assert site["skip_reason"] == (
        "vars already merged — PUT body identical to the fresh GET (no PUT)"
    )
    assert site["site_id"] == SITE_ID
    assert "exists (create skipped)" in result.summary
    assert "already merged in 'Spring-Taylor' (no PUT)" in result.summary
    assert ENV["MIST_TOKEN"] not in json.dumps(io.calls)


# ------------------------------------------------------ template id paths
def test_execute_post_response_without_id_uses_readback(
        tmp_path: Path) -> None:
    """The POST response carries no id -> the GET readback supplies it
    (the plan's id-from-readback half); the template must SHOW in it."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok([]),                        # templates gate — absent
        ok(True),                      # create POST — no id in response
        ok([template_row()]),          # readback GET — has the template
        ok([YODER_ROW, site_row(ctx)]),
        ok(current_site_row(ctx)),
        ok(True),                      # merged PUT (+ binding)
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", TEMPLATES_URL), ("POST", TEMPLATES_URL),
        ("GET", TEMPLATES_URL),       # the readback
        ("GET", SITES_URL), ("GET", site_detail_url()),
        ("PUT", site_detail_url()),
    ]
    detail = execute_detail(tmp_path)
    assert detail["template"] == {
        "name": TEMPLATE_NAME, "template_id": TEMPLATE_ID, "created": True,
        "id_source": "GET readback",
    }


def test_execute_post_readback_missing_template_fails(
        tmp_path: Path) -> None:
    """POST landed but the readback shows no such template -> legible
    refusal before any site call (never continue unverified)."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok([]),                        # templates gate — absent
        ok(True),                      # create POST — no id in response
        ok([]),                        # readback — template NOT there
        ok([YODER_ROW, site_row(ctx)]),   # never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "unverified template" in result.summary
    assert TEMPLATE_NAME in result.summary
    assert len(fake.seen) == 3
    assert fake.outcomes == [ok([YODER_ROW, site_row(ctx)])]


def test_execute_existing_template_without_id_fails(tmp_path: Path) -> None:
    """A gate-matched template row with no id cannot record the id the
    assign step depends on -> legible refusal before any write."""
    fake = FakeTransport().add(
        ok([{"name": TEMPLATE_NAME}]),   # matched, id-less
        ok(True),                        # the POST — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "carries no id" in result.summary
    assert TEMPLATE_NAME in result.summary
    assert len(fake.seen) == 1
    assert fake.outcomes == [ok(True)]


# ------------------------------------------------------------- site gate
def test_execute_site_absent_fails_before_any_put(tmp_path: Path) -> None:
    """AC5: the site row is absent -> legible failure naming the site;
    mist_site owns creation — this stage never creates it, never PUTs."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok([]),                                  # templates gate
        ok({"id": TEMPLATE_ID}),                 # create POST
        ok([YODER_ROW]),                         # sites — Spring absent
        ok(current_site_row(ctx)),               # never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "site 'Spring-Taylor' not found" in result.summary
    assert "mist_site owns site creation" in result.summary
    assert len(fake.seen) == 3          # templates gate + POST + lookup
    assert fake.outcomes == [ok(current_site_row(ctx))]
    assert not (tmp_path / "out" / "mist-switch-template-execute.json").exists()


def test_execute_site_row_without_id_fails(tmp_path: Path) -> None:
    """A name-matched site row with no id cannot address the PUT."""
    ctx = make_ctx()
    idless = {"name": ctx.name}
    fake = FakeTransport().add(
        ok([]),
        ok({"id": TEMPLATE_ID}),
        ok([YODER_ROW, idless]),
        ok(current_site_row(ctx)),       # never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok is False
    assert "carries no id" in result.summary
    assert "site-vars PUT" in result.summary
    assert len(fake.seen) == 3


# ---------------------------------------------------- shape refusals
def test_execute_template_list_unknown_shape_refuses_before_post(
        tmp_path: Path) -> None:
    """AC4: an unreadable templates gate is NOT 'no template exists' —
    creating from it would duplicate one.  Refuse loudly."""
    fake = FakeTransport().add(
        ok({"weird": 1}),   # templates GET — unknown envelope
        ok(True),           # the POST — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "refusing to create blind" in result.summary
    assert "networktemplates" in result.summary
    assert len(fake.seen) == 1
    assert fake.outcomes == [ok(True)]


def test_execute_template_list_envelope_non_dict_rows_refuse(
        tmp_path: Path) -> None:
    """AC4: a RECOGNIZED envelope holding non-dict rows refuses —
    'unreadable' is never read as 'empty' (that would create blind)."""
    fake = FakeTransport().add(
        ok({"templates": ["garbage"]}),   # recognized key, bad rows
        ok(True),                          # the POST — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(make_ctx(), io)

    assert result.ok is False
    assert "non-dict row" in result.summary
    assert "networktemplates" in result.summary
    assert len(fake.seen) == 1


def test_execute_template_list_bare_non_dict_rows_refuse(
        tmp_path: Path) -> None:
    """AC4 (bare-list half): the verified live shape is a bare list —
    a non-dict row in it refuses too."""
    fake = FakeTransport().add(
        ok([template_row(), "garbage"]),
        ok(True),    # the POST — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(make_ctx(), io)

    assert result.ok is False
    assert "non-dict row" in result.summary
    assert len(fake.seen) == 1


def test_execute_sites_list_unknown_shape_refuses_before_put(
        tmp_path: Path) -> None:
    """AC4: an unreadable sites list never proceeds to the site GET/PUT
    — a silent 'no sites' reading could hide the target site."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok([]),                        # templates gate
        ok({"id": TEMPLATE_ID}),       # create POST
        ok({"unexpected": "shape"}),   # sites GET — unknown envelope
        ok(current_site_row(ctx)),     # never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok is False
    assert "refusing to merge site vars blind" in result.summary
    assert "sites" in result.summary
    assert len(fake.seen) == 3
    assert fake.outcomes == [ok(current_site_row(ctx))]


def test_execute_sites_list_envelope_non_dict_rows_refuse(
        tmp_path: Path) -> None:
    """AC4: non-dict rows inside a recognized sites envelope refuse
    before any site GET/PUT."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok([]),
        ok({"id": TEMPLATE_ID}),
        ok({"sites": [YODER_ROW, "garbage"]}),
        ok(current_site_row(ctx)),     # never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok is False
    assert "non-dict row" in result.summary
    assert "sites" in result.summary
    assert len(fake.seen) == 3


def test_execute_site_row_non_dict_refuses_before_put(
        tmp_path: Path) -> None:
    """AC4 (the ROW half): the fresh site GET returning a non-dict
    refuses — the merge needs the live row, PUTting blind could clobber
    site fields."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok([]),
        ok({"id": TEMPLATE_ID}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(["not", "a", "dict"]),       # fresh site GET — unreadable
        ok(True),                       # the PUT — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "refusing to PUT blind" in result.summary
    assert SITE_ID in result.summary
    assert len(fake.seen) == 4
    assert fake.outcomes == [ok(True)]


def test_execute_site_vars_non_dict_refuses_before_put(
        tmp_path: Path) -> None:
    """AC4 (the vars half): a non-dict vars map refuses the merge —
    PUTting it back could clobber the live variable map."""
    ctx = make_ctx()
    bad_vars = current_site_row(ctx)
    bad_vars["vars"] = ["oops"]
    fake = FakeTransport().add(
        ok([]),
        ok({"id": TEMPLATE_ID}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(bad_vars),                  # fresh site GET — vars unreadable
        ok(True),                      # the PUT — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok is False
    assert "non-dict vars map" in result.summary
    assert len(fake.seen) == 4
    assert fake.outcomes == [ok(True)]


# ------------------------------------------------------------- failures
def test_execute_failure_at_call_n_records_prior_calls(
        tmp_path: Path) -> None:
    """AC6 (stage level): the merged PUT fails -> ok False, the four
    prior calls landed, artifacts on disk, no execute artifact."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok([]),
        ok({"id": TEMPLATE_ID}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(current_site_row(ctx)),
        http_error(500, b"mist exploded"),   # the PUT fails
    )
    io = make_io(tmp_path, fake)
    result = mist_switch_template.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ServerError:")
    assert "HTTP 500" in result.summary
    assert "mist exploded" in result.summary
    assert len(fake.seen) == 5
    calls = io.calls
    assert [call["ok"] for call in calls] == [True, True, True, True, False]
    assert calls[4]["stage"] == "mist_switch_template"
    # dry-run-style artifacts stay on disk; the execute one does not
    assert (tmp_path / "out" / "mist-switch-template.json").exists()
    assert (tmp_path / "out" / "mist-site-vars.json").exists()
    assert not (tmp_path / "out" /
                "mist-switch-template-execute.json").exists()


# ------------------------------------------------- build-level (run_build)
def test_execute_build_happy_path_report(tmp_path: Path,
                                         monkeypatch: pytest.MonkeyPatch
                                         ) -> None:
    """Build level: the stage alone plus its runbook tail lands exactly
    5 calls, ok True, no skipped stages, no token VALUE in the report."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    ctx = make_ctx()
    fake = FakeTransport().add(*happy_outcomes(ctx),
                               *_verify_read_only_outcomes(ctx))
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path, spring_manifest()), tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        stages="mist_switch_template,console_plan,verify",
    )

    assert exit_code == 0 and report["ok"] is True
    assert report["stages_run"] == ["mist_switch_template", "console_plan",
                                    "verify"]
    assert report["stages_skipped"] == []
    # 5 mist_switch_template calls + chunk-11's read-only verify GETs
    # (the ecv check skips: the chunk-8 manifest carries no
    # appliance_macs — the vEX row check still runs; -2: verify no
    # longer reads vrrp)
    assert report["landed_calls"] == 19
    assert report["failed_calls"] == 0
    by_name = {stage["name"]: stage for stage in report["stages"]}
    stage = by_name["mist_switch_template"]
    assert stage["ok"] is True
    assert f"id {TEMPLATE_ID}" in stage["summary"]
    assert "site vars merged into 'Spring-Taylor'" in stage["summary"]
    verify_stage = by_name["verify"]
    assert verify_stage["ok"] is True
    assert "14 check(s): 12 pass, 0 fail, 2 skipped" \
        in verify_stage["summary"]
    assert "verify-execute.json" in report["artifacts"]
    # console_plan stays runbook-only: no calls of its own
    assert len(fake.seen) == 19   # +1: verify orch-swg SSE read
    # AC8: no provider token VALUE reaches the report
    report_text = json.dumps(report)
    assert ENV["MIST_TOKEN"] not in report_text
    assert ENV["ORCH_API_KEY"] not in report_text
    for path in (tmp_path / "out").glob("*.json"):
        assert ENV["MIST_TOKEN"] not in path.read_text(encoding="utf-8")


def test_execute_build_failure_skips_later_stages(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC6 (build level): the merged PUT fails -> stage ok False in
    report.json, prior calls in ``report["landed_calls"]``, the later
    stages skipped, no token VALUE in the report."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok([]),
        ok({"id": TEMPLATE_ID}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(current_site_row(ctx)),
        http_error(500, b"mist exploded"),   # the PUT fails
    )
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path, spring_manifest()), tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        stages="mist_switch_template,console_plan,verify",
    )

    assert exit_code == 1 and report["ok"] is False
    by_name = {stage["name"]: stage for stage in report["stages"]}
    stage = by_name["mist_switch_template"]
    assert stage["ok"] is False
    assert stage["summary"].startswith("ServerError:")
    assert "HTTP 500" in stage["summary"]
    assert report["landed_calls"] == 4
    assert report["failed_calls"] == 1
    calls = report["calls"]
    assert [call["seq"] for call in calls] == list(range(1, 6))
    assert calls[4]["stage"] == "mist_switch_template"
    assert calls[4]["ok"] is False
    # execute implies stop-on-failure: the runbook tail is skipped
    assert report["stages_skipped"] == STAGES_AFTER_MIST_SWITCH
    assert len(fake.seen) == 5
    report_text = json.dumps(report)
    assert ENV["MIST_TOKEN"] not in report_text
    assert ENV["ORCH_API_KEY"] not in report_text


# -------------------------------------------------------- dry-run parity
def test_dry_run_output_unchanged(tmp_path: Path) -> None:
    """AC7: dry-run keeps the exact historical artifacts and summary —
    no calls, no execute artifact, execute wiring invisible."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = mist_switch_template.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == [
        "mist-switch-template.json", "mist-site-vars.json",
        "mist-switch-template-assign.json",
    ]
    # the exact pre-execute summary string
    assert result.summary == (
        "org template 'SPR1-vEX-Baseline' (LAB-CORE 254 + {{site_vlan}} "
        "site var) + 3 port binding(s); console 19-command base kept as "
        "fallback"
    )
    assert io.calls == []
    assert not (tmp_path / "out" /
                "mist-switch-template-execute.json").exists()


def test_dry_run_stage_makes_no_call_attempts(tmp_path: Path) -> None:
    """The dry-run stage never reaches io.call (which would raise
    NetworkDisabled) — execute wiring is invisible on this path."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    mist_switch_template.run(make_ctx(), io)
    assert io.calls == []
    assert not (tmp_path / "out" /
                "mist-switch-template-execute.json").exists()


def test_mist_onboarding_false_skips_execute(tmp_path: Path) -> None:
    """The stage gate short-circuits identically in execute mode."""
    ctx = make_ctx(mist_onboarding=False)
    io = make_io(tmp_path, FakeTransport())
    result = mist_switch_template.run(ctx, io)

    assert result.ok is True
    assert result.summary == "mist_onboarding=false — stage skipped"
    assert result.artifacts == []
    assert io.calls == []


# ------------------------------------------------------------ helpers
def test_template_id_from_shapes() -> None:
    """Only a truthy string/int id counts; anything else is 'absent'
    so the caller falls back to the GET readback."""
    pick = mist_switch_template._template_id_from
    assert pick({"id": " tpl-1 "}) == "tpl-1"
    assert pick({"id": 42}) == "42"
    assert pick({"id": ""}) is None
    assert pick({"id": None}) is None
    assert pick({"id": True}) is None       # bool is never an id
    assert pick({"other": "x"}) is None
    assert pick("not-a-dict") is None
    assert pick(["not", "a", "dict"]) is None


def test_list_rows_shapes() -> None:
    """[U] envelope shapes tolerate where a misread would be dangerous,
    and refuse loudly otherwise — for BOTH list gates."""
    rows = mist_switch_template._list_rows
    tpl = [{"id": "t1"}]
    assert rows(tpl, mist_switch_template._TEMPLATES_ENVELOPE_KEYS,
                "GET x", "why") == tpl
    assert rows({"networktemplates": tpl},
                mist_switch_template._TEMPLATES_ENVELOPE_KEYS,
                "GET x", "why") == tpl
    assert rows({"data": tpl},
                mist_switch_template._TEMPLATES_ENVELOPE_KEYS,
                "GET x", "why") == tpl
    assert rows([], mist_switch_template._TEMPLATES_ENVELOPE_KEYS,
                "GET x", "why") == []
    with pytest.raises(ValueError, match="non-dict row"):
        rows(["garbage"], mist_switch_template._TEMPLATES_ENVELOPE_KEYS,
             "GET x", "why")
    with pytest.raises(ValueError, match="refusing to create blind"):
        rows({"weird": 1}, mist_switch_template._TEMPLATES_ENVELOPE_KEYS,
             "GET /orgs/{org}/networktemplates",
             "refusing to create blind: why")
    with pytest.raises(ValueError, match="refusing to merge"):
        rows(None, mist_switch_template._SITES_ENVELOPE_KEYS,
             "GET /orgs/{org}/sites", "refusing to merge site vars blind")
    with pytest.raises(ValueError, match="non-dict row"):
        rows({"sites": ["garbage"]},
             mist_switch_template._SITES_ENVELOPE_KEYS, "GET x", "why")


def test_require_site_row_shapes() -> None:
    """The fresh site GET must be a dict — anything else refuses before
    the PUT (never PUT without the live row)."""
    require = mist_switch_template._require_site_row
    row = {"id": SITE_ID, "vars": {}}
    assert require(row, SITE_ID) is row
    with pytest.raises(ValueError, match="refusing to PUT blind"):
        require(["not", "a", "dict"], SITE_ID)
    with pytest.raises(ValueError, match="refusing to PUT blind"):
        require(None, SITE_ID)
    with pytest.raises(ValueError, match=SITE_ID):
        require("oops", SITE_ID)
