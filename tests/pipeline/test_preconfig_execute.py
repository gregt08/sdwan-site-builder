"""Issue #33 chunk 5 — preconfig_ztp execute: form validate/create with
tag-based EC-V staging and the preconfiguration list-gate.  Mocked
transport only: the autouse socket fence stays untouched — every HTTP
attempt is faked at the pipeline.http transport seam, so no test
constructs a real socket.

Covers the chunk-5 acceptance criteria:

1. happy path — exact call sequence (list-gate GET -> all validate POSTs ->
   create POST per appliance), the create FORM asserting
   ``tag == appliance_tags[appliance]`` and ``serialNum == ""``;
2. list-gate — a pre-seeded same-name preconfig -> create
   skipped, stage ``ok: True``, skip reason recorded, zero POSTs
   (dispatch list asserted EXACTLY, not just success);
3. missing ``appliance_tags`` (or one appliance) in execute mode ->
   ``ok: False``, legible summary naming the key, zero dispatches;
4. validate failure (err payload) -> create never dispatched, the
   validate reason surfaced;
5. dry-run parity — byte-identical artifacts + summary, no
   ``preconfig-execute.json``, no calls.

No env VALUE is ever printed; fake tokens are obvious placeholders.  No
serial value appears anywhere: a virtual EC-V's serial is
portal-assigned at registration and can never be staged (Greg's
correction, 2026-12-07).
"""
from __future__ import annotations

import base64
import email.message
import io
import json
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from pipeline import build_site
from pipeline import http as http_module
from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO
from pipeline.stages import preconfig_ztp

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk5",
    "MIST_TOKEN": "fake-mist-token-chunk5",
    "MIST_ORG_ID": "org-uuid-chunk5",
}

ORCH_BASE = "https://orch.example/gms/rest"

GROUP_URL = ORCH_BASE + "/gms/group"
LIST_URL = ORCH_BASE + "/gms/appliance/preconfiguration"
VALIDATE_URL = LIST_URL + "/validate"
CREATE_URL = LIST_URL

#: Group-tree readback carrying the Spring node under 6.Network — the
#: ``_ensure_group`` FAST PATH (one read, zero writes).  [ZTP lane
#: redesign 2026-12-09: preconfig_ztp runs before orch_group, and the
#: live validator rejects a YAML whose group has no tree node — the
#: stage ensures the group exists before its first validate POST.]
GROUP_TREE: list[dict[str, Any]] = [
    {"id": "0.Network", "name": "Root", "parentId": ""},
    {"id": "6.Network", "name": "Spokes", "parentId": "0.Network"},
    {"id": "16.Network", "name": "Spring", "parentId": "6.Network"},
]
#: Same tree WITHOUT the Spring node — the ensure must create it.
GROUPLESS_TREE: list[dict[str, Any]] = GROUP_TREE[:2]


# ------------------------------------------------------------- fixtures
def spring_manifest(*, with_tags: bool = True,
                    partial_tags: bool = False) -> dict[str, Any]:
    """Spring-Taylor shaped manifest on the ``preconfig_ztp`` lane plus
    the execute-only ``appliance_tags`` mapping this stage consumes."""
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "generated_utc": "2026-12-05T20:00:00Z",
        "deployment_lane": "preconfig_ztp",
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
    if with_tags:
        if partial_tags:
            # Only ec01 tagged — ec02 must be named as missing.
            manifest["appliance_tags"] = {"ec01": "SPR1-EC01"}
        else:
            manifest["appliance_tags"] = {"ec01": "SPR1-EC01",
                                          "ec02": "SPR1-EC02"}
    return manifest


def write_manifest(tmp_path: Path, **kwargs: Any) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(spring_manifest(**kwargs)), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays scripted
    outcomes — the same seam the chunk-1/2/3/4 suites fake."""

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
        "https://orch.example/gms/rest/x", code, f"HTTP {code}",
        email.message.Message(), io.BytesIO(body),
    )


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def make_io(tmp_path: Path, fake: FakeTransport) -> StageIO:
    """Direct StageIO seam: injected ExecuteHttp + fake transport."""
    ledger = CallLedger()
    provider = Provider(name="orch", base=ORCH_BASE,
                        headers={"X-Auth-Token": "fake-orch-key-chunk5"})
    return StageIO(dry_run=False, out_dir=tmp_path / "out",
                   http=ExecuteHttp({"orch": provider}, ledger,
                                    transport=fake))


def make_ctx(**kwargs: Any) -> BuildContext:
    return BuildContext.from_manifest(spring_manifest(**kwargs))


def form_of(seen_entry: dict[str, Any]) -> dict[str, Any]:
    """The JSON body a dispatched POST carried, parsed.

    [Live calibration 2026-12-08, run aeff4fd5] the preconfig validate/
    create endpoints take application/json — the form-urlencoded shape
    draws HTTP 415 from the live orch."""
    assert seen_entry["headers"]["content-type"] == "application/json"
    return json.loads(seen_entry["body"].decode("utf-8"))


def detail_of(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "out" / "preconfig-execute.json")
                     .read_text(encoding="utf-8"))


# ------------------------------------------------------- scripted worlds
#: The list-gate rows carry names (the probe saw only an empty list, so
#: the row shape is [U] — dicts with a name key is the pyedgeconnect
#: reading).  No serial values anywhere: matching is by NAME here and
#: by TAG in the create form.
KNOWN_GOOD_SECTIONS = (
    "Appliance Info",
    "Applying Zones, interface labels, Segments and Zone indexes",
    "Applying license",
    "Applying deployment configuration",
    "Rebooting Appliance",
    "Associate Template",
    "Adding appliance to selected overlays",
    "Applying VRRP",
    "Applying IDS/IPS configuration",
    "Adding appliance to selected appExpressGroups",
    "Appliance Upgrade",
)


def _canonical_apply_sections() -> list[dict[str, Any]]:
    """Known-good live apply section shape (WAS1 rows 120/121, 2026-12-16)."""
    return [
        {"name": name, "taskStatus": 2, "completionStatus": True}
        for name in sorted(KNOWN_GOOD_SECTIONS)
    ]


PRECONFIG_ROWS: list[dict[str, Any]] = [
    {"id": 71, "name": "Spring-Taylor-EC01",
     "taskstatus": 2, "completionstatus": True,
     "result": _canonical_apply_sections()},
    {"id": 72, "name": "Spring-Taylor-EC02",
     "taskstatus": 2, "completionstatus": True,
     "result": _canonical_apply_sections()},
]

#: [2026-12-10 apply-health gate] the approved-row read the create path
#: performs after staging (no hostname match -> the boxes are not
#: discovered yet -> autoApply at discovery owns the apply).
APPROVED_URL = ORCH_BASE + "/appliance/approved"


def happy_outcomes() -> tuple[Any, ...]:
    """Group already exists (ensure fast-path) and an empty preconfig
    list, both appliances staged: the full 7-call run (the 7th is the
    apply-health gate's approved read — no match, fresh-build path)."""
    return (
        ok(GROUP_TREE),          # 1 GET  group ensure (present, no write)
        ok([]),                  # 2 GET  list-gate
        ok({"err": None}),       # 3 POST validate ec01
        ok({"err": None}),       # 4 POST validate ec02
        ok({"id": 501}),         # 5 POST create  ec01
        ok({"id": 502}),         # 6 POST create  ec02
        ok([]),                  # 7 GET  approved (apply-health gate)
    )


def test_execute_validate_empty_body_200_is_success(
        tmp_path: Path) -> None:
    """[Live calibration 2026-12-08, run d6de4932] a 200 with an EMPTY
    body is the orch's validate SUCCESS shape — errors ride a 400 with
    a text message, never an err field on 200.  The run must proceed to
    the create, not refuse the empty reply."""
    manifest = spring_manifest()
    ctx = BuildContext.from_manifest(manifest)
    fake = FakeTransport().add(
        ok(GROUP_TREE),          # 1 GET  group ensure (present)
        ok([]),                  # 2 GET  list-gate
        ("return", 200, b""),    # 3 POST validate ec01: EMPTY 200
        ("return", 200, b""),    # 4 POST validate ec02: EMPTY 200
        ok({"id": 501}),         # 5 POST create  ec01
        ok({"id": 502}),         # 6 POST create  ec02
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    detail = detail_of(tmp_path)
    assert [entry["action"] for entry in detail["appliances"]] == [
        "created", "created"]
    assert [entry["preconfig_id"] for entry in detail["appliances"]] == [
        501, 502]


# ------------------------------------------------------------ happy path
def test_execute_happy_path_call_sequence(tmp_path: Path) -> None:
    """AC1: exact call sequence (group-ensure GET -> list-gate GET ->
    validate both -> create both), create FORM asserting
    the manifest tag and an EMPTY serialNum, configData round-tripping
    the rendered YAML."""
    fake = FakeTransport().add(*happy_outcomes())
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    seen = fake.seen
    assert [call["method"] for call in seen] == [
        "GET", "GET", "POST", "POST", "POST", "POST", "GET",
    ]
    assert [call["url"] for call in seen] == [
        GROUP_URL, LIST_URL, VALIDATE_URL, VALIDATE_URL,
        CREATE_URL, CREATE_URL, APPROVED_URL,
    ]

    # the stage's existing naming: preconfigs are named after hostnames
    assert (tmp_path / "out" / "preconfig-ec01.yaml").exists()

    for index, (appliance, tag, preconfig_id) in enumerate(
            (("ec01", "SPR1-EC01", 501), ("ec02", "SPR1-EC02", 502)),
            start=1):
        validate_form = form_of(seen[index + 1])
        create_form = form_of(seen[index + 3])
        for form in (validate_form, create_form):
            # the pyedgeconnect 0.16.0a1 FORM contract, field for field
            assert set(form) == set(preconfig_ztp.FORM_FIELDS)
            assert form["name"] == f"Spring-Taylor-{appliance.upper()}"
            # TAG-BASED STAGING: the manifest tag, never the empty
            # dry-run placeholder, and NEVER a serial (portal-assigned
            # at registration — serialNum stays empty).
            assert form["tag"] == tag
            assert form["serialNum"] == ""
            assert form["autoApply"] is preconfig_ztp.AUTO_APPLY
            yaml_text = (tmp_path / "out" / f"preconfig-{appliance}.yaml"
                         ).read_text(encoding="utf-8")
            assert base64.b64decode(form["configData"]) \
                .decode("utf-8") == yaml_text
            assert form["comment"] == (
                f"SPR1 {appliance} preconfig "
                f"(sdwan-site-builder lane=preconfig_ztp)"
            )

    # ledger: 7 calls, all ok, validate response ids lifted from "err"
    # (the 7th is the apply-health gate's approved read — no hostname
    # match, the fresh-build path: autoApply at discovery owns it)
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 8))
    assert all(call["ok"] for call in calls)
    assert calls[1]["path"] == "/gms/appliance/preconfiguration"
    assert calls[2]["path"] == "/gms/appliance/preconfiguration/validate"
    assert calls[3]["path"] == "/gms/appliance/preconfiguration/validate"

    # execute-only artifact records the tag-based staging AND the group
    # ensure (fast path: the Spring node already existed, no write)
    detail = detail_of(tmp_path)
    assert detail["group"] == {
        "name": "Spring", "parent": "6.Network", "existed": True,
        "note": ("ensured by preconfig_ztp (staged at discovery, "
                 "2026-12-09 redesign); orch_group reconciles the "
                 "id and approves"),
    }
    assert detail["list_gate"] == {"preconfigs": 0,
                                   "route": "/gms/appliance/preconfiguration"}
    assert detail["appliances"] == [
        {"appliance": "ec01", "name": "Spring-Taylor-EC01",
         "tag": "SPR1-EC01", "action": "created", "preconfig_id": 501,
         "apply": ("skipped — appliance not discovered yet; autoApply "
                   "at discovery owns it (fresh-build path)")},
        {"appliance": "ec02", "name": "Spring-Taylor-EC02",
         "tag": "SPR1-EC02", "action": "created", "preconfig_id": 502,
         "apply": ("skipped — appliance not discovered yet; autoApply "
                   "at discovery owns it (fresh-build path)")},
    ]
    assert result.summary.startswith(
        "execute: 2 preconfig(s) staged by tag, 0 skipped (list-gate)"
    )
    assert "WARNING: base_license_tier.display='Unlimited'" in result.summary
    # the dry-run artifacts stay first, the execute detail last
    assert result.artifacts[0] == "preconfig-ec01.yaml"
    assert result.artifacts[-1] == "preconfig-execute.json"
    # no serial value ever recorded
    assert "serialNum" not in json.dumps(detail)


# ------------------------------------------------- group ensure (2026-12-09)
def test_execute_group_ensure_creates_an_absent_group(tmp_path: Path) -> None:
    """[ZTP lane redesign] the stage runs BEFORE orch_group, so the
    group its YAML names may not exist.  [Live calibration 2026-12-09]
    the validator rejects such a YAML (400 "Appliance group does not
    exist"), so the stage ENSURES the group first: tree read (absent)
    -> POST /gms/group/new with orch_group's exact recipe (name under
    parent 6.Network) -> tree re-read proving the node landed -> the
    preconfig staging then proceeds.  The created reply's id is never
    needed — existence is re-read from the tree."""
    fake = FakeTransport().add(
        ok(GROUPLESS_TREE),       # 1 GET  tree: Spring absent
        ok(None),                 # 2 POST /gms/group/new (live: null body)
        ok(GROUP_TREE),           # 3 GET  tree re-read: Spring present
        ok([]),                   # 4 GET  list-gate
        ok({"err": None}),        # 5 POST validate ec01
        ok({"err": None}),        # 6 POST validate ec02
        ok({"id": 501}),          # 7 POST create  ec01
        ok({"id": 502}),          # 8 POST create  ec02
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    seen = fake.seen
    assert [(call["method"], call["url"]) for call in seen[:3]] == [
        ("GET", GROUP_URL),
        ("POST", ORCH_BASE + "/gms/group/new"),
        ("GET", GROUP_URL),
    ]
    create_body = json.loads(seen[1]["body"].decode("utf-8"))
    # orch_group's own recipe, verbatim: the title under "6.Network"
    assert create_body == {"name": "Spring", "parentId": "6.Network"}
    detail = detail_of(tmp_path)
    assert detail["group"]["existed"] is False
    # the ledger lifted the create's response id when one was present
    assert io.calls[1]["response_id"] is None   # null live body scripted


def test_execute_group_ensure_failure_refuses_to_stage(tmp_path: Path) -> None:
    """A create that never lands (still absent on the re-read) refuses
    to stage — the validator would reject the YAML anyway, and a blind
    validate POST would waste the run.  Zero preconfig calls leave."""
    fake = FakeTransport().add(
        ok(GROUPLESS_TREE),       # 1 GET  tree: Spring absent
        ok(None),                 # 2 POST /gms/group/new
        ok(GROUPLESS_TREE),       # 3 GET  tree re-read: STILL absent
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok is False
    assert "group ensure failed" in result.summary
    assert "'Spring' is still absent" in result.summary
    # exactly the ensure's three calls — no list-gate, no validate POST
    assert [call["url"] for call in fake.seen] == [
        GROUP_URL, ORCH_BASE + "/gms/group/new", GROUP_URL,
    ]
    assert fake.outcomes == []
    assert not (tmp_path / "out" / "preconfig-execute.json").exists()


# --------------------------------------------------------- idempotency
def test_execute_list_gate_skips_existing(tmp_path: Path) -> None:
    """AC2 + AC5: Pre-seeded same-name preconfigs skip with only the two list reads."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),          # group ensure fast-path (one read)
        ok(PRECONFIG_ROWS),
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok, result.summary
    # exact dispatch list: two GETs (group + list)
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", GROUP_URL),
        ("GET", LIST_URL),
    ]
    assert fake.outcomes == []
    assert len(io.calls) == 2 and all(call["ok"] for call in io.calls)
    detail = detail_of(tmp_path)
    assert detail["list_gate"]["preconfigs"] == 2
    assert detail["appliances"] == [
        {"appliance": "ec01", "name": "Spring-Taylor-EC01",
         "tag": "SPR1-EC01", "action": "skipped",
         "preconfig_id": 71, "content_verified": False,
         "reason": "preconfig with the same name exists (list-gate; row "
                   "carries no configData to diff)"},
        {"appliance": "ec02", "name": "Spring-Taylor-EC02",
         "tag": "SPR1-EC02", "action": "skipped",
         "preconfig_id": 72, "content_verified": False,
         "reason": "preconfig with the same name exists (list-gate; row "
                   "carries no configData to diff)"},
    ]
    assert result.summary.startswith(
        "idempotent re-run: 2 preconfig(s) already staged (list-gate), 0 POSTs"
    )
    assert "WARNING: base_license_tier.display='Unlimited'" in result.summary


def test_execute_list_gate_partial_skip(tmp_path: Path) -> None:
    """Validate and create only the appliance missing a staged row."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),          # group ensure fast-path
        ok(PRECONFIG_ROWS[:1]),   # only ec01's preconfig exists
        ok({"err": None}),        # validate ec02
        ok({"id": 502}),          # create  ec02
        ok([]),                   # approved read (apply-health gate)
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok, result.summary
    assert [call["method"] for call in fake.seen] == [
        "GET", "GET", "POST", "POST", "GET",
    ]
    detail = detail_of(tmp_path)
    assert detail["appliances"][0]["action"] == "skipped"
    assert "list-gate" in detail["appliances"][0]["reason"]
    assert detail["appliances"][1] == {
        "appliance": "ec02", "name": "Spring-Taylor-EC02",
        "tag": "SPR1-EC02", "action": "created", "preconfig_id": 502,
        "apply": ("skipped — appliance not discovered yet; autoApply "
                  "at discovery owns it (fresh-build path)"),
    }
    assert result.summary.startswith(
        "execute: 1 preconfig(s) staged by tag, 1 skipped (list-gate)"
    )
    assert "WARNING: base_license_tier.display='Unlimited'" in result.summary


def test_execute_list_gate_matches_case_insensitive(tmp_path: Path) -> None:
    """A differently-cased preconfig name still gates ([U] row shape —
    Orchestrator names are matched like chunk 3 matched tags)."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([
            {"name": "spring-taylor-ec01"},
            {"name": "SPRING-TAYLOR-EC02"},
        ]),
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok, result.summary
    assert [call["url"] for call in fake.seen] == [
        GROUP_URL, LIST_URL,
    ]
    assert fake.outcomes == []
    detail = detail_of(tmp_path)
    assert detail["appliances"][0]["action"] == "skipped"


# ------------------------------------------------- missing tags (gate)
def test_execute_derived_default_tags_when_manifest_omits_them(
        tmp_path: Path) -> None:
    """[Amended 2026-12-07 per Greg: no manual tag entry] a manifest
    WITHOUT appliance_tags derives the site-code convention CODE-ECn;
    the preconfig forms stage by those derived tags with serialNum
    still empty (portal-assigned, never staged)."""
    fake = FakeTransport().add(*happy_outcomes())
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(with_tags=False), io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    seen = fake.seen
    assert [call["url"] for call in seen] == [
        GROUP_URL, LIST_URL, VALIDATE_URL, VALIDATE_URL,
        CREATE_URL, CREATE_URL, APPROVED_URL,
    ]
    for index, (appliance, tag) in enumerate(
            (("ec01", "SPR1-EC01"), ("ec02", "SPR1-EC02")), start=1):
        for form in map(form_of, (seen[index + 1], seen[index + 3])):
            assert form["tag"] == tag           # derived default
            assert form["serialNum"] == ""      # never a serial


def test_execute_partial_tag_derives_only_the_missing_one(
        tmp_path: Path) -> None:
    """[Amended 2026-12-07] an EXPLICIT ec01 tag overrides the default
    while the missing ec02 DERIVES from the site code — both land in the
    forms, nothing is refused."""
    manifest = spring_manifest()
    manifest["appliance_tags"] = {"ec01": "CUSTOM-EC01"}  # no ec02
    ctx = BuildContext.from_manifest(manifest)

    fake = FakeTransport().add(*happy_outcomes())
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    seen = fake.seen
    assert form_of(seen[2])["tag"] == "CUSTOM-EC01"     # explicit wins
    assert form_of(seen[4])["tag"] == "CUSTOM-EC01"
    assert form_of(seen[3])["tag"] == "SPR1-EC02"       # derived default
    assert form_of(seen[5])["tag"] == "SPR1-EC02"


# ------------------------------------------------------------ validate
def test_execute_validate_failure_stops_before_create(
        tmp_path: Path) -> None:
    """AC4: validate reports err (the invalid content is named) -> the
    create POST is never dispatched and the stage fails with the
    validate reason surfaced."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([]),
        ok({"err": ["Template Group 'SEC' does not exist on Orchestrator"]}),
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "SEC" in result.summary               # the reason surfaced
    assert "create POST was not sent" in result.summary
    # only the ensure + list-gate + the failing validate left the building
    assert [call["method"] for call in fake.seen] == [
        "GET", "GET", "POST",
    ]
    assert fake.outcomes == []  # ec02's validate was never dispatched
    assert not (tmp_path / "out" / "preconfig-execute.json").exists()


def test_execute_validate_err_dict_shape(tmp_path: Path) -> None:
    """A dict-shaped err (another [U] spelling) also stops the create."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([]),
        ok({"err": {"templateGroups": "unknown group 'PEER-PRIORITY'"}}),
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok is False
    assert "PEER-PRIORITY" in result.summary
    assert len(fake.seen) == 3


def test_execute_validate_unrecognized_shape_stops_before_create(
        tmp_path: Path) -> None:
    """A non-dict validate reply is refused — never create blind."""
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([]),
        ok("OK"),   # a bare string: not a shape the contract names
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok is False
    assert "unrecognized shape" in result.summary
    assert len(fake.seen) == 3


# ------------------------------------------------ transport-level failure
def test_execute_failure_mid_validate_via_run_build(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Failure at the validate POST (HTTP 500) -> stage ok False, the
    list-gate call landed, mapped error in the summary, create never
    dispatched, no secret VALUE reaches the report."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    fake = FakeTransport().add(
        ok(GROUP_TREE),              # 1 group ensure (landed)
        ok([]),                      # 2 landed (list-gate)
        http_error(500, b"orch exploded"),   # 3 fails
        ok({"id": 501}),             # create — never reached
    )
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path), tmp_path / "out",
        stages="preconfig_ztp", dry_run=False, seed_path="none", echo=False,
    )

    assert exit_code == 1 and report["ok"] is False
    by_name = {stage["name"]: stage for stage in report["stages"]}
    stage = by_name["preconfig_ztp"]
    assert stage["ok"] is False
    assert stage["summary"].startswith("ServerError:")
    assert "HTTP 500" in stage["summary"]
    # the in-stage catch keeps the artifact list in the failing result
    assert "preconfig-ec01.yaml" in stage["artifacts"]
    assert report["landed_calls"] == 2
    assert report["failed_calls"] == 1
    calls = report["calls"]
    assert [call["seq"] for call in calls] == [1, 2, 3]
    assert [call["ok"] for call in calls] == [True, True, False]
    assert calls[2]["status"] == "500"
    assert "orch exploded" in str(calls[2]["error"])
    # the create POST was never dispatched
    assert len(fake.outcomes) == 1
    # no secret VALUE ever reaches the report
    assert ENV["ORCH_API_KEY"] not in json.dumps(report)


def test_execute_happy_path_via_run_build(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end execute smoke through run_build's env->provider
    injection (stage selected explicitly, earlier stages not needed):
    exit 0, all six calls landed ok, report carries the detail."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    fake = FakeTransport().add(*happy_outcomes())
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path), tmp_path / "out",
        stages="preconfig_ztp", dry_run=False, seed_path="none", echo=False,
    )

    assert exit_code == 0 and report["ok"] is True
    assert report["dry_run"] is False
    assert report["landed_calls"] == 7   # +1 approved read (apply-health)
    assert report["failed_calls"] == 0
    assert all(call["ok"] for call in report["calls"])
    by_name = {stage["name"]: stage for stage in report["stages"]}
    stage = by_name["preconfig_ztp"]
    assert stage["ok"] is True
    assert "2 preconfig(s) staged by tag" in stage["summary"]
    assert "preconfig-execute.json" in stage["artifacts"]
    # form bodies never reach the ledger/report (only the report's own
    # fields do) — and no secret value is in there either
    text = json.dumps(report)
    assert ENV["ORCH_API_KEY"] not in text
    assert "configData" not in text


# -------------------------------------------------------- dry-run parity
def test_dry_run_output_unchanged(tmp_path: Path) -> None:
    """AC6: dry-run keeps the exact historical artifacts and summary —
    no calls, no preconfig-execute.json, the forms still carry the
    empty tag placeholder (corrections live only in execute)."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = preconfig_ztp.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == [
        "preconfig-ec01.yaml", "preconfig-validate-ec01.json",
        "preconfig-create-ec01.json", "preconfig-ec02.yaml",
        "preconfig-validate-ec02.json", "preconfig-create-ec02.json",
    ]
    # the exact pre-execute summary string (autoApply=true: the orch
    # applies the tag-matched row at discovery — zero-touch, 2026-12-09)
    assert result.summary.startswith(
        "preconfig_ztp: 2 preconfig YAML(s) + validate/create form-data "
        "(autoApply=true)"
    )
    assert "WARNING: base_license_tier.display='Unlimited'" in result.summary
    assert io.calls == []
    assert not (tmp_path / "out" / "preconfig-execute.json").exists()
    # dry-run artifact bytes unchanged: tag/serialNum stay the empty
    # placeholders (the manifest tag is execute-only)
    create = json.loads((tmp_path / "out" / "preconfig-create-ec01.json")
                        .read_text(encoding="utf-8"))
    assert create["data"]["tag"] == ""
    assert create["data"]["serialNum"] == ""
    assert "appliance_tags" not in json.dumps(create)


def test_dry_run_stage_makes_no_call_attempts(tmp_path: Path) -> None:
    """The dry-run stage never reaches io.call (which would raise
    NetworkDisabled) — execute wiring is invisible on this path."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    preconfig_ztp.run(make_ctx(with_tags=False), io)
    assert io.calls == []
    assert not (tmp_path / "out" / "preconfig-execute.json").exists()


# ------------------------------------------------------------ helpers
def test_row_name_shapes() -> None:
    """The list row shape is [U] (probe saw an empty list) — extraction
    is defensive across the known spellings."""
    assert preconfig_ztp._row_name({"name": "X-EC01"}) == "X-EC01"
    assert preconfig_ztp._row_name({"preconfigName": "Y-EC02"}) == "Y-EC02"
    assert preconfig_ztp._row_name(" Z-EC01 ") == "Z-EC01"
    assert preconfig_ztp._row_name({"id": 5}) == ""
    assert preconfig_ztp._row_name(None) == ""


def test_err_clear_shapes() -> None:
    assert preconfig_ztp._err_clear(None) is True
    assert preconfig_ztp._err_clear("") is True
    assert preconfig_ztp._err_clear([]) is True
    assert preconfig_ztp._err_clear({}) is True
    assert preconfig_ztp._err_clear(["bad group"]) is False
    assert preconfig_ztp._err_clear("bad group") is False


def test_preconfig_id_shapes() -> None:
    assert preconfig_ztp._preconfig_id({"id": 501}) == 501
    assert preconfig_ztp._preconfig_id({"preconfigId": "x9"}) == "x9"
    assert preconfig_ztp._preconfig_id({"result": True}) is None
    assert preconfig_ztp._preconfig_id("ok") is None
    assert preconfig_ztp._preconfig_id(None) is None
