"""vex_console_apply execute — the automated vEX Mist join.

Greg's directive (2026-12-09): "The virtual EX joining to mist should be
automated not manual. Nothing should be manual."

Mocked seams only (the autouse socket fence stays untouched): every HTTP
attempt is faked at the pipeline.http transport seam, the console at
``open_console``, the ssh port probe at ``ssh_exec``.  No test constructs
a real socket, and no env VALUE is ever printed (fake tokens are obvious
placeholders).

Covers the stage contracts:

1. fast path — site+inventory GETs only, ZERO writes when a VJUNOS row
   is assigned, named and connected;
2. converge — assigned row, unnamed/unconnected: ONE top-level rename
   PUT, poll to named+connected, never a second assign;
3. claim — unassigned fresh VJUNOS row: assign PUT (disable_auto_config
   True) + rename PUT + poll; a row named for ANOTHER site is never
   claimed;
4. refusal — only foreign-assigned rows: loud ValueError, zero writes;
5. cold adopt — fresh blob GET (phone-home line SKIPPED), console login/
   purge/apply/commit, poll for the NEW unassigned row, assign+rename;
   blob LINE TEXT (per-generation secret) never appears in any artifact
   or summary;
6. blob shape refusals — non-dict payload / missing cmd string refuse
   BEFORE any console work;
7. mist_onboarding False -> stage skips with zero calls;
8. budgets are parameters: every poll/settle constant is monkeypatched
   to 0 so no test sleeps real seconds;
9. registration — preconfig lane runs the stage between console_plan
   and verify; the wizard lane keeps its golden 9-stage run.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO
from pipeline.stages import vex_console_apply
from pipeline.stages import eve_lab

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-vex",
    "MIST_TOKEN": "fake-mist-token-vex",
    "MIST_ORG_ID": "org-uuid-vex",
}

#: [Live 2026-12-10] the fleet vEX root-auth hash rides the env — every
#: console-driving test needs it (the stage refuses a factory-settings
#: box without it).
FAKE_ROOT_HASH = "$6$FAKEHASHFORTESTS0123456789abcdefghijklmnopqrstuv"


@pytest.fixture(autouse=True)
def _vex_root_hash_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(vex_console_apply.VEX_ROOT_AUTH_HASH_ENV,
                       FAKE_ROOT_HASH)


MIST_ORG = "org-uuid-vex"
MIST_BASE = "https://api.mistsys.com/api/v1"
SITES_URL = MIST_BASE + f"/orgs/{MIST_ORG}/sites"
INVENTORY_URL = MIST_BASE + f"/orgs/{MIST_ORG}/inventory"
BLOB_URL = MIST_BASE + f"/orgs/{MIST_ORG}/ocdevices/outbound_ssh_cmd"

SITE_ID = "41c64b11-0000-4000-8000-00000000c808"
VEX_MAC = "02000475a015"
VEX_MAC12 = "02000475a015"
DEVICE_URL = (MIST_BASE + f"/sites/{SITE_ID}/devices/"
              "00000000-0000-0000-1000-" + VEX_MAC12)

#: The fake blob's secret-bearing lines — the redaction contract says
#: these exact strings must never surface in an artifact or summary.
SECRET_LINE = "set system login user mist authentication encrypted-password LONGSECRETSTRING1234567890"
RSA_LINE = "set system login user mist authentication ssh-rsa AAAAB3NzaC1yc2EFAKEKEYFAKEKEYFAKEKEYFAKEKEY123456789"
OUTBOUND_SECRET_LINE = "set system services outbound-ssh client mist secret OUTBOUNDSECRETVALUE987654321"


def orono_manifest() -> dict[str, Any]:
    """ORO1-shaped manifest (the live site this stage was calibrated on)."""
    return {
        "schema_version": 2,
        "generated_utc": "2026-12-09T00:00:00Z",
        "site": {
            "name": "Orono-Taylor", "code": "ORO1",
            "address": "168 College Ave", "city": "Orono",
            "state": "Maine", "zip": "04469",
            "country_code": "US", "timezone": "America/New_York",
            "lat": 44.9015188, "lng": -68.6617222,
            "geocode_needed": False, "notes": "",
        },
        "lan": {"cidr": "192.168.25.0/24", "vlan": 248,
                "gateway": "192.168.25.1",
                "ec01_ip": "192.168.25.2", "ec02_ip": "192.168.25.3"},
        "edge_ha": True,
        "deployment_type": "edge_ha",
        "region": "Default",
        "ids_mode": "ips_lookaside",
        "mist_onboarding": True,
    }


def make_ctx(**manifest_overrides: Any) -> BuildContext:
    manifest = orono_manifest()
    manifest.update(manifest_overrides)
    ctx = BuildContext.from_manifest(manifest)
    ctx.mist_org_id = MIST_ORG
    return ctx


def write_manifest(tmp_path: Path, manifest: dict[str, Any]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, body); replays scripted outcomes in order."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self.outcomes: list[Any] = []

    def add(self, *outcomes: Any) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    def __call__(self, request: Any, timeout: float) -> Any:
        self.seen.append({
            "method": request.get_method(),
            "url": request.full_url,
            "body": request.data,
        })
        if not self.outcomes:
            return 200, b"{}"
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        _tag, status, body = outcome
        return status, body


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def make_io(tmp_path: Path, fake: FakeTransport) -> StageIO:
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


# -------------------------------------------------------- scripted shapes
def sites_list() -> list[dict[str, Any]]:
    return [{"id": SITE_ID, "name": "Orono-Taylor", "org_id": MIST_ORG}]


def vex_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": "00000000-0000-0000-1000-" + VEX_MAC12,
        "mac": "02:00:04:75:a0:15", "model": "vJUNOS",
        "name": "Orono-Taylor-vEX", "site_id": SITE_ID,
        "connected": True,
    }
    row.update(overrides)
    return row


def inventory(*rows: dict[str, Any]) -> list[dict[str, Any]]:
    return list(rows)


def sites_outcome() -> tuple[str, int, bytes]:
    return ok(sites_list())


def inv_outcome(*rows: dict[str, Any]) -> tuple[str, int, bytes]:
    return ok(inventory(*rows))


def device_url(mac: str = VEX_MAC) -> str:
    return (f"{MIST_BASE}/sites/{SITE_ID}/devices/"
            "00000000-0000-0000-1000-" + mac)


def bound_port_config() -> dict[str, dict[str, Any]]:
    """The PORT_BINDINGS rendering for ORO1 — the no-op world."""
    from pipeline.stages.mist_switch_template import PORT_BINDINGS
    ports: dict[str, dict[str, Any]] = {}
    for binding in PORT_BINDINGS:
        usage = (binding["usage"] if binding["usage"] != "access"
                 else "access-oro1")
        for port in binding["ports"]:
            ports[port] = {"usage": usage}
    return ports


def device_outcome(managed: bool = True,
                   mac: str = VEX_MAC) -> tuple[str, int, bytes]:
    """The _ensure_managed GET readback (and its PUT reply)."""
    return ok({"id": "00000000-0000-0000-1000-" + mac, "mac": mac,
               "managed": managed, "mist_configured": managed,
               "port_config": bound_port_config()})


# --------------------------------------------------------------- no-sleep
@pytest.fixture(autouse=True)
def fast_budgets(monkeypatch: pytest.MonkeyPatch):
    """Every poll/settle/burst constant to 0 — no test sleeps."""
    monkeypatch.setattr(vex_console_apply, "POLL_INTERVAL_S", 0.0)
    monkeypatch.setattr(vex_console_apply, "POLL_BUDGET_S", 0.0)
    monkeypatch.setattr(vex_console_apply, "COLD_ROW_POLL_BUDGET_S", 0.0)
    monkeypatch.setattr(vex_console_apply, "SETTLE_SHORT_S", 0.0)
    monkeypatch.setattr(vex_console_apply, "SETTLE_LONG_S", 0.0)
    monkeypatch.setattr(vex_console_apply, "SETTLE_COMMIT_S", 0.0)
    monkeypatch.setattr(vex_console_apply, "BURST_DELAY_S", 0.0)
    # the ssh seam + EVE host never go live in tests
    monkeypatch.setattr(
        eve_lab, "_ssh_env",
        lambda: ("eve.example", "eve-user", "/fake/key"),
    )
    monkeypatch.setattr(
        vex_console_apply, "ssh_exec",
        lambda command, timeout=90.0: (0, PS_LINES, ""),
    )


#: The scripted ``ps`` output: one qemu_wrapper line for the vEX node.
PS_LINES = ("qemu_wrapper -t Orono-Taylor-vEX -m 4096 -C 45811\n"
            "qemu_wrapper -t Orono-Taylor-EC01 -m 8192 -C 45801\n")


class FakeConsole:
    """TelnetConsole-shaped fake: scripted prompt replies, full interface."""

    def __init__(self, *, login_prompt: bool = True) -> None:
        self.login_prompt = login_prompt
        self.sent: list[str] = []
        self.bursts: list[str] = []
        self.closed = False

    def send_line(self, text: str) -> None:
        self.sent.append(text)

    def send_text(self, text: str) -> None:
        self.bursts.append(text)

    def read_until(self, pattern: str, timeout: float) -> str:
        if pattern == vex_console_apply.PASSWORD_PROMPT:
            return "Password:"
        if pattern == vex_console_apply.PROMPT_CONF:
            return "[edit]\r\nroot@Orono-Taylor-vEX#"
        return "root@Orono-Taylor-vEX#"

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        if self.login_prompt and not self.sent:
            return "Orono-Taylor-vEX login:"
        return "root@Orono-Taylor-vEX>"

    def close(self) -> None:
        self.closed = True


def fake_blob_cmd() -> str:
    """The blob shape the live endpoint answers — incl. the phone-home
    line the stage must SKIP and the secret lines never recorded."""
    return "\n".join([
        "set system services ssh protocol-version v2",
        "set system authentication-order password",
        "set system login user mist class super-user",
        SECRET_LINE,
        RSA_LINE,
        "set system services outbound-ssh client mist device-id "
        + MIST_ORG,
        OUTBOUND_SECRET_LINE,
        "set system services outbound-ssh client mist services netconf "
        "keep-alive retry 12 timeout 5",
        "set system services outbound-ssh client mist "
        "oc-term-staging.mistsys.net port 2200 timeout 60 retry 1000",
        "delete system phone-home",
    ])


def blob_outcome() -> tuple[str, int, bytes]:
    return ok({"cmd": fake_blob_cmd()})


# ============================================================== fast path
def test_fast_path_zero_writes(tmp_path: Path) -> None:
    fake = FakeTransport().add(sites_outcome(), inv_outcome(vex_row()),
                               device_outcome(managed=True))
    ctx = make_ctx()
    io = make_io(tmp_path, fake)
    result = vex_console_apply.run(ctx, io)

    assert result.ok is True
    assert result.summary is not None and "fast path" in result.summary
    assert [c["method"] + " " + c["url"] for c in fake.seen] == [
        "GET " + SITES_URL, "GET " + INVENTORY_URL,
        "GET " + device_url(),
    ]
    execute = json.loads((tmp_path / "out" / "vex-adopt-execute.json")
                         .read_text())
    assert execute["mode"] == "fast-path"
    assert execute["writes"] == []
    assert execute["vex"]["connected"] is True


def test_dry_run_writes_plan_only_and_makes_zero_calls(
        tmp_path: Path) -> None:
    fake = FakeTransport()
    ledger = CallLedger()
    providers = {
        "orch": Provider(name="orch", base="https://orch.example/gms/rest",
                         headers={"X-Auth-Token": ENV["ORCH_API_KEY"]}),
        "mist": Provider(name="mist", base=MIST_BASE,
                         headers={"Authorization":
                                  f"Token {ENV['MIST_TOKEN']}"},
                         org_id=MIST_ORG),
    }
    io = StageIO(dry_run=True, out_dir=tmp_path / "out",
                 http=ExecuteHttp(providers, ledger, transport=fake))
    result = vex_console_apply.run(make_ctx(), io)

    assert result.ok is True
    assert fake.seen == []
    assert (tmp_path / "out" / "vex-adopt-plan.json").is_file()
    assert not (tmp_path / "out" / "vex-adopt-execute.json").exists()


# ================================================================ converge
def test_converge_renames_and_polls_ready(tmp_path: Path) -> None:
    unready = vex_row(name="", connected=False)
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(),
        inv_outcome(unready),
        ok({"name": "Orono-Taylor-vEX"}),      # rename PUT echo
        inv_outcome(ready),                    # poll #1: named+connected
        device_outcome(managed=True),          # _ensure_managed readback
    )
    ctx = make_ctx()
    io = make_io(tmp_path, fake)
    result = vex_console_apply.run(ctx, io)

    assert result.ok is True
    assert result.summary is not None and "converge" in result.summary
    assert [c["method"] + " " + c["url"] for c in fake.seen] == [
        "GET " + SITES_URL,
        "GET " + INVENTORY_URL,
        "PUT " + DEVICE_URL,                    # TOP-LEVEL, never org-scoped
        "GET " + INVENTORY_URL,                 # the poll
        "GET " + device_url(),                  # managed readback
    ]
    rename_body = json.loads(fake.seen[2]["body"] or b"{}")
    assert rename_body == {"name": "Orono-Taylor-vEX"}
    execute = json.loads((tmp_path / "out" / "vex-adopt-execute.json")
                         .read_text())
    assert execute["mode"] == "converge"
    assert execute["writes"] == ["rename"]      # assign already done: never


def test_converge_poll_expiry_is_a_loud_failure(tmp_path: Path) -> None:
    unready = vex_row(name="", connected=False)
    never_ready = vex_row(name="", connected=False)
    fake = FakeTransport().add(
        sites_outcome(),
        inv_outcome(unready),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(never_ready),
    )
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary is not None
    assert "never became named+connected" in result.summary


# =================================================================== claim
def test_claim_assigns_renames_and_polls(tmp_path: Path) -> None:
    fresh = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(),
        inv_outcome(fresh),
        ok({"op": "assign", "success": [VEX_MAC], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(ready),
        device_outcome(managed=True),          # _ensure_managed readback
    )
    ctx = make_ctx()
    io = make_io(tmp_path, fake)
    result = vex_console_apply.run(ctx, io)

    assert result.ok is True
    assert [c["method"] + " " + c["url"] for c in fake.seen] == [
        "GET " + SITES_URL,
        "GET " + INVENTORY_URL,
        "PUT " + INVENTORY_URL,                # the assign
        "PUT " + DEVICE_URL,                   # the rename
        "GET " + INVENTORY_URL,                # the poll
        "GET " + device_url(),                 # managed readback
    ]
    assign_body = json.loads(fake.seen[2]["body"] or b"{}")
    assert assign_body == {
        "op": "assign", "site_id": SITE_ID, "macs": [VEX_MAC],
        "disable_auto_config": True,
    }
    execute = json.loads((tmp_path / "out" / "vex-adopt-execute.json")
                         .read_text())
    assert execute["mode"] == "claim"
    assert execute["writes"] == ["assign", "rename"]


def test_claim_never_takes_a_row_named_for_another_site(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A foreign-named unassigned row is NOT claimable: the stage cold-
    adopts instead, and the assign PUT addresses the NEW phoned-in row's
    MAC — never the foreign row's."""
    console = FakeConsole(login_prompt=False)
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)

    foreign_named = vex_row(site_id=None, name="Yoder-Taylor-vEX")
    new_row = vex_row(site_id=None, name="", mac="02:00:04:99:88:77")
    ready = vex_row(mac="02:00:04:99:88:77")   # assigned+named+connected
    fake = FakeTransport().add(
        sites_outcome(),
        inv_outcome(foreign_named),               # only the foreign row
        blob_outcome(),
        inv_outcome(foreign_named, new_row),      # the box phones home
        ok({"op": "assign", "success": ["020004998877"], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(foreign_named, ready),
        device_outcome(managed=True, mac="020004998877"),
    )
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))
    assert result.ok is True, result.summary

    methods = [c["method"] + " " + c["url"] for c in fake.seen]
    puts = [c for c in fake.seen if c["method"] == "PUT"]
    assert len(puts) == 2                          # assign + rename only
    assign_body = json.loads(puts[0]["body"] or b"{}")
    # the NEW row's mac — the foreign row (02000475a015) is untouched
    assert assign_body["macs"] == ["020004998877"]


# =============================================================== refusals
def test_only_foreign_rows_refuse_loudly(tmp_path: Path) -> None:
    """The STEAL case: a vJUNOS row NAMED FOR THIS SITE but assigned to
    another site — evidence this lab's own box was adopted elsewhere;
    the stage refuses to unassign it blindly."""
    stolen = vex_row(site_id="some-other-site", name="Orono-Taylor-vEX")
    fake = FakeTransport().add(sites_outcome(), inv_outcome(stolen))
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary is not None
    assert "never steals" in result.summary
    assert [c["method"] for c in fake.seen] == ["GET", "GET"]


def test_foreign_rows_named_for_other_sites_do_not_block_cold_adopt(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-10, run 9a98d59d — the Orono failure] four OTHER
    sites' vEX rows already in the inventory must NOT block OUR cold
    adopt: foreign rows named for other sites are other labs' boxes;
    the stage drives its own EVE node's console and claims the NEW row
    that phones home — the foreign rows are never touched."""
    console = FakeConsole(login_prompt=True)
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    foreign = [
        vex_row(site_id="4722ebb2-1f16-47ac-8b3d-07eb97cc3871",
                name="Yoder-Taylor-vEX", mac="02:00:04:75:a0:01"),
        vex_row(site_id="57c682cb-2bab-4910-8296-6927e3c889b8",
                name="Sunset-Taylor-vEX", mac="02:00:04:75:a0:02"),
    ]
    new_row = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(),
        inv_outcome(*foreign),          # only foreign rows — no ours
        blob_outcome(),                 # the fresh blob
        inv_outcome(*foreign, new_row),  # OUR box phones home
        ok({"op": "assign", "success": [VEX_MAC], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(*foreign, ready),    # named+connected
        device_outcome(managed=True),    # _ensure_managed readback
    )
    ctx = make_ctx()
    result = vex_console_apply.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    puts = [c for c in fake.seen if c["method"] == "PUT"]
    assert len(puts) == 2                # assign + rename only
    assign_body = json.loads(puts[0]["body"] or b"{}")
    # the NEW row's mac — the foreign rows are untouched
    assert assign_body["macs"] == [VEX_MAC]


def test_missing_mist_site_refuses_before_any_write(
        tmp_path: Path) -> None:
    fake = FakeTransport().add(ok([]))          # no sites at all
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary is not None
    assert "no Mist site named" in result.summary
    assert [c["method"] for c in fake.seen] == ["GET"]


def test_mist_onboarding_false_skips_with_zero_calls(
        tmp_path: Path) -> None:
    fake = FakeTransport()
    result = vex_console_apply.run(
        make_ctx(mist_onboarding=False), make_io(tmp_path, fake))
    assert result.ok is True
    assert fake.seen == []
    assert result.summary is not None
    assert "mist_onboarding=false" in result.summary


# ============================================================== cold adopt
def test_cold_adopt_full_console_flow_and_secret_never_recorded(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    console = FakeConsole(login_prompt=True)
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)

    new_row = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(),
        inv_outcome(),                          # no VJUNOS rows at all
        blob_outcome(),                         # the fresh blob
        inv_outcome(new_row),                    # the box phones home
        ok({"op": "assign", "success": [VEX_MAC], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(ready),                     # named+connected
        device_outcome(managed=True),           # _ensure_managed readback
    )
    ctx = make_ctx()
    io = make_io(tmp_path, fake)
    result = vex_console_apply.run(ctx, io)

    assert result.ok is True, result.summary
    assert [c["method"] + " " + c["url"] for c in fake.seen] == [
        "GET " + SITES_URL,
        "GET " + INVENTORY_URL,
        "GET " + BLOB_URL,                       # the per-generation blob
        "GET " + INVENTORY_URL,                 # poll for the NEW row
        "PUT " + INVENTORY_URL,                 # assign
        "PUT " + DEVICE_URL,                    # rename
        "GET " + INVENTORY_URL,                 # poll ready
        "GET " + device_url(),                  # managed readback
    ]
    execute = json.loads((tmp_path / "out" / "vex-adopt-execute.json")
                         .read_text())
    assert execute["mode"] == "cold-adopt"
    assert execute["writes"] == ["assign", "rename"]

    # ---- the console flow: login, purge, apply, commit ---------------
    assert console.sent[0] == ""                  # the idle-getty nudge
    sent = [s for s in console.sent if s]
    assert "configure" in sent
    assert "configure" in sent
    for purge in vex_console_apply.PURGE_COMMANDS:
        assert purge in sent
    assert "commit check" in sent and "commit" in sent
    # the phone-home no-op is NEVER sent
    assert not any("phone-home" in s for s in sent)

    # ---- the secret contract: no blob line text anywhere --------------
    corpus = result.summary or ""
    for path in (tmp_path / "out").glob("*.json"):
        corpus += path.read_text()
    for secret in (SECRET_LINE, RSA_LINE, OUTBOUND_SECRET_LINE):
        assert secret not in corpus
        assert secret.split()[-1] not in corpus   # the token itself too
    # counts only, in the console detail
    assert execute["console"]["committed"] is True
    assert execute["console"]["blob_lines_applied"] > 0
    assert "note" in execute["console"]


def test_cold_adopt_long_lines_are_burst_typed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    console = FakeConsole(login_prompt=False)   # already-authenticated path
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    new_row = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(), inv_outcome(), blob_outcome(),
        inv_outcome(new_row),
        ok({"op": "assign", "success": [VEX_MAC], "error": [], "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(ready),
    )
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))
    assert result.ok is True, result.summary

    # the encrypted-password / ssh-rsa lines are LONG -> chunked through
    # send_text, terminated by a bare send_line("")
    assert console.bursts, "long lines must be burst-typed, not sent whole"
    joined = "".join(console.bursts)
    assert SECRET_LINE in joined
    assert console.closed is True


def test_blob_bad_shape_refuses_before_any_console_work(
        tmp_path: Path) -> None:
    fake = FakeTransport().add(
        sites_outcome(), inv_outcome(),
        ok({"unexpected": "shape"}),            # no 'cmd' string
    )
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))
    assert result.ok is False
    assert result.summary is not None and "no 'cmd' string" in result.summary
    # no console seam was ever installed — a refusal here proves the
    # stage never reached for it (no ssh, no telnet, no more calls)
    assert [c["method"] + " " + c["url"] for c in fake.seen] == [
        "GET " + SITES_URL, "GET " + INVENTORY_URL, "GET " + BLOB_URL,
    ]


def test_blob_non_dict_payload_refuses(
        tmp_path: Path) -> None:
    fake = FakeTransport().add(
        sites_outcome(), inv_outcome(),
        ok(["not", "a", "dict"]),
    )
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))
    assert result.ok is False
    assert result.summary is not None and "unusable shape" in result.summary


# =========================================================== registration
def test_preconfig_lane_runs_vex_console_apply_between_plan_and_verify():
    from pipeline.stages import stages_for_lane
    lane = stages_for_lane("preconfig_ztp")
    assert "vex_console_apply" in lane
    assert lane.index("vex_console_apply") == lane.index("console_plan") + 1
    assert lane.index("vex_console_apply") < lane.index("verify")


def test_wizard_lane_keeps_its_golden_run():
    from pipeline.stages import stages_for_lane
    assert "vex_console_apply" not in stages_for_lane(None)
    assert "vex_console_apply" not in stages_for_lane("wizard")


# ================================ auto-image-upgrade console noise (2026-12-10)
class AutoImageNoiseConsole(FakeConsole):
    """[Live 2026-12-10, run 5ffaedd8] a blank vEX spams the console
    with its auto-image-upgrade DHCP loop while the blob is pasted —
    reject-LOOKING log noise that is NOT a console reply."""

    NOISE = ("\r\nAuto Image Upgrade: DHCP OFFER Client fxp0.0: "
             "Invalid config.\r\nNo File Server Information. "
             "OFFER REJECTED\r\n")

    def read_until(self, pattern: str, timeout: float) -> str:
        reply = super().read_until(pattern, timeout)
        return self.NOISE + reply


def test_autoimage_console_noise_does_not_fail_the_blob_paste(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The DHCP-loop spam ('Invalid config', 'OFFER REJECTED') must be
    stripped before reject-gating — and the paste silences the source
    (delete system autoinstallation lands at the commit)."""
    console = AutoImageNoiseConsole(login_prompt=True)
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    new_row = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(),
        inv_outcome(),
        blob_outcome(),
        inv_outcome(new_row),
        ok({"op": "assign", "success": [VEX_MAC], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(ready),
    )
    ctx = make_ctx()
    result = vex_console_apply.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    # the silence deletes rode the purge session
    assert "delete system autoinstallation" in console.sent
    assert "delete chassis auto-image-upgrade" in console.sent
    # [run 3f194d55] the recipe commits per SESSION: purge+silence,
    # short blob, then EACH long line alone — never one big paste.
    blob = [l for l in fake_blob_cmd().splitlines()
            if l != "delete system phone-home"]
    n_long = len([l for l in blob if vex_console_apply._is_long_line(l)
                  or vex_console_apply._SECRET_LINE_RE.search(l)])
    n_short = len(blob) - n_long
    # every session (purge+silence, short, then EACH long alone) commits
    expected_sessions = 1 + (1 if n_short else 0) + n_long
    assert console.sent.count("commit") == expected_sessions
    # the purge session carries BOTH silence deletes
    assert "delete chassis auto-image-upgrade" in console.sent
    assert "delete system autoinstallation" in console.sent
    # no dangling edit session: every session exits the CLI cleanly
    assert console.sent.count("exit") >= 2 * expected_sessions - 2


def test_genuine_blob_reject_still_fails_through_the_noise(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A REAL console rejection must still fail loudly — the noise
    filter never masks a genuine 'syntax error'."""

    class RejectingConsole(AutoImageNoiseConsole):
        def __init__(self) -> None:
            super().__init__(login_prompt=True)
            self.set_lines = 0

        def read_until(self, pattern: str, timeout: float) -> str:
            reply = super().read_until(pattern, timeout)
            if pattern == vex_console_apply.PROMPT_CONF:
                if self.set_lines >= 2:
                    # a GENUINE console reject under the noise
                    return ("syntax error\r\n" + reply)
            return reply

        def send_line(self, text: str) -> None:
            if text.startswith("set "):
                self.set_lines += 1
            super().send_line(text)

    console = RejectingConsole()
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    fake = FakeTransport().add(sites_outcome(), inv_outcome(), blob_outcome())
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok is False
    assert "rejected blob line" in (result.summary or "")


def test_missing_root_hash_env_refuses_before_any_console_touch(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-10, runs 98611c5b/3f194d55] a factory-settings vEX
    can never commit without root-authentication — no env hash, no
    console driving (the loud refusal names the var)."""
    monkeypatch.delenv(vex_console_apply.VEX_ROOT_AUTH_HASH_ENV,
                       raising=False)
    fake = FakeTransport().add(sites_outcome(), inv_outcome(), blob_outcome())
    console = FakeConsole(login_prompt=True)
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok is False
    assert "VEX_ROOT_AUTH_HASH" in (result.summary or "")
    # the console was never touched
    assert console.sent == [] and console.bursts == []


def test_root_auth_line_rides_the_first_session_and_never_leaks(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The mandatory-statement fix lands in the purge session (before
    the FIRST commit), and the hash value never appears in any
    artifact or summary."""
    console = FakeConsole(login_prompt=True)
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    new_row = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(),
        inv_outcome(),
        blob_outcome(),
        inv_outcome(new_row),
        ok({"op": "assign", "success": [VEX_MAC], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(ready),
    )
    ctx = make_ctx()
    io = make_io(tmp_path, fake)
    result = vex_console_apply.run(ctx, io)

    assert result.ok, result.summary
    # burst-sent (long line) in the FIRST session, before the first commit
    burst_text = "".join(console.bursts)
    assert "set system root-authentication encrypted-password" in burst_text
    first_commit = console.sent.index("commit")
    assert first_commit < console.sent.index("exit")
    # the value never leaks into any artifact or the summary
    for path in (tmp_path / "out").glob("*"):
        blob = path.read_text()
        assert FAKE_ROOT_HASH not in blob, path
    assert FAKE_ROOT_HASH not in (result.summary or "")


# ================================ the console login credential ladder (2026-12-10)
class PasswordConsole(FakeConsole):
    """Pattern-honest getty: asks ``Password:`` and accepts ONE password.

    [Live 2026-12-10, run 5f7bbcbe] the live blank box prompts
    ``Password:`` for root but only accepts the EMPTY factory password —
    the old root/root pair died at ``Login incorrect`` and the stage
    timed out waiting for a shell.
    """

    def __init__(self, *, accepts: str) -> None:
        super().__init__(login_prompt=True)
        self.accepts = accepts
        self.login_tries: list[str] = []
        self._pw_pending = False
        self._awaiting_verdict = False
        self._verdict_ok = False
        self._prompted = False

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        if self._awaiting_verdict:
            self._awaiting_verdict = False
            if self._verdict_ok:
                return "root@Orono-Taylor-vEX#"
            return "Login incorrect\r\r\nOrono-Taylor-vEX login: "
        if vex_console_apply.PASSWORD_PROMPT in patterns:
            self._pw_pending = True
            return "Password:"
        if (vex_console_apply.LOGIN_PROMPT in patterns
                and not self._prompted):
            self._prompted = True
            return "Orono-Taylor-vEX login:"
        return super().read_until_any(patterns, timeout)

    def send_line(self, text: str) -> None:
        if self._pw_pending:
            self.login_tries.append(text)
            self._verdict_ok = text == self.accepts
            self._pw_pending = False
            self._awaiting_verdict = True
        super().send_line(text)


def test_blank_box_factory_root_ladder_lands_on_the_empty_password(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The factory box rejects root/root but accepts the EMPTY password —
    the ladder must walk fleet -> legacy -> factory and reach the shell."""
    monkeypatch.delenv(vex_console_apply.VEX_ROOT_PASSWORD_ENV,
                       raising=False)
    console = PasswordConsole(accepts="")  # factory root: empty password
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    new_row = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(), inv_outcome(), blob_outcome(),
        inv_outcome(new_row),
        ok({"op": "assign", "success": [VEX_MAC], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(ready),
    )
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok, result.summary
    # the ladder tried legacy root first, then landed on the empty one
    assert console.login_tries == ["root", ""]


def test_committed_box_takes_the_fleet_password_first(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A box the bringup already committed answers with the FLEET
    password (VEX_ROOT_PASSWORD) — tried before the legacy pair."""
    monkeypatch.setenv(vex_console_apply.VEX_ROOT_PASSWORD_ENV,
                       "fleet-plaintext-fake")
    console = PasswordConsole(accepts="fleet-plaintext-fake")
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    new_row = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(), inv_outcome(), blob_outcome(),
        inv_outcome(new_row),
        ok({"op": "assign", "success": [VEX_MAC], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(ready),
    )
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert console.login_tries == ["fleet-plaintext-fake"]


def test_unknown_root_password_refuses_loudly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(vex_console_apply.VEX_ROOT_PASSWORD_ENV,
                       raising=False)
    console = PasswordConsole(accepts="the-one-we-do-not-hold")
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    fake = FakeTransport().add(sites_outcome(), inv_outcome(), blob_outcome())
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok is False
    assert "rejected every root password candidate" in (result.summary or "")


def test_fresh_login_bridges_the_shell_with_cli_before_configure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-10, run 70d2a62e] a FRESH ladder login lands at the
    csh shell — `configure` is Command not found there.  The session
    opener must cross the shell->CLI bridge (`cli`) BEFORE configure."""
    monkeypatch.setenv(vex_console_apply.VEX_ROOT_PASSWORD_ENV,
                       "fleet-plaintext-fake")
    console = PasswordConsole(accepts="fleet-plaintext-fake")
    monkeypatch.setattr(vex_console_apply, "open_console",
                        lambda host, port, connect_timeout=10.0: console)
    new_row = vex_row(site_id=None, name="")
    ready = vex_row()
    fake = FakeTransport().add(
        sites_outcome(), inv_outcome(), blob_outcome(),
        inv_outcome(new_row),
        ok({"op": "assign", "success": [VEX_MAC], "error": [],
            "reason": []}),
        ok({"name": "Orono-Taylor-vEX"}),
        inv_outcome(ready),
    )
    result = vex_console_apply.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert "cli" in console.sent
    assert console.sent.index("cli") < console.sent.index("configure")
