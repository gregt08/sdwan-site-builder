"""``vpc_e2e`` — the client's-eye view of the site LAN.

Live calibration: FRM1 cold build 2026-12-13, manual run on the lab's VPC
(lease 192.168.79.100 via the dhcpHA peer, VIP + internet pings 5/5).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO
from pipeline.stages import vpc_e2e

ORCH_BASE = "https://orch.example/gms/rest"
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example",
    "ORCH_API_KEY": "orch-test-key",
}


def orono_manifest(**overrides: Any) -> dict[str, Any]:
    manifest: dict[str, Any] = {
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
        "lan": {"cidr": "192.168.25.0/24", "vlan": 25,
                "gateway": "192.168.25.1",
                "ec01_ip": "192.168.25.2", "ec02_ip": "192.168.25.3"},
        "edge_ha": True,
        "deployment_type": "edge_ha",
        "region": "NorthAmerica",
        "ids_mode": "ips_lookaside",
        "mist_onboarding": True,
        "hpe_sse": True,
    }
    manifest.update(overrides)
    return manifest


def make_ctx(**overrides: Any) -> BuildContext:
    return BuildContext.from_manifest(orono_manifest(**overrides))


class FakeTransport:
    def __call__(self, request: Any, timeout: float) -> Any:
        return 200, b"{}"


def make_io(tmp_path: Path, dry_run: bool = False) -> StageIO:
    providers = {
        "orch": Provider(name="orch", base=ORCH_BASE,
                         headers={"X-Auth-Token": ENV["ORCH_API_KEY"]}),
    }
    return StageIO(dry_run=dry_run, out_dir=tmp_path / "out",
                   http=ExecuteHttp(providers, CallLedger(),
                                    transport=FakeTransport()))


class FakeConsole:
    """Scripted VPCS: the reply for the LAST command sent."""

    def __init__(self, replies: dict[str, Any]) -> None:
        self._replies = replies
        self.sent: list[str] = []
        self.closed = False

    def send_line(self, line: str) -> None:
        self.sent.append(line)

    def read_until(self, token: str, timeout: float | None = None) -> str:
        for cmd in reversed(self.sent):
            if cmd in self._replies:
                return self._replies[cmd]
        return ""

    def close(self) -> None:
        self.closed = True


DORA = "DDORA IP 192.168.25.100/24 GW 192.168.25.1\n\nVPCS> "
FIVE = "\n".join(f"84 bytes from 1.1.1.1 icmp_seq={i} ttl=51 time=2.0 ms"
                 for i in range(1, 6)) + "\nVPCS> "


def _nodes(url: str = "telnet://192.168.1.151:42889") -> dict[str, Any]:
    return {"1": {"id": 1, "name": "ecv01", "template": "silveredge",
                  "status": 2},
            "3": {"id": 3, "name": "VPC", "template": "vpcs", "status": 2,
                  "url": url}}


@pytest.fixture()
def fake_console(monkeypatch):
    def _install(replies: dict[str, Any]) -> FakeConsole:
        console = FakeConsole(replies)
        monkeypatch.setattr(vpc_e2e, "eve_nodes", lambda ctx: _nodes())
        monkeypatch.setattr(vpc_e2e, "open_console",
                            lambda host, port, **kw: console)
        return console
    return _install


def test_a_lease_inside_the_lan_with_vip_gateway_and_pings_passes(
        fake_console, tmp_path) -> None:
    ctx = make_ctx()
    console = fake_console({
        "ip dhcp": DORA,
        f"ping {vpc_e2e.lan_gateway(ctx)}": FIVE,
        f"ping {vpc_e2e.INTERNET_PROBE}": FIVE,
    })
    result = vpc_e2e.run(ctx, make_io(tmp_path))
    assert result.ok, result.summary
    assert console.closed
    assert "192.168.25.100" in result.summary


def test_a_lease_outside_the_site_lan_fails(fake_console, tmp_path) -> None:
    fake_console({"ip dhcp": "DDORA IP 10.9.9.100/24 GW 10.9.9.1\nVPCS> "})
    result = vpc_e2e.run(make_ctx(), make_io(tmp_path))
    assert not result.ok
    assert "outside the site LAN" in result.summary


def test_a_lease_with_the_wrong_gateway_fails(fake_console, tmp_path) -> None:
    fake_console({"ip dhcp": "DDORA IP 192.168.25.100/24 GW 192.168.25.254\nVPCS> "})
    result = vpc_e2e.run(make_ctx(), make_io(tmp_path))
    assert not result.ok
    assert "not the LAN VIP" in result.summary


def test_a_lab_without_a_vpc_node_skips_instead_of_failing(
        monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(vpc_e2e, "eve_nodes",
                        lambda ctx: {"1": {"id": 1, "template": "silveredge"}})
    result = vpc_e2e.run(make_ctx(), make_io(tmp_path))
    assert result.ok
    assert "SKIPPED" in result.summary


def test_a_dead_lan_fails_with_the_attempt_count(monkeypatch,
                                                 tmp_path) -> None:
    monkeypatch.setattr(vpc_e2e, "DHCP_BUDGET_S", 0.0)
    monkeypatch.setattr(vpc_e2e, "eve_nodes", lambda ctx: _nodes())
    monkeypatch.setattr(vpc_e2e, "open_console",
                        lambda host, port, **kw: FakeConsole(
                            {"ip dhcp": "\nVPCS> "}))
    result = vpc_e2e.run(make_ctx(), make_io(tmp_path))
    assert not result.ok
    assert "no DHCP lease" in result.summary
    assert "VLAN 25" in result.summary


def test_ping_shortfall_fails(fake_console, tmp_path) -> None:
    two = "\n".join(f"84 bytes from x icmp_seq={i}" for i in (1, 2)) + "\nVPCS> "
    ctx = make_ctx()
    fake_console({"ip dhcp": DORA,
                  f"ping {vpc_e2e.lan_gateway(ctx)}": FIVE,
                  f"ping {vpc_e2e.INTERNET_PROBE}": two})
    result = vpc_e2e.run(ctx, make_io(tmp_path))
    assert not result.ok
    assert "cannot reach the LAN/internet" in result.summary


def test_failure_still_writes_evidence(fake_console, tmp_path) -> None:
    """A stage that fails without evidence is undiagnosable (TST2 lesson)."""
    fake_console({"ip dhcp": "DDORA IP 10.1.1.5/24 GW 10.1.1.1\nVPCS> "})
    io = make_io(tmp_path)
    vpc_e2e.run(make_ctx(), io)
    written = {p.name for p in (tmp_path / "out").glob("*.json")}
    assert "vpc-e2e-execute.json" in written


def test_parse_dhcp_reads_the_dora_line() -> None:
    assert vpc_e2e.parse_dhcp(DORA) == ("192.168.25.100/24", "192.168.25.1")
    assert vpc_e2e.parse_dhcp("\nVPCS> ") is None


def test_parse_console_url_rejects_non_telnet() -> None:
    assert vpc_e2e.parse_console_url("telnet://h:1") == ("h", 1)
    assert vpc_e2e.parse_console_url("http://h:1") is None
    assert vpc_e2e.parse_console_url("telnet://h") is None


def test_dry_run_writes_only_the_plan(tmp_path) -> None:
    result = vpc_e2e.run(make_ctx(), make_io(tmp_path, dry_run=True))
    assert result.ok
    names = {p.name for p in (tmp_path / "out").glob("*.json")}
    assert names == {"vpc-e2e-plan.json"}


def test_a_stopped_vpc_is_started_before_the_console_is_opened(
        monkeypatch, tmp_path) -> None:
    """A powered-off node reports no telnet url — start it, then re-read."""
    started: list[Any] = []
    state = {"reads": 0}

    def fake_nodes(ctx):
        state["reads"] += 1
        if state["reads"] == 1:
            return {"3": {"id": 3, "name": "VPC", "template": "vpcs",
                          "status": 0, "url": ""}}
        return _nodes()

    monkeypatch.setattr(vpc_e2e, "eve_nodes", fake_nodes)
    monkeypatch.setattr(vpc_e2e, "start_node",
                        lambda ctx, node_id: started.append(node_id))
    monkeypatch.setattr(vpc_e2e, "open_console",
                        lambda host, port, **kw: FakeConsole({
                            "ip dhcp": DORA,
                            f"ping {vpc_e2e.lan_gateway(make_ctx())}": FIVE,
                            f"ping {vpc_e2e.INTERNET_PROBE}": FIVE}))
    result = vpc_e2e.run(make_ctx(), make_io(tmp_path))
    assert started == [3]
    assert result.ok, result.summary
