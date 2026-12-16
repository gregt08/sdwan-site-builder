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
        "vrrp": {"instances": [{"side": "lan", "vip": "192.168.25.1"}]},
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
                reply = self._replies[cmd]
                if isinstance(reply, Exception):
                    raise reply
                return reply
        return ""

    def close(self) -> None:
        self.closed = True


DORA = "DDORA IP 192.168.25.100/24 GW 192.168.25.1\n\nVPCS> "
FIVE = "\n".join(f"84 bytes from 1.1.1.1 icmp_seq={i} ttl=51 time=2.0 ms"
                 for i in range(1, 6)) + "\nVPCS> "

DNS_INFO = "DNS         : 192.168.254.2  192.168.254.1\nVPCS> "
HOSTNAME_PING = "www.google.com resolved to 1.1.1.1\n" + FIVE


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
        "show ip": DNS_INFO,
        "ping www.google.com": HOSTNAME_PING,
        f"ping {vpc_e2e.lan_gateway(ctx)}": FIVE,
        f"ping {vpc_e2e.INTERNET_PROBE}": FIVE,
    })
    result = vpc_e2e.run(ctx, make_io(tmp_path))
    assert result.ok, result.summary
    assert console.closed
    assert "192.168.25.100" in result.summary


def test_standalone_lease_and_plan_use_ec01_gateway(fake_console, tmp_path) -> None:
    manifest = orono_manifest(edge_ha=False, deployment_type="standalone")
    del manifest["vrrp"]
    ctx = BuildContext.from_manifest(manifest)
    gateway = ctx.ec01_ip
    console = fake_console({
        "ip dhcp": f"DDORA IP 192.168.25.100/24 GW {gateway}\nVPCS> ",
        "show ip": DNS_INFO,
        f"ping {vpc_e2e.HOSTNAME_PROBE}": HOSTNAME_PING,
        f"ping {gateway}": FIVE,
        f"ping {vpc_e2e.INTERNET_PROBE}": FIVE,
    })

    result = vpc_e2e.run(ctx, make_io(tmp_path))

    assert result.ok, result.summary
    assert f"ping {gateway}" in console.sent
    expectations = vpc_e2e._plan(ctx)["expectations"]
    assert expectations["gateway"] == gateway
    assert expectations["ping"] == [gateway, vpc_e2e.INTERNET_PROBE]


@pytest.mark.parametrize("deployment", ["standalone", "traditional_ha"])
def test_expected_gateway_matches_the_rendered_dhcp_advertisement(deployment) -> None:
    """The client check must expect exactly the gateway the renderer puts in
    dhcpInfo (BER1 is standalone: it advertises the EC01 LAN IP, not .1)."""
    import yaml

    from pipeline.stages import preconfig_ztp

    manifest = orono_manifest(edge_ha=(deployment == "edge_ha"),
                              deployment_type=deployment)
    if deployment == "standalone":
        manifest.pop("vrrp", None)
    ctx = BuildContext.from_manifest(manifest)
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    advertised = doc["deploymentInfo"]["dhcpInfo"][0]["gatewayIpAddress"]
    assert vpc_e2e.lan_gateway(ctx) == advertised
    assert vpc_e2e._plan(ctx)["expectations"]["gateway"] == advertised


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
                  "show ip": DNS_INFO,
                  "ping www.google.com": HOSTNAME_PING,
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
                            "show ip": DNS_INFO,
                            "ping www.google.com": HOSTNAME_PING,
                            f"ping {vpc_e2e.lan_gateway(make_ctx())}": FIVE,
                            f"ping {vpc_e2e.INTERNET_PROBE}": FIVE}))
    result = vpc_e2e.run(make_ctx(), make_io(tmp_path))
    assert started == [3]
    assert result.ok, result.summary


def test_console_refusal_is_retried_without_phantom_recovery(
        monkeypatch, tmp_path) -> None:
    ctx = make_ctx()
    console = FakeConsole({
        "ip dhcp": DORA,
        "show ip": DNS_INFO,
        "ping www.google.com": HOSTNAME_PING,
        f"ping {vpc_e2e.lan_gateway(ctx)}": FIVE,
        f"ping {vpc_e2e.INTERNET_PROBE}": FIVE,
    })
    calls: list[int] = []

    def connect(host, port, **kwargs):
        calls.append(port)
        if len(calls) < 3:
            raise ConnectionRefusedError(111, "refused")
        return console

    monkeypatch.setattr(vpc_e2e, "eve_nodes", lambda ctx: _nodes())
    monkeypatch.setattr(vpc_e2e, "open_console", connect)
    monkeypatch.setattr(vpc_e2e.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(vpc_e2e, "wrapper_stop",
                        lambda *args: pytest.fail("unexpected wrapper stop"))
    monkeypatch.setattr(vpc_e2e, "start_node",
                        lambda *args: pytest.fail("unexpected node start"))

    io = make_io(tmp_path)
    result = vpc_e2e.run(ctx, io)
    detail = json.loads((tmp_path / "out" / "vpc-e2e-execute.json").read_text())
    assert result.ok, result.summary
    assert calls == [42889, 42889, 42889]
    assert detail["console_connect_attempts"] == 3
    assert detail["phantom_recovery"] is False


def test_phantom_vpc_is_reset_and_connects_on_the_new_port(
        monkeypatch, tmp_path) -> None:
    ctx = make_ctx()
    fresh_port = 59006
    reads = 0
    stops: list[int] = []
    starts: list[int] = []
    ports: list[int] = []
    console = FakeConsole({
        "ip dhcp": DORA,
        "show ip": DNS_INFO,
        "ping www.google.com": HOSTNAME_PING,
        f"ping {vpc_e2e.lan_gateway(ctx)}": FIVE,
        f"ping {vpc_e2e.INTERNET_PROBE}": FIVE,
    })

    def nodes(ctx):
        nonlocal reads
        reads += 1
        return _nodes("telnet://192.168.1.151:59005" if reads == 1 else
                      f"telnet://192.168.1.151:{fresh_port}")

    def connect(host, port, **kwargs):
        ports.append(port)
        if port == 59005:
            raise ConnectionRefusedError(111, "refused")
        return console

    monkeypatch.setattr(vpc_e2e, "CONSOLE_CONNECT_BUDGET_S", 0.0)
    monkeypatch.setattr(vpc_e2e, "eve_nodes", nodes)
    monkeypatch.setattr(vpc_e2e, "open_console", connect)
    monkeypatch.setattr(vpc_e2e, "wrapper_stop",
                        lambda ctx, node_id: stops.append(node_id))
    monkeypatch.setattr(vpc_e2e, "start_node",
                        lambda ctx, node_id: starts.append(node_id))

    result = vpc_e2e.run(ctx, make_io(tmp_path))
    detail = json.loads((tmp_path / "out" / "vpc-e2e-execute.json").read_text())
    assert result.ok, result.summary
    assert stops == [3]
    assert starts == [3]
    assert ports == [59005, fresh_port]
    assert console.sent == [
        "ip dhcp", "ping 192.168.25.1", "ping 1.1.1.1", "show ip",
        "ping www.google.com",
    ]
    assert detail["initial_console_port"] == 59005
    assert detail["console_port"] == fresh_port
    assert detail["console_connect_attempts"] == 2
    assert detail["phantom_recovery"] is True


def test_started_vpc_refusal_recovers_once_then_fails_with_evidence(
        monkeypatch, tmp_path) -> None:
    starts: list[int] = []
    stops: list[int] = []
    reads = 0

    def nodes(ctx):
        nonlocal reads
        reads += 1
        if reads == 1:
            return {"3": {"id": 3, "name": "VPC", "template": "vpcs",
                          "status": 0, "url": ""}}
        port = 59005 if reads == 2 else 59006
        return _nodes(f"telnet://192.168.1.151:{port}")

    monkeypatch.setattr(vpc_e2e, "CONSOLE_CONNECT_BUDGET_S", 0.0)
    monkeypatch.setattr(vpc_e2e, "eve_nodes", nodes)
    monkeypatch.setattr(vpc_e2e, "start_node",
                        lambda ctx, node_id: starts.append(node_id))
    monkeypatch.setattr(vpc_e2e, "wrapper_stop",
                        lambda ctx, node_id: stops.append(node_id))
    monkeypatch.setattr(
        vpc_e2e, "open_console",
        lambda host, port, **kwargs: (_ for _ in ()).throw(
            ConnectionRefusedError(111, "refused")))

    result = vpc_e2e.run(make_ctx(), make_io(tmp_path))
    detail = json.loads((tmp_path / "out" / "vpc-e2e-execute.json").read_text())
    assert not result.ok
    assert starts == [3, 3]
    assert stops == [3]
    assert "port 59006" in result.summary
    assert "2 connection attempt(s)" in result.summary
    assert detail["present"] is True
    assert detail["node_id"] == 3
    assert detail["initial_console_port"] == 59005
    assert detail["console_port"] == 59006
    assert detail["console_connect_attempts"] == 2
    assert detail["phantom_recovery"] is True
    assert "port 59006" in detail["error"]


@pytest.mark.parametrize(
    "bad_id",
    ["3; id", "3 ", "-1", "+3", "0", "03", "3\n", "3&&true", True, 0, -2, 3.0, None],
)
def test_wrapper_stop_rejects_hostile_node_id_before_ssh(
        monkeypatch, bad_id) -> None:
    from pipeline.stages import eve_start

    calls: list[tuple] = []
    monkeypatch.setattr(eve_start, "ssh_exec",
                        lambda *args, **kwargs: calls.append((args, kwargs)))
    with pytest.raises(ValueError, match="invalid EVE node id"):
        vpc_e2e.wrapper_stop(make_ctx(), bad_id)
    assert calls == []


@pytest.mark.parametrize(
    "bad_id",
    ["3; id", "3 ", "-1", "+3", "0", "03", "3\n", "3&&true", True, 0, -2, 3.0, None],
)
def test_start_node_rejects_hostile_node_id_before_api(
        monkeypatch, bad_id) -> None:
    from pipeline.stages import eve_start

    monkeypatch.setattr(eve_start, "_api_env",
                        lambda: pytest.fail("EVE API env read before validation"))
    with pytest.raises(ValueError, match="invalid EVE node id"):
        vpc_e2e.start_node(make_ctx(), bad_id)


def test_non_refused_console_error_fails_immediately_without_recovery(
        monkeypatch, tmp_path) -> None:
    attempts = 0

    def connect(host, port, **kwargs):
        nonlocal attempts
        attempts += 1
        raise OSError(113, "no route to host")

    monkeypatch.setattr(vpc_e2e, "eve_nodes", lambda ctx: _nodes())
    monkeypatch.setattr(vpc_e2e, "open_console", connect)
    monkeypatch.setattr(vpc_e2e, "wrapper_stop",
                        lambda *args: pytest.fail("unexpected wrapper stop"))

    result = vpc_e2e.run(make_ctx(), make_io(tmp_path))
    detail = json.loads((tmp_path / "out" / "vpc-e2e-execute.json").read_text())
    assert not result.ok
    assert attempts == 1
    assert detail["console_connect_attempts"] == 1
    assert detail["phantom_recovery"] is False


@pytest.mark.parametrize("servers", [[], ["192.0.2.1"], ["192.0.2.1", "192.0.2.2"]])
def test_parse_dns_line(servers) -> None:
    line = "DNS         : " + "  ".join(servers)
    assert vpc_e2e.parse_dns(line + "\r\nVPCS> ") == (servers, line)


def test_parse_hostname_resolution() -> None:
    assert vpc_e2e.parse_resolution(
        "www.google.com resolved to 192.0.2.1\n" + FIVE, "www.google.com"
    ) == "192.0.2.1"
    assert vpc_e2e.parse_resolution(FIVE, "www.google.com") is None


@pytest.mark.parametrize(("show_ip", "hostname_output", "problem"), [
    ("DNS         :\nVPCS> ", "www.google.com resolved to 192.0.2.1\n" + FIVE,
     "lease DNS"),
    (DNS_INFO, "Cannot resolve www.google.com\nVPCS> ",
     "did not resolve"),
])
def test_dns_acceptance_failure_writes_evidence(
        fake_console, tmp_path, show_ip, hostname_output, problem) -> None:
    ctx = make_ctx()
    fake_console({
        "ip dhcp": DORA,
        "show ip": show_ip,
        f"ping {vpc_e2e.lan_gateway(ctx)}": FIVE,
        f"ping {vpc_e2e.INTERNET_PROBE}": FIVE,
        "ping www.google.com": hostname_output,
    })
    result = vpc_e2e.run(ctx, make_io(tmp_path))
    assert not result.ok
    assert problem in result.summary
    assert "cannot reach" not in result.summary
    assert "replies" not in result.summary
    detail = json.loads((tmp_path / "out" / "vpc-e2e-execute.json").read_text())
    assert detail["dns"]["line"] == show_ip.splitlines()[0]
    assert detail["dns"]["resolve_output"] == hostname_output

def test_hostname_resolution_passes_without_icmp_replies(fake_console, tmp_path) -> None:
    ctx = make_ctx()
    output = "www.google.com resolved to 192.0.2.1\nVPCS> "
    fake_console({
        "ip dhcp": DORA,
        "show ip": DNS_INFO,
        f"ping {vpc_e2e.lan_gateway(ctx)}": FIVE,
        f"ping {vpc_e2e.INTERNET_PROBE}": FIVE,
        "ping www.google.com": output,
    })
    result = vpc_e2e.run(ctx, make_io(tmp_path))

    assert result.ok, result.summary
    detail = json.loads((tmp_path / "out" / "vpc-e2e-execute.json").read_text())
    assert detail["dns"]["resolved"] == "192.0.2.1"
    assert detail["dns"]["resolve_output"] == output
    assert detail["dns"]["replies"] == 0
    assert "sent" not in detail["dns"]
    assert vpc_e2e.HOSTNAME_PROBE not in detail["pings"]


@pytest.mark.parametrize("command", ["show ip", "ping www.google.com"])
def test_dns_probe_read_failure_writes_evidence(fake_console, tmp_path, command) -> None:
    ctx = make_ctx()
    gateway = vpc_e2e._lan_dhcp(ctx, "ec01")["gateway"]
    responses = {
        "ip dhcp": DORA,
        "show ip": DNS_INFO,
        f"ping {gateway}": "VPCS> ",
        f"ping {vpc_e2e.INTERNET_PROBE}": FIVE,
    }
    responses[command] = TimeoutError("prompt never arrived")
    console = fake_console(responses)
    result = vpc_e2e.run(ctx, make_io(tmp_path))

    assert not result.ok
    assert f"{command} console read failed" in result.summary
    detail = json.loads((tmp_path / "out" / "vpc-e2e-execute.json").read_text())
    assert detail["dns"]["read_errors"] == [
        f"{command} console read failed: TimeoutError: prompt never arrived"]
    expected_commands = ["ip dhcp", f"ping {gateway}",
                         f"ping {vpc_e2e.INTERNET_PROBE}", "show ip"]
    if command != "show ip":
        expected_commands.append(command)
    assert console.sent == expected_commands
    assert detail["pings"][vpc_e2e.INTERNET_PROBE] == {"replies": 5}
    assert f"ping {gateway}: 0 replies" in result.summary
    assert detail["pings"][gateway] == {"replies": 0}


def test_standalone_dry_run_reports_rendered_gateway(tmp_path) -> None:
    ctx = make_ctx(deployment_type="standalone", edge_ha=False, vrrp=None)
    result = vpc_e2e.run(ctx, make_io(tmp_path, dry_run=True))
    assert result.ok
    assert f"gateway {ctx.ec01_ip}" in result.summary
    assert vpc_e2e.HOSTNAME_PROBE in result.summary


def test_dns_probe_evidence_retains_multiple_read_errors() -> None:
    hostname_probe = f"ping {vpc_e2e.HOSTNAME_PROBE}"
    console = FakeConsole({"show ip": TimeoutError("lease prompt"),
                           hostname_probe: TimeoutError("hostname prompt")})
    evidence = {}
    failures = []
    for command in ("show ip", hostname_probe):
        assert vpc_e2e._read_dns_probe(console, command, 1, evidence, failures) is None
    assert evidence["read_errors"] == failures == [
        "show ip console read failed: TimeoutError: lease prompt",
        f"{hostname_probe} console read failed: TimeoutError: hostname prompt",
    ]
