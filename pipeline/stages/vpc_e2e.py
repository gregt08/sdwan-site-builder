"""Stage — ``vpc_e2e``: prove the site LAN end to end from a real client.

Greg's audit (2026-12-13): "Additionally you should boot VPC to confirm end
to end communication."  Every prior green run proved the *orchestrator's
view* — config applied, association rows present — and nothing about
whether a client on the LAN actually receives a lease and can reach the
internet.  The lab already carries that client: the source lab's ``VPC``
node (``template == "vpcs"``) hangs off the vEX's access port, which
``console_plan.vex_base_commands`` puts in the site VLAN.

Why this is the right place and the right shape:

* **AFTER ``vex_console_apply``** — the vEX access port must carry the
  site VLAN before a VPC can lease, or the test measures the harness.
* **BEFORE ``verify``** — a broken LAN must fail with the lease/ping text,
  not a generic checklist row.
* **It asserts a client's experience, not a config**: a lease inside
  ``ctx.lan_net`` whose gateway is the site's LAN VIP, then ICMP to that
  VIP and to ``1.1.1.1`` (which only answers if the box forwarded and NATed
  out the WAN).

Live calibration (2026-12-13, site FRM1, cold build, manual run):

    ip dhcp    -> "DDORA IP 192.168.79.100/24 GW 192.168.79.1"
    show ip    -> DHCP SERVER 192.168.79.3    (the dhcpHA peer, not EC01)
    ping .1    -> 5/5      (the VRRP VIP, owned by the dhcpHA master)
    ping .2    -> 5/5      (EC01's LAN address)
    ping 1.1.1.1 -> 5/5 ttl=51             (NATed, out the WAN)

Seams (module-level, monkeypatched by the suite; the conftest socket fence
stays untouched): :func:`eve_nodes` (the EVE node map — the only reliable
way to bind a console port to a lab, since ``ps`` shows every site's VPC
on one host) and :func:`open_console` (the in-repo telnet session).

EVE can also report a VPC as running while retaining a stale console URL
after its wrapper has disappeared.  Console connection is therefore bounded
and retried; persistent refusal gets one host-level wrapper stop followed by
a normal EVE start and a fresh node-map/console lookup.
"""

from __future__ import annotations

import errno
import ipaddress
import inspect
import re
import time
from typing import Any

from ..ctx import BuildContext
from . import StageIO, StageResult
from .preconfig_ztp import _lan_dhcp, lan_vip

STAGE = "vpc_e2e"

#: vJunos/EVE template names for the lab's client node.
VPC_TEMPLATES = ("vpcs",)

#: The LAN DHCP server only answers once the EC-V's lan0.<vlan> is up and
#: the vEX access port is in that VLAN, so the lease is retried, not assumed.
DHCP_BUDGET_S = 180.0
DHCP_INTERVAL_S = 10.0
DHCP_READ_TIMEOUT_S = 30.0

#: 4 of 5 — one dropped echo is not a broken LAN; zero is.
PING_COUNT = 5
PING_MIN_REPLIES = 4
PING_READ_TIMEOUT_S = 45.0

#: Where the "did traffic actually leave the box" probe points.  A public
#: address only answers if the EC-V forwarded and NATed it out the WAN.
INTERNET_PROBE = "1.1.1.1"
HOSTNAME_PROBE = "www.google.com"

VPC_PROMPT = "VPCS>"

#: A newly spawned VPCS wrapper may publish its URL before it accepts telnet.
CONSOLE_CONNECT_BUDGET_S = 90.0
CONSOLE_CONNECT_INTERVAL_S = 5.0


# --------------------------------------------------------------------------
# seams
# --------------------------------------------------------------------------
def _login(host: str, user: str, password: str) -> dict[str, str]:
    """One EVE admin session — the caller MUST give it back.

    [Greg 2026-12-14] EVE-NG allows two concurrent administrator slots and
    reports a full pool as ``402 Insufficient Licenses``.  Logging in and
    dropping the cookie jar leaks a slot until it times out, which starves
    the operator's own EVE-UI logins (and the next stage's).
    """
    from . import eve_start

    status, body, names, jar = eve_start.api_call(
        "POST", "/api/auth/login",
        {"username": user, "password": password, "html5": "-1"}, host=host)
    try:
        eve_start.validate_login_response(status, body, names, jar, host=host)
    except Exception as exc:
        cleanup_errors: list[str] = []
        if jar:
            error = _logout(host, jar)
            if error:
                cleanup_errors.append(error)
        setattr(exc, "cleanup_errors", cleanup_errors)
        raise
    return jar


def _logout(host: str, jar: dict[str, str]) -> str | None:
    """Release the administrator slot, returning a sanitized cleanup error."""
    from . import eve_start

    try:
        status, body, _names, _jar = eve_start.api_call(
            "GET", "/api/auth/logout", host=host, cookies=jar)
        if not 200 <= status < 300:
            raise ValueError(f"EVE logout answered HTTP {status}: "
                             f"{eve_start._sanitized_auth_body(body)}")
    except Exception as exc:  # cleanup cannot replace the stage outcome
        return eve_start._sanitized_auth_body(str(exc))
    return None


def eve_nodes(ctx: BuildContext, cleanup_errors: list[str] | None = None
              ) -> dict[str, Any]:
    """The EVE node map for this site's lab, keyed by node id.

    Console ports are assigned per boot and every site's VPC shares one
    EVE host, so ``ps`` cannot tell two labs' VPCs apart — the node map
    can.  Delegates to ``eve_start``'s authenticated API helper.
    """
    from . import eve_start

    host, user, password = eve_start._api_env()
    jar = _login(host, user, password)
    try:
        st, payload, _n, _j = eve_start.api_call(
            "GET", f"/api/labs/Lab/{ctx.code}.unl/nodes", host=host,
            cookies=jar)
        if not 200 <= st < 300 or not isinstance(payload, dict):
            raise ValueError(f"EVE node map answered HTTP {st}")
    finally:
        error = _logout(host, jar)
        if error and cleanup_errors is not None:
            cleanup_errors.append(error)
    data = payload.get("data")
    return data if isinstance(data, dict) else {}


def start_node(ctx: BuildContext, node_id: Any,
               cleanup_errors: list[str] | None = None) -> None:
    """Start a node in this site's lab (the VPC may still be powered off).

    ``eve_start`` deliberately leaves endpoint nodes down (its docstring:
    they belong to the console path), so the client is started HERE, right
    before it is used — one start, no cross-stage coupling.
    """
    from . import eve_start

    validated_node_id = eve_start.validate_node_id(node_id)
    host, user, password = eve_start._api_env()
    jar = _login(host, user, password)
    try:
        st, _p, _n, _j = eve_start.api_call(
            "GET", f"/api/labs/Lab/{ctx.code}.unl/nodes/{validated_node_id}/start",
            host=host, cookies=jar)
        if not 200 <= st < 300:
            raise ValueError(f"starting the VPC node answered HTTP {st}")
    finally:
        error = _logout(host, jar)
        if error and cleanup_errors is not None:
            cleanup_errors.append(error)


def open_console(host: str, port: int, *,
                 connect_timeout: float = 10.0) -> Any:
    """The telnet session (in-repo IAC-aware console)."""
    from ..telnet_console import TelnetConsole

    return TelnetConsole(host, port, connect_timeout=connect_timeout)


def wrapper_stop(ctx: BuildContext, node_id: Any) -> None:
    """Reset one phantom VPC through ``eve_start``'s host-level helper."""
    from . import eve_lab, eve_start

    validated_node_id = eve_start.validate_node_id(node_id)
    command = eve_start.wrapper_stop_command(
        f"{eve_lab.LABS_DIR}/{ctx.code}.unl", validated_node_id)
    status, stdout, stderr = eve_start.ssh_exec(command)
    if status != 0:
        message = (stderr or stdout or "no output").strip()
        raise ValueError(
            f"host wrapper stop for VPC node {validated_node_id} exited {status}: "
            f"{message}")


# --------------------------------------------------------------------------
# pure parsing / verdicts
# --------------------------------------------------------------------------
def parse_console_url(url: str) -> tuple[str, int] | None:
    """``telnet://host:port`` -> ``(host, port)``; anything else -> None."""
    text = str(url or "").strip()
    if not text.startswith("telnet://"):
        return None
    hostport = text[len("telnet://"):].strip("/")
    if ":" not in hostport:
        return None
    host, _, port = hostport.rpartition(":")
    if not host or not port.isdigit():
        return None
    return host, int(port)


def vpc_node(nodes: dict[str, Any]) -> dict[str, Any] | None:
    """The lab's VPC node, or None when the lab carries no client."""
    for node in (nodes or {}).values():
        if not isinstance(node, dict):
            continue
        if str(node.get("template") or "").lower() in VPC_TEMPLATES:
            return node
    return None


def parse_dhcp(text: str) -> tuple[str, str] | None:
    """``DDORA IP <addr>/<len> GW <gw>`` -> ``(addr, gw)``.

    VPCS prints the DORA line on a successful lease and nothing parseable
    on a failure (``DORA`` alone means it got no answer at all).
    """
    for line in str(text or "").splitlines():
        if "DDORA IP" not in line and "DORA IP" not in line:
            continue
        body = line.split("IP", 1)[1]
        addr = body.split()[0].strip() if body.split() else ""
        gw = ""
        if "GW" in body:
            gw = body.split("GW", 1)[1].split()[0].strip() if \
                body.split("GW", 1)[1].split() else ""
        if addr:
            return addr, gw
    return None


def parse_dns(text: str) -> tuple[list[str], str | None]:
    """Return the leased DNS servers and the source line from VPCS show ip."""
    for line in text.splitlines():
        label, separator, values = line.partition(":")
        if separator and label.strip() == "DNS":
            return values.split(), line
    return [], None


def parse_resolution(text: str, hostname: str) -> str | None:
    """Read the address from the VPCS hostname resolution line."""
    match = re.search(
        rf"^[ \t]*{re.escape(hostname)}[ \t]+resolved to[ \t]+(\S+)",
        text, re.MULTILINE | re.IGNORECASE)
    if match:
        try:
            return str(ipaddress.ip_address(match[1]))
        except ValueError:
            return None
    return None


def parse_ping(text: str) -> int:
    """Count observed replies in VPCS ping output."""
    return sum(1 for line in str(text or "").splitlines()
               if "bytes from" in line)


def lease_problems(lease: str, gateway: str, net: ipaddress.IPv4Network,
                   expected_gateway: str) -> list[str]:
    """What is wrong with a lease, as operator-facing sentences."""
    problems: list[str] = []
    try:
        addr = ipaddress.ip_interface(str(lease))
    except ValueError:
        return [f"the VPC reported an unparseable lease {lease!r}"]
    if addr.ip not in net:
        problems.append(
            f"lease {addr.ip} is outside the site LAN {net}")
    if expected_gateway:
        if not gateway:
            problems.append(
                f"lease carried no gateway; expected the LAN VIP "
                f"{expected_gateway}")
        elif str(gateway) != str(expected_gateway):
            problems.append(
                f"lease gateway {gateway} is not the LAN VIP "
                f"{expected_gateway}")
    return problems


def lan_gateway(ctx: BuildContext) -> str:
    """The gateway the renderer actually advertises in dhcpInfo: the shared
    LAN VIP when VRRP is configured, otherwise the EC01 LAN IP (a standalone
    site hands out its own address).  Falls back to lan.gateway only when
    LAN DHCP is disabled."""
    dhcp = _lan_dhcp(ctx, "ec01")
    if dhcp is not None:
        return str(dhcp["gateway"])
    return lan_vip(ctx) or str(ctx.gateway or "")


# --------------------------------------------------------------------------
# console driving
# --------------------------------------------------------------------------
def _read_until_prompt(session: Any, timeout: float) -> str:
    try:
        return session.read_until(VPC_PROMPT, timeout=timeout)
    except Exception:  # noqa: BLE001 - a slow console returns what it has
        return ""


def _read_dns_probe(session: Any, command: str, timeout: float,
                    evidence: dict[str, Any], failures: list[str]) -> str | None:
    try:
        session.send_line(command)
        return session.read_until(VPC_PROMPT, timeout=timeout)
    except Exception as exc:
        error = f"{command} console read failed: {type(exc).__name__}: {exc}"
        evidence.setdefault("read_errors", []).append(error)
        failures.append(error)
        return None


def _lease_once(session: Any) -> tuple[str, str] | None:
    session.send_line("ip dhcp")
    return parse_dhcp(_read_until_prompt(session, DHCP_READ_TIMEOUT_S))


def _await_lease(session: Any, *, sleep: Any = time.sleep
                 ) -> tuple[tuple[str, str] | None, float, int]:
    """Retry ``ip dhcp`` until a lease appears or the budget is spent."""
    start = time.monotonic()
    attempts = 0
    while True:
        attempts += 1
        lease = _lease_once(session)
        if lease is not None:
            return lease, time.monotonic() - start, attempts
        if time.monotonic() - start >= DHCP_BUDGET_S:
            return None, time.monotonic() - start, attempts
        sleep(DHCP_INTERVAL_S)


def _ping(session: Any, target: str) -> int:
    session.send_line(f"ping {target}")
    return parse_ping(_read_until_prompt(session, PING_READ_TIMEOUT_S))


def _console_refused(exc: BaseException) -> bool:
    return isinstance(exc, ConnectionRefusedError) or (
        isinstance(exc, OSError) and exc.errno == errno.ECONNREFUSED)


def _connect_console(host: str, port: int,
                     detail: dict[str, Any]) -> Any | None:
    """Try the console until its connect budget expires."""
    started = time.monotonic()
    while True:
        detail["console_connect_attempts"] += 1
        try:
            return open_console(host, port)
        except OSError as exc:
            if not _console_refused(exc):
                raise
            if time.monotonic() - started >= CONSOLE_CONNECT_BUDGET_S:
                return None
            time.sleep(CONSOLE_CONNECT_INTERVAL_S)


# --------------------------------------------------------------------------
# plan / execute
# --------------------------------------------------------------------------
def _plan(ctx: BuildContext) -> dict[str, Any]:
    dhcp = _lan_dhcp(ctx, "ec01")
    gateway = dhcp["gateway"] if dhcp is not None else lan_gateway(ctx)
    return {
        "target": "VPC (lab client on the site LAN via the vEX access port)",
        "expectations": {
            "lease_inside": str(ctx.lan_net),
            "gateway": gateway or "<no LAN VIP or gateway>",
            "ping": [gateway or "<gateway>", INTERNET_PROBE],
            **({"dns_servers": dhcp["dns"], "hostname_probe": HOSTNAME_PROBE}
               if dhcp else {}),
            "min_replies": f"{PING_MIN_REPLIES}/{PING_COUNT}",
        },
        "budgets": {"console_connect_s": CONSOLE_CONNECT_BUDGET_S,
                    "console_connect_interval_s": CONSOLE_CONNECT_INTERVAL_S,
                    "dhcp_s": DHCP_BUDGET_S,
                    "dhcp_interval_s": DHCP_INTERVAL_S,
                    "ping_read_s": PING_READ_TIMEOUT_S},
    }


def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    cleanup_errors: list[str] = []
    detail: dict[str, Any] = {"cleanup_errors": cleanup_errors}
    try:
        nodes = _call_with_cleanup(eve_nodes, ctx,
                                   cleanup_errors=cleanup_errors)
        return _execute_authenticated_work(ctx, nodes, cleanup_errors, detail)
    except Exception as exc:
        inherited = list(getattr(exc, "cleanup_errors", []))
        setattr(exc, "cleanup_errors", cleanup_errors + inherited)
        setattr(exc, "detail", detail)
        raise


def _execute_authenticated_work(ctx: BuildContext, nodes: dict[str, Any],
                                cleanup_errors: list[str],
                                detail: dict[str, Any]) -> dict[str, Any]:
    node = vpc_node(nodes)
    if node is None:
        detail.update({
            "present": False,
            "skipped_reason": (
                "the lab carries no VPCS node, so there is no client to "
                "prove the LAN with (the source lab's VPC node is the "
                "only one)"),
        })
        return detail
    detail.update({"present": True, "node": node.get("name"),
                   "node_id": node.get("id"),
                   "console_connect_attempts": 0,
                   "phantom_recovery": False})
    # a stopped node has no console url — start it and re-read the map.
    # (An absent status means "the map did not say", which is not evidence
    # of a stopped node: only an explicit non-running status or a missing
    # url triggers a start.)
    status_value = node.get("status")
    needs_start = bool(not node.get("url")) or (
        status_value is not None and str(status_value) not in ("2", "2.0"))
    if needs_start:
        _call_with_cleanup(start_node, ctx, node.get("id"),
                           cleanup_errors=cleanup_errors)
        nodes = _call_with_cleanup(eve_nodes, ctx,
                                   cleanup_errors=cleanup_errors)
        node = vpc_node(nodes) or node

    console = parse_console_url(str(node.get("url") or ""))
    if console is None:
        raise ValueError(
            f"the VPC node is present but EVE reported no telnet console "
            f"for it (url={node.get('url')!r}) — start it with eve_start "
            f"first")
    host, port = console
    detail.update({"initial_console_port": port, "console_port": port})

    session = _connect_console(host, port, detail)
    if session is None:
        recovery = {"node_id": node.get("id"), "stale_port": port,
                    "actions": ["host wrapper stop", "EVE node start",
                                "node map refresh"]}
        detail["phantom_recovery"] = True
        detail["phantom_recovery_detail"] = recovery
        try:
            wrapper_stop(ctx, node.get("id"))
            _call_with_cleanup(start_node, ctx, node.get("id"),
                               cleanup_errors=cleanup_errors)
            nodes = _call_with_cleanup(eve_nodes, ctx,
                                       cleanup_errors=cleanup_errors)
            node = vpc_node(nodes) or node
            refreshed = parse_console_url(str(node.get("url") or ""))
            if refreshed is None:
                raise ValueError(
                    "phantom recovery completed but EVE reported no fresh "
                    f"telnet console (url={node.get('url')!r})")
            host, port = refreshed
            detail["console_port"] = port
            recovery["new_port"] = port
            session = _connect_console(host, port, detail)
        except Exception as exc:
            recovery["error"] = str(exc)
            raise
        if session is None:
            error = (f"the VPC console on port {port} refused all "
                     f"{detail['console_connect_attempts']} connection "
                     "attempt(s), including after one phantom recovery")
            recovery["error"] = error
            raise ValueError(error)
    try:
        _read_until_prompt(session, 20.0)
        lease, elapsed, attempts = _await_lease(session)
        detail["dhcp"] = {"elapsed_s": round(elapsed, 1),
                          "attempts": attempts}
        if lease is None:
            raise ValueError(
                f"the VPC received no DHCP lease from the site LAN within "
                f"{DHCP_BUDGET_S:.0f}s ({attempts} attempt(s)) — the LAN "
                f"DHCP server is not answering on VLAN {ctx.lan_vlan}. "
                f"Check the EC-V lan0.{ctx.lan_vlan} DHCP block and the vEX "
                f"access port's VLAN membership.")
        address, gateway = lease
        detail["lease"] = {"address": address, "gateway": gateway,
                           "in_lan": _in_net(address, ctx.lan_net)}
        dhcp = _lan_dhcp(ctx, "ec01")
        expected_gateway = (dhcp["gateway"] if dhcp is not None
                            else lan_gateway(ctx))
        problems = lease_problems(address, gateway, ctx.lan_net,
                                  expected_gateway)
        if problems:
            raise ValueError(
                "the VPC's lease is wrong: " + "; ".join(problems))

        pings: dict[str, Any] = {}
        failures: list[str] = []
        for target in (expected_gateway, INTERNET_PROBE):
            if not target:
                continue
            replies = _ping(session, target)
            pings[target] = {"replies": replies}
            if replies < PING_MIN_REPLIES:
                failures.append(
                    f"ping {target}: {replies} replies "
                    f"(need {PING_MIN_REPLIES})")
        detail["pings"] = pings

        dns_failures: list[str] = []
        if dhcp:
            dns_evidence = detail["dns"] = {"expected": dhcp["dns"]}
            output = _read_dns_probe(session, "show ip", DHCP_READ_TIMEOUT_S,
                                     dns_evidence, dns_failures)
            if output is not None:
                servers, line = parse_dns(output)
                dns_evidence.update({"servers": servers, "line": line})
                if line is None:
                    # unrecognized console format: keep the raw text so the
                    # artifact shows what the box actually printed
                    dns_evidence["show_ip_output"] = output[:2000]
                if servers != dhcp["dns"]:
                    dns_failures.append(f"lease DNS: expected {dhcp['dns']!r}, "
                                        f"observed {servers!r}")
                output = _read_dns_probe(session, f"ping {HOSTNAME_PROBE}",
                                         PING_READ_TIMEOUT_S, dns_evidence,
                                         dns_failures)
                if output is not None:
                    resolved = parse_resolution(output, HOSTNAME_PROBE)
                    dns_evidence.update({"resolve_output": output, "resolved": resolved,
                                         "replies": parse_ping(output)})
                    if resolved is None:
                        dns_failures.append(f"{HOSTNAME_PROBE} did not resolve")
            if dns_failures:
                dns_evidence["failures"] = dns_failures
        if failures:
            raise ValueError("the VPC cannot reach the LAN/internet: "
                             + "; ".join(failures + dns_failures))
        if dns_failures:
            raise ValueError("; ".join(dns_failures))
    finally:
        try:
            session.close()
        except Exception:  # noqa: BLE001 - closing is best effort
            pass
    return detail


def _call_with_cleanup(function: Any, *args: Any,
                       cleanup_errors: list[str]) -> Any:
    """Pass cleanup collection through while retaining simple test seams."""
    if "cleanup_errors" in inspect.signature(function).parameters:
        return function(*args, cleanup_errors=cleanup_errors)
    return function(*args)


def _in_net(address: str, net: ipaddress.IPv4Network) -> bool:
    try:
        return ipaddress.ip_interface(address).ip in net
    except ValueError:
        return False


def _summary(detail: dict[str, Any]) -> str:
    if not detail.get("present"):
        return f"VPC end-to-end SKIPPED — {detail.get('skipped_reason')}"
    lease = detail.get("lease") or {}
    pings = detail.get("pings") or {}
    ping_text = ", ".join(f"{t} {v['replies']} replies"
                          for t, v in pings.items())
    return (f"VPC end-to-end: leased {lease.get('address')} "
            f"(gateway {lease.get('gateway')}) on port "
            f"{detail.get('console_port')}; ping {ping_text}")


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Lease + ping from the lab's VPC — the client's-eye view of the site."""
    plan = _plan(ctx)
    artifacts = [io.write_json("vpc-e2e-plan.json", plan)]
    if io.dry_run:
        expected = plan["expectations"]
        summary = (f"VPC end-to-end plan: ip dhcp inside the site LAN with "
                   f"gateway {expected['gateway']}, then ping "
                   + " and ".join(expected["ping"]))
        if "dns_servers" in expected:
            summary += (f", verify leased DNS {', '.join(expected['dns_servers'])}, "
                        f"and resolve {expected['hostname_probe']}")
        return StageResult(STAGE, True, artifacts, summary)

    try:
        detail = _execute(ctx, io)
    except (ValueError, OSError) as exc:
        # evidence first: the failure is only diagnosable with the detail
        cleanup_errors = list(getattr(exc, "cleanup_errors", []))
        failure = dict(getattr(exc, "detail", {}) or {})
        failure.setdefault("present", True)
        failure.update({"error": str(exc),
                        "cleanup_errors": cleanup_errors})
        artifacts.append(io.write_json("vpc-e2e-execute.json", failure))
        return StageResult(STAGE, False, artifacts,
                           f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("vpc-e2e-execute.json", detail))
    if not detail.get("present"):
        return StageResult(STAGE, True, artifacts, _summary(detail))
    return StageResult(STAGE, True, artifacts, _summary(detail))
