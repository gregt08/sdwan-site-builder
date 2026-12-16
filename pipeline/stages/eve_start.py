"""Stage 2 — eve_start: scripted lab boot via the EVE web API.

Boots the lab ``eve_lab`` uploaded and waits until every target console
sits at a login prompt — the first half of the scripted EC-V activation
phase (issue #33 real-world follow-up; authoritative spec
``ecv-activation-spec.md`` §1.1, calls E1-E8).  No human ever clicks
"start" on a lab node again.

Provenance (live-verified read-only probes, 2026-12-07 — spec §0):

- ``POST https://{EVE_HOST}/api/auth/login`` body
  ``{"username","password","html5":"0"}`` answers HTTP 200
  ``{"code":200,"status":"success"}`` and sets the ``PHPSESSID``,
  ``unetlab_session``, ``unetlab_user`` cookies (probe 12).  One session
  per user: a run's login invalidates an interactive UI session
  (pitfalls #9), so the stage ALWAYS logs out in a ``finally`` and the
  operator uses the dedicated API identity.
- ``GET /api/labs/Lab/{SITE-NAME}.unl/nodes`` answers the node map DIRECTLY
  under ``data`` — ``{"data": {"1": {...}}}`` — keyed by node id, each
  entry carrying ``name, type, template, console, status`` (live-
  verified 2026-12-08; a ``data.nodes`` nesting is tolerated as a
  fallback).  Node ids are PER-FILE — ORO1 carries ecv01=1, ecv02=6
  (probe 15) — and are NEVER hardcoded here: EC nodes resolve by
  ``template == "silveredge"`` plus a name pattern, the vEX by
  ``template == "vjunosswitch"``.
- ``GET .../nodes/{id}/start`` is a MUTATING GET: issued at most once
  per down node, never retried, never prefetched (spec E4), staggered
  EC01 -> 15 s -> EC02 -> 30 s -> vEX (pitfalls #2: small boot groups).
- Console ports are per-start and change every boot
  (``ps -eo args | grep qemu_wrapper`` -> ``-C <port>``, probe 16) —
  re-read on every run, never cached: a stale port is
  ``Connection refused`` (pitfalls #3).
- The console-ready probe uses the in-repo IAC-aware telnet client
  (:mod:`pipeline.telnet_console`).  ``console_probe.py`` never sends
  ``IAC WILL ECHO / WILL SGA`` so its reads are unreliable (pitfalls
  #19) — it is deliberately NOT imported.  A registered EC-V console
  sits at ``<hostname> login:`` (probe 11); a FRESH EC-V's exact banner
  is unverified (spec §8.3), so the landmark matched is ``login:`` and
  the observed prompt line is recorded as evidence for the first live
  run to confirm.
- Endpoint nodes (Docker/VPC/Firefox) are deliberately NOT started here:
  they DHCP against the failover pair and belong to the ``console_plan``
  execute path (pitfalls #29, spec Q3).

Seams (the ``eve_lab.ssh_connect`` pattern — module-level, monkeypatched
by the test suite; the root conftest socket fence stays untouched and
no test ever opens a socket):

- :func:`api_call` — the EVE web-API transport.  Login cookies ride an
  in-memory jar that NEVER reaches a ledger record, artifact, summary,
  or log line; the execute detail carries cookie NAMES only.
- :func:`ssh_exec` — the read-only ``ps`` evidence commands plus the
  phantom-node ``unl_wrapper`` stop (see
  :func:`wrapper_stop_command`).
- :func:`open_console` — the telnet console probe.

TLS: the EVE host presents a self-signed certificate — an explicit,
documented, LAB-ONLY exception inside :func:`api_call` (verification is
never disabled anywhere else in this repo).

Dry run (zero calls, byte-identical across runs): writes
``out/eve-start-plan.json`` — the boot plan derived from the context
alone (roles, resolution rules, stagger, poll budgets).  Execute writes
the same plan plus ``out/eve-start-execute.json`` after the live work.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
import time
from typing import Any
from urllib.parse import quote

from ..ctx import BuildContext
from . import StageIO, StageResult

STAGE = "eve_start"

#: EVE web API env (execute block only — spec E1).  ``EVE_API_PASS`` is a
#: secret VALUE: it rides the login body in-process and never a record,
#: artifact, or log line.  The ssh ps-evidence transport reuses the
#: ``eve_lab`` vars (``EVE_HOST`` / ``EVE_SSH_USER`` / ``EVE_SSH_KEY``).
API_ENV_VARS: tuple[str, ...] = ("EVE_HOST", "EVE_API_USER", "EVE_API_PASS")

#: Stagger between mutating start calls (pitfalls #2, spec E4): the delay
#: applies immediately BEFORE that node's own start call, so an
#: already-running node skips its sleep along with its call.
START_DELAY_S: dict[str, float] = {"ec02": 15.0, "vex": 30.0}

#: start -> console port appears in qemu_wrapper ps (spec §3).
PORT_POLL_INTERVAL_S = 10.0
PORT_POLL_BUDGET_S = 180.0

#: Host-level ``unl_wrapper`` stop facts (live-proven ORO1 2026-12-11,
#: run ce0cfd999ebe): the WEB stop GET on a phantom node answers HTTP
#: 400 "Request not valid" (60027), while the wrapper stop through the
#: ssh seam resets api status 2->0 so the next start GET actually
#: spawns qemu.  ``-m`` is MANDATORY for stop (without it the wrapper
#: prints usage); ``-T`` names the EVE tenant that owns the lab on this
#: host.  The node id is NEVER hardcoded: ``-D`` carries the id resolved
#: from the node map.
WRAPPER_STOP_TENANT = 2
WRAPPER_STOP_MODE = 1

#: boot -> console reaches a login prompt, per node (spec §3).  A
#: silent console alone is never a "hung" verdict — the failure text
#: names the qemu-CPU spin check instead (pitfalls #25).
CONSOLE_POLL_INTERVAL_S = 15.0
#: Console-ready budget per node: cold-boot silveredge EC-Vs on a
#: loaded host take well over 12 minutes to reach the login prompt
#: (live evidence 2026-12-08: two EC-Vs booted under load-avg ~20 and
#: BOTH reached 'silverpeak-xxxxxx login:' after the old 720s budget
#: had expired — verified by direct console probe 3h later, both idle
#: at login prompts).  A warm re-run never waits: the login prompt is
#: already there and poll 1 succeeds.
CONSOLE_POLL_BUDGET_S = 1800.0

#: The console landmark (probe 11: "<hostname> login:").
LOGIN_PROMPT = "login:"

EC_TEMPLATE = "silveredge"
VEX_TEMPLATE = "vjunosswitch"

#: Name disambiguation per role, case-insensitive (lab node names carry
#: either the ecvNN or the EC0n spelling — ORO1: "orono-taylor-ecv01").
_NAME_RE: dict[str, re.Pattern[str]] = {
    "ec01": re.compile(r"ec[v]?01", re.IGNORECASE),
    "ec02": re.compile(r"ec[v]?02", re.IGNORECASE),
    "vex": re.compile(r"vex", re.IGNORECASE),
}

#: ``-C <port>`` on the qemu_wrapper command line (probe 16).
_PORT_RE = re.compile(r"-C\s+(\d+)")


def validate_node_id(node_id: Any) -> int:
    """Return a canonical positive-integer EVE node id.

    Node ids come from the lab node map and are interpolated into EVE API
    paths and host SSH wrapper commands. Reject bools, floats, signs,
    whitespace, leading zeros, and shell metacharacters before either sink.
    """
    if isinstance(node_id, bool):
        raise ValueError(f"invalid EVE node id: {node_id!r}")
    if isinstance(node_id, int):
        value = node_id
    elif isinstance(node_id, str) and re.fullmatch(r"[1-9][0-9]*", node_id):
        value = int(node_id)
    else:
        raise ValueError(f"invalid EVE node id: {node_id!r}")
    if value <= 0:
        raise ValueError(f"invalid EVE node id: {node_id!r}")
    return value


def wrapper_stop_command(lab_path: str, node_id: Any) -> str:
    """The host-level ``unl_wrapper`` stop for a phantom node.

    Live-proven recovery for the 2026-12-11 ORO1 incident (run
    ce0cfd999ebe): a node whose api status reads 2 with no qemu process
    cannot be fixed through the web API — the start GET answers 200
    "Node started (80049)" with zero effect and the stop GET answers
    400 "Request not valid" (60027).  This wrapper stop resets the api
    status 2->0 so the normal start GET spawns qemu.

    ``-m`` is mandatory for stop (without it the wrapper prints usage);
    ``-T`` is the EVE tenant owning the lab on this host; the lab path
    comes from :data:`eve_lab.LABS_DIR` and ``node_id`` from the node
    map — node ids are NEVER hardcoded.

    The path is FULL (live 2026-12-12, run f38671ba): a bare
    ``unl_wrapper`` over the non-interactive ssh seam exits 127
    ``command not found`` — that PATH lacks ``/opt/unetlab/wrappers`` —
    while the same command with the canonical wrapper path exits 0 on
    all three ORO1 nodes.
    """
    validated_node_id = validate_node_id(node_id)
    return (f"/opt/unetlab/wrappers/unl_wrapper -a stop -T {WRAPPER_STOP_TENANT} "
            f"-F {shlex.quote(str(lab_path))} -D {validated_node_id} "
            f"-m {WRAPPER_STOP_MODE}")


# ------------------------------------------------------------- plan (pure)
def _boot_plan(ctx: BuildContext, roles: list[str]) -> dict[str, Any]:
    """The dry-run boot plan — derived from the context alone, zero
    network, deterministic bytes."""
    return {
        "site": ctx.code,
        "lab": ctx.lab_filename,
        "roles": list(roles),
        "node_resolution": {
            role: {"template": VEX_TEMPLATE if role == "vex" else EC_TEMPLATE,
                   "name_pattern": _NAME_RE[role].pattern}
            for role in ("ec01", "ec02", "vex")
        },
        "node_ids": (
            "resolved at execute time from GET /api/labs/Lab/"
            f"{quote(ctx.lab_filename, safe='')}/nodes — never hardcoded (ids are per-file)"
        ),
        "start_stagger_s": dict(START_DELAY_S),
        "port_discovery": {
            "interval_s": PORT_POLL_INTERVAL_S,
            "budget_s": PORT_POLL_BUDGET_S,
            "via": "ps -eo args | grep qemu_wrapper -> -C <port> (re-read every run)",
        },
        "console_ready": {
            "interval_s": CONSOLE_POLL_INTERVAL_S,
            "budget_s_per_node": CONSOLE_POLL_BUDGET_S,
            "wait_for": LOGIN_PROMPT,
            "client": "pipeline.telnet_console (IAC WILL ECHO / WILL SGA)",
        },
        "env_required": list(API_ENV_VARS) + ["EVE_SSH_USER", "EVE_SSH_KEY"],
        "endpoints_not_started": (
            "Docker/VPC/Firefox stay down here (pitfalls #29) — the "
            "console_plan execute path owns them"
        ),
    }


def _resolve_targets(node_map: dict[str, Any],
                     roles: list[str], site_name: str = "") -> dict[str, dict[str, Any]]:
    """Map each role to its node entry — by TEMPLATE + name, never ids.

    Raises a legible :class:`ValueError` when a role is missing or
    ambiguous: guessing here would boot the wrong node.
    """
    entries = list(node_map.values())
    targets: dict[str, dict[str, Any]] = {}
    for role in roles:
        template = VEX_TEMPLATE if role == "vex" else EC_TEMPLATE
        candidates = [node for node in entries
                      if str(node.get("template") or "").lower() == template]
        if not candidates:
            seen = ", ".join(
                f"{node.get('name')}/{node.get('template')}"
                for node in entries) or "empty node map"
            raise ValueError(
                f"no {template!r} node in the lab map for role {role!r} "
                f"(nodes seen: {seen})"
            )
        if role == "ec01" and len(candidates) == 1:
            # A standalone lab carries a single EC — no ambiguity possible.
            targets[role] = candidates[0]
            continue
        prefix = site_name.casefold() + "-" if site_name else ""
        matches = []
        for node in candidates:
            name = str(node.get("name") or "")
            if prefix and name.casefold().startswith(prefix):
                name = name[len(prefix):]
            if _NAME_RE[role].search(name):
                matches.append(node)
        if len(matches) != 1:
            names = ", ".join(str(node.get("name")) for node in candidates)
            raise ValueError(
                f"cannot resolve role {role!r}: expected exactly one "
                f"name match for {_NAME_RE[role].pattern!r}, saw "
                f"[{names}] — refusing to guess which node to boot"
            )
        targets[role] = matches[0]
    return targets


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Plan the lab boot; execute it against the live EVE host."""
    roles = [*ctx.appliances, "vex"]
    plan_artifact = io.write_json("eve-start-plan.json", _boot_plan(ctx, roles))
    artifacts = [plan_artifact]
    base = (f"lab boot plan for {ctx.lab_filename}: {', '.join(roles)} "
            "(node ids resolve from the EVE node map at execute time)")

    if io.dry_run:
        # Byte-identical dry-run output: the live web-API/ssh/telnet
        # wiring lives only in the execute block below.
        return StageResult(STAGE, True, artifacts, base)

    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io, roles)
    except (HttpCallError, ValueError) as exc:
        # Every interaction up to the failure is already recorded in
        # io.calls; the mapped error text rides the summary, the dry-run
        # artifacts stay on disk; a cleanup failure adds sanitized execute
        # evidence so it is never silently lost.
        failure_detail = getattr(exc, "stage_detail", None)
        if isinstance(failure_detail, dict):
            artifacts.append(io.write_json("eve-start-execute.json",
                                           failure_detail))
        return StageResult(STAGE, False, artifacts, f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("eve-start-execute.json", detail))
    return StageResult(STAGE, True, artifacts, _execute_summary(base, detail))


# --------------------------------------------------------- execute seams
def api_call(method: str, path: str, body: dict[str, Any] | None = None, *,
             host: str | None = None,
             cookies: dict[str, str] | None = None,
             ) -> tuple[int, Any, tuple[str, ...], dict[str, str]]:
    """One EVE web-API call over HTTPS — the live seam (tests monkeypatch).

    Returns ``(http_status, parsed_body, set_cookie_names, cookie_jar)``.
    The jar is merged from the Set-Cookie headers and stays IN MEMORY —
    callers may record cookie NAMES only, never values.  Non-2xx answers
    raise the shared typed errors (AuthError/ServerError/…).

    TLS: the EVE host presents a SELF-SIGNED certificate.  Verification
    is disabled HERE and ONLY here — an explicit, documented, lab-only
    exception (spec §2.6); every other HTTPS client in this repo
    verifies.
    """
    import ssl
    import urllib.error
    import urllib.request

    from ..http import TransportError, _map_http_error, scrub

    if not host:
        raise ValueError("api_call needs the EVE host (env EVE_HOST)")
    url = f"https://{host}{path}"
    headers: dict[str, str] = {}
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if cookies:
        headers["Cookie"] = "; ".join(
            f"{name}={value}" for name, value in cookies.items())
    request = urllib.request.Request(  # noqa: S310 - host comes from env config
        url, data=data, headers=headers, method=method.upper())
    context = ssl._create_unverified_context()  # noqa: SLA001 - lab-only, see docstring
    try:
        with urllib.request.urlopen(request, timeout=30.0,
                                    context=context) as response:
            status = response.status
            payload = response.read()
            names, new_cookies = _parse_set_cookies(response.headers)
    except urllib.error.HTTPError as exc:  # FIRST: subclasses URLError
        snippet = ""
        try:
            raw_error = (exc.read(300) or b"").decode(
                "utf-8", errors="replace")
            try:
                error_body: Any = json.loads(raw_error)
            except ValueError:
                error_body = raw_error
            snippet = _sanitized_auth_body(error_body)
        except Exception:  # body already consumed / unreadable
            pass
        if (method.upper() == "POST" and path == "/api/auth/login"
                and exc.code == 402
                and "insufficient license" in snippet.lower()):
            # [Greg 2026-12-14] EVE reports a FULL ADMIN-SLOT POOL as
            # "Insufficient Licenses": it allows two concurrent
            # administrators, and an open EVE-UI tab holds one.  Calling
            # that a licence problem sends whoever reads the build log
            # after node counts and licence keys instead of at the actual
            # cause, so say what it is.
            raise ValueError(
                "EVE-NG refused the login with \"Insufficient Licenses\", "
                "which means the EVE two-ADMINISTRATOR pool is full "
                "(an open EVE UI session holds a slot). "
                "Sign out of one EVE UI login, then resume the build from "
                "its checkpoint because earlier writes may already exist."
            ) from exc
        raise _map_http_error(exc.code, method.upper(), url, snippet) from exc
    except urllib.error.URLError as exc:
        raise TransportError(method.upper(), url, str(exc.reason)) from exc
    jar = dict(cookies or {})
    jar.update(new_cookies)
    parsed: Any = None
    if payload:
        text = payload.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = text
    return status, parsed, names, jar


def _parse_set_cookies(headers: Any) -> tuple[tuple[str, ...], dict[str, str]]:
    """Names + values from the Set-Cookie headers (values stay in memory)."""
    jar: dict[str, str] = {}
    for raw in headers.get_all("Set-Cookie") or []:
        first = raw.split(";", 1)[0]
        name, separator, value = first.partition("=")
        if separator and name.strip():
            jar[name.strip()] = value.strip()
    return tuple(jar), jar


def _sanitized_auth_body(body: Any) -> str:
    """Render an auth response without credentials, cookies, or tokens."""
    from ..http import scrub

    sensitive = ("cookie", "token", "password", "passwd", "credential",
                 "secret", "session")

    def clean(value: Any) -> Any:
        if isinstance(value, dict):
            return {str(key): ("***" if any(part in str(key).lower()
                                           for part in sensitive)
                               else clean(item))
                    for key, item in value.items()}
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, tuple):
            return tuple(clean(item) for item in value)
        return value

    try:
        rendered = json.dumps(clean(body), sort_keys=True)
    except (TypeError, ValueError):
        rendered = str(clean(body))
    rendered = re.sub(
        r"(?i)\b(cookie|session(?:id)?)(\s*[:=]\s*)([^\s,;\"'<>]{1,})",
        r"\1\2***", rendered)
    return scrub(rendered)[:300]


def validate_login_response(status: int, body: Any,
                            cookie_names: tuple[str, ...],
                            jar: dict[str, str], *, host: str) -> None:
    """Require EVE's success payload and an actually issued session cookie."""
    from ..http import AuthError

    success = (isinstance(body, dict) and body.get("code") == 200
               and body.get("status") == "success")
    issued_session = bool(cookie_names) and bool(jar)
    if success and issued_session:
        return
    reasons = []
    if not success:
        reasons.append("response body did not confirm success")
    if not issued_session:
        reasons.append(
            "set no session cookies (no session cookie was issued; expected "
            "PHPSESSID / unetlab_session / unetlab_user)")
    raise AuthError(
        status, "POST", f"https://{host}/api/auth/login",
        f"EVE login authentication failed ({'; '.join(reasons)}); "
        f"sanitized body: {_sanitized_auth_body(body)}")


def ssh_exec(command: str, *, timeout: float = 90.0) -> tuple[int, str, str]:
    """One ssh command on the EVE host — the live seam (tests monkeypatch).

    Opens a fresh key-authenticated session per call (a handful of
    read-only ``ps`` probes — lab-scale, never retried) and reuses the
    ``eve_lab`` transport env + :func:`eve_lab.ssh_connect`, so exactly
    one ssh implementation exists in the repo.  The key VALUE is read
    only by paramiko at connect and never reaches a record or log line.
    """
    from . import eve_lab

    host, user, key_path = eve_lab._ssh_env()
    client = eve_lab.ssh_connect(host, user, key_path)
    try:
        return client.exec(command, timeout=timeout)
    finally:
        client.close()


def open_console(host: str, port: int, *, connect_timeout: float = 10.0):
    """Open the node's telnet console — the live seam (tests monkeypatch).

    Default implementation is the IAC-aware in-repo client
    (:class:`pipeline.telnet_console.TelnetConsole`) — see the module
    docstring for why ``console_probe.py`` is never used.
    """
    from ..telnet_console import TelnetConsole

    return TelnetConsole(host, int(port), connect_timeout=connect_timeout)


def _api_env(env: dict[str, str] | None = None) -> tuple[str, str, str]:
    """EVE web-API transport config from env — execute block only.

    Raises the shared :class:`~pipeline.http.ConfigMissingError` naming
    every missing var BEFORE any connection is attempted (spec E1).
    """
    from ..http import ConfigMissingError

    source = os.environ if env is None else env
    missing = [name for name in API_ENV_VARS
               if not source.get(name, "").strip()]
    if missing:
        raise ConfigMissingError("eve_api", missing)
    return tuple(source[name].strip() for name in API_ENV_VARS)  # type: ignore[return-value]


def live_lab_node_map(ctx: BuildContext) -> dict[str, Any]:
    """Fetch the current lab node map and release the EVE API session."""
    import logging
    import sys

    host, user, password = _api_env()
    jar: dict[str, str] = {}
    try:
        status, body, names, jar = api_call(
            "POST", "/api/auth/login",
            {"username": user, "password": password, "html5": "0"},
            host=host)
        if not 200 <= status < 300:
            raise ValueError(f"EVE login answered HTTP {status}")
        validate_login_response(status, body, names, jar, host=host)
        status, body, _, _ = api_call(
            "GET", f"/api/labs/Lab/{ctx.code}.unl/nodes",
            host=host, cookies=jar)
        if (not 200 <= status < 300 or not isinstance(body, dict)
                or body.get("code", 200) != 200
                or body.get("status", "success") != "success"):
            raise ValueError(f"EVE node map answered HTTP {status} or invalid body")
        data = body.get("data")
        if isinstance(data, dict) and "nodes" in data:
            data = data["nodes"]
        if (not isinstance(data, dict) or not data
                or not all(isinstance(node, dict) for node in data.values())):
            raise ValueError("EVE node map is empty or invalid")
        return data
    finally:
        if jar:
            active_error = sys.exc_info()[1]
            try:
                status, _, _, _ = api_call(
                    "GET", "/api/auth/logout", host=host, cookies=jar)
                if not 200 <= status < 300:
                    raise ValueError(f"EVE logout answered HTTP {status}")
            except Exception as exc:
                error = _sanitized_auth_body(str(exc))
                if active_error is not None:
                    logging.getLogger(__name__).warning("EVE logout failed: %s", error)
                else:
                    raise ValueError(f"EVE logout failed: {error}") from exc


# -------------------------------------------------------------- execute
def _execute(ctx: BuildContext, io: StageIO,
             roles: list[str]) -> dict[str, Any]:
    """Live lab boot (spec §1.1, E1-E8), ledger-recorded throughout.

    Call order: env gate (API + ssh vars, before any connection — a
    spent login would invalidate the interactive UI session, pitfalls
    #9) -> login -> node map -> ONE tolerant full-ps read, then a
    PER-NODE liveness verdict -> phantom reset (host wrapper stop) when
    api status says 2 but the node carries no process line -> staggered
    start GETs (only for nodes without their own process line; a
    mutating GET is never retried) -> per-node console-port discovery
    (re-read every run, grep no-match tolerated inside the budget) ->
    telnet console-ready probe -> logout in a ``finally``.

    Raises :class:`~pipeline.http.ConfigMissingError` (missing env),
    the shared typed HTTP errors, or :class:`ValueError` (legible
    refusal / failure diagnostics).  Cookie VALUES live in the local
    ``jar`` only — the returned detail carries their NAMES.
    """
    from ..http import CallLedger, HttpCallError, scrub
    from . import eve_lab

    host, user, password = _api_env()
    # The ps-evidence transport env too, BEFORE the login (see above).
    eve_lab._ssh_env()

    ledger = CallLedger()

    def _adopt(before: int) -> None:
        io.calls.extend(ledger.records[before:])

    def _api(method: str, path: str, body: dict[str, Any] | None = None, *,
             cookies: dict[str, str] | None = None
             ) -> tuple[Any, tuple[str, ...], dict[str, str]]:
        """One ledger-recorded web-API call; the body NEVER rides a record
        (the login body carries the password) — only method + path do."""
        before = len(ledger.records)
        seq = ledger.begin(STAGE, "eve", method.upper(), path)
        _adopt(before)
        try:
            status, response, names, jar = api_call(
                method, path, body, host=host, cookies=cookies)
        except HttpCallError as exc:
            ledger.finish(seq, status="failed", ok=False, error=str(exc))
            raise
        except Exception as exc:
            ledger.finish(seq, status="api-error", ok=False,
                          error=scrub(exc))
            raise ValueError(
                f"EVE web API {method.upper()} {path} failed: "
                f"{scrub(exc)}") from exc
        ok = 200 <= status < 300
        ledger.finish(seq, status=str(status), ok=ok,
                      error=None if ok else f"unexpected HTTP {status}")
        if not ok:
            raise ValueError(
                f"EVE web API {method.upper()} {path} answered HTTP "
                f"{status} — refusing to continue on an unconfirmed write")
        return response, names, jar

    def _ssh(command: str, *, timeout: float = 90.0) -> str:
        """One ledger-recorded ssh probe; a nonzero exit refuses loudly."""
        before = len(ledger.records)
        seq = ledger.begin(STAGE, "eve", "ssh-exec", command)
        _adopt(before)
        try:
            status, out, err = ssh_exec(command, timeout=timeout)
        except Exception as exc:
            ledger.finish(seq, status="ssh-error", ok=False, error=scrub(exc))
            raise ValueError(
                f"ssh exec on the EVE host failed: {scrub(exc)}") from exc
        ok = status == 0
        ledger.finish(seq, status=f"exit {status}", ok=ok,
                      error=None if ok else scrub(err or out)[:300])
        if not ok:
            raise ValueError(
                f"ssh command failed (exit {status}) on the EVE host: "
                f"{command} :: {scrub((err or out)[:300])}")
        return out

    def _discover_port(name: str) -> tuple[int, int]:
        """E6 — the node's per-start console port, re-read from ps.

        ``|| true`` keeps a not-yet-appeared grep at exit 0 with empty
        output so the BUDGET loop actually polls (2026-12-11 ORO1: the
        bare grep's exit 1 reached _ssh, which refuses on any nonzero
        exit, and killed the run on the first no-match reading — the
        poll budget was unreachable dead code).
        """
        command = (f"ps -eo args | grep qemu_wrapper "
                   f"| grep -F -- {shlex.quote(str(name))} | grep -v grep "
                   f"|| true")
        attempts = 0
        deadline = time.monotonic() + PORT_POLL_BUDGET_S
        while True:
            attempts += 1
            match = _PORT_RE.search(_ssh(command))
            if match:
                return int(match.group(1)), attempts
            if time.monotonic() >= deadline:
                break
            time.sleep(PORT_POLL_INTERVAL_S)
        raise ValueError(
            f"console port for node {name!r} never appeared in "
            f"qemu_wrapper ps within {PORT_POLL_BUDGET_S:.0f}s — the "
            "start likely failed; check GET /api/labs/Lab/"
            f"{quote(ctx.lab_filename, safe='')}/nodes and the qemu exit status on the EVE "
            "host (spec §3 diagnostics)"
        )

    def _probe_console(port: int, name: str) -> tuple[bool, str | None, int]:
        """E7 — telnet the console until it sits at ANY ready prompt.

        [2026-12-08 live calibration] "Ready" is a login prompt OR any
        authenticated shell prompt (operator ``> ``, privileged
        ``# ``, configure ``(config)#``): a console left logged in by
        an earlier run's session is MORE ready than a fresh getty, and
        demanding a login prompt there burned the whole 1800s budget
        while the box sat at its prompt the entire time.  ecv_register
        adopts an authenticated console; this probe must not reject
        one.

        One ledger record per NODE (not per attempt): ok when any
        landmark appears, failed with the last probe error when the
        per-node budget expires.
        """
        #: Any prompt that proves the console is past boot and alive.
        ready_prompts = [LOGIN_PROMPT, "> ", " #", "(config)#"]
        attempts = 0
        last = "never connected"
        deadline = time.monotonic() + CONSOLE_POLL_BUDGET_S
        before = len(ledger.records)
        seq = ledger.begin(STAGE, "eve", "telnet", f"{host}:{port}")
        _adopt(before)
        while True:
            attempts += 1
            session = None
            try:
                session = open_console(host, port)
                # [2026-12-08 live evidence] an idle getty prints its
                # prompt ONCE: a probe attaching AFTER the prompt was
                # printed sees silence forever unless it nudges the
                # console to reprint.  A bare newline is harmless on a
                # mid-boot console and makes an already-ready prompt
                # observable on poll 1 (the 05:15 ORO1 run burned its
                # whole budget probing consoles that were sitting at
                # prompts the whole time).
                session.send_line("")
                line = session.read_until_any(
                    ready_prompts,
                    timeout=CONSOLE_POLL_INTERVAL_S)
            except Exception as exc:
                # refused (still booting), reset, or a read timeout —
                # all retry until the budget expires
                last = scrub(exc)
            else:
                kind = ("login prompt" if LOGIN_PROMPT in line
                        else "authenticated prompt")
                ledger.finish(seq, status=kind, ok=True)
                return True, line.strip()[:120], attempts
            finally:
                if session is not None:
                    try:
                        session.close()
                    except Exception:  # pragma: no cover - best-effort
                        pass
            if time.monotonic() >= deadline:
                break
            time.sleep(CONSOLE_POLL_INTERVAL_S)
        ledger.finish(seq, status="console-timeout", ok=False, error=last)
        raise ValueError(
            f"console for node {name!r} (port {port}) never reached a "
            f"login prompt within {CONSOLE_POLL_BUDGET_S:.0f}s — silence "
            "alone is NOT a 'hung' verdict: check qemu CPU on the EVE "
            "host (150-180% = spin, pitfalls #25; one stop->start is the "
            f"documented recovery). last probe: {last}"
        )

    jar: dict[str, str] = {}
    detail: dict[str, Any] = {"cleanup_errors": []}
    logout: dict[str, Any] = {
        "ok": False, "skip_reason": "login never succeeded — no session to release",
    }
    try:
        # E2 — login (the password rides the body in-process ONLY; the
        # ledger records method + path, never the body).
        body, names, jar = _api("POST", "/api/auth/login",
                                {"username": user, "password": password,
                                 "html5": "0"})
        validate_login_response(200, body, names, jar, host=host)
        cookie_names = tuple(names)
        logout = {"ok": False, "skip_reason": "not reached"}

        # E3 — node map (NEVER hardcoded ids; resolution by template).
        # The session jar is kept from the login — a response that sets
        # no cookies must never drop the session.
        map_body, _, _ = _api(
            "GET", f"/api/labs/Lab/{quote(ctx.lab_filename, safe='')}/nodes", cookies=jar)
        # Live-verified shape (2026-12-08 live run post-mortem, EVE
        # 7.4.0-2-PRO): the node map rides DIRECTLY under ``data`` —
        # ``{"data": {"1": {...}, "6": {...}}}`` — NOT under
        # ``data.nodes`` (the research probe's loose wording made the
        # spec say ``data.nodes`` and the first live run read an empty
        # map).  The ``data.nodes`` spelling stays as a tolerated
        # fallback so an edition that nests it still works.
        data = map_body.get("data") if isinstance(map_body, dict) else None
        node_map = None
        if isinstance(data, dict):
            nested = data.get("nodes")
            node_map = nested if isinstance(nested, dict) and nested else data
        if not isinstance(node_map, dict) or not node_map:
            raise ValueError(
                f"the EVE node map for {ctx.lab_filename} came back empty — "
                "is the lab uploaded? (run eve_lab first; probed "
                f"/api/labs/Lab/{quote(ctx.lab_filename, safe='')}/nodes)"
            )
        targets = _resolve_targets(node_map, roles, ctx.name)
        # Validate every resolved target BEFORE any process read or
        # write-capable operation: a malformed later id must fail closed
        # before an earlier node is wrapper-stopped or started.
        node_ids = {role: validate_node_id(targets[role].get("id"))
                    for role in roles}

        # E5 — per-node running evidence (2026-12-11 ORO1 incident, run
        # ce0cfd999ebe): ONE tolerant full-ps read — ``|| true`` keeps a
        # no-match at exit 0 (grep's exit 1 used to reach _ssh, which
        # refuses on ANY nonzero exit, and killed the run) while a REAL
        # ssh failure still propagates nonzero and _ssh still refuses
        # loudly.  Liveness is then decided PER NODE from the node's own
        # NAME in that text: the old site-wide stem count let two live
        # EC-Vs mask a dead vEX whose api status read 2 (phantom).
        # Process evidence is ground truth; api_status stays recorded
        # evidence only (api_status_before).
        ps_text = _ssh("ps -eo args | grep qemu_wrapper | grep -v grep || true")
        ps_lower = ps_text.lower()
        code_l, name_l = ctx.code.lower(), ctx.name.lower()
        stem_lines = sum(
            1 for line in ps_text.splitlines()
            if (code_l and code_l in line.lower())
            or (name_l and name_l in line.lower()))

        nodes: list[dict[str, Any]] = []
        started: list[str] = []
        already_running: list[str] = []
        phantom_resets: list[str] = []
        for role in roles:
            node = targets[role]
            node_id = node_ids[role]
            api_status = int(node.get("status") or 0)
            node_name = str(node.get("name") or "")
            entry: dict[str, Any] = {
                "role": role,
                "node_id": node_id,
                "name": node.get("name"),
                "template": node.get("template"),
                "api_status_before": api_status,
            }
            # E4 — PER-NODE liveness (never a site-wide count): the
            # mutating start GET is skipped ONLY when THIS node's own
            # full name carries a qemu_wrapper line (case-insensitive
            # substring membership — a foreign bare 'vEX' line never
            # satisfies 'Orono-Taylor-vEX').  Never retried, never
            # prefetched, staggered per role.
            if node_name and node_name.lower() in ps_lower:
                entry["already_running"] = True
                already_running.append(role)
            else:
                # Phantom recovery: api status 2 with no process line.
                # The web start GET is a silent no-op there (live ORO1
                # 2026-12-11: HTTP 200 "Node started (80049)" with zero
                # effect) and the web stop GET answers 400/60027, so the
                # ONE deterministic path is the host wrapper stop over
                # ssh (-m mandatory), after which api status resets
                # 2->0 and the start GET below actually spawns qemu.
                if api_status == 2:
                    _ssh(wrapper_stop_command(
                        f"{eve_lab.LABS_DIR}/{ctx.lab_filename}", node_id))
                    entry["phantom_reset"] = True
                    phantom_resets.append(role)
                delay = START_DELAY_S.get(role, 0.0)
                if delay:
                    time.sleep(delay)
                    entry["start_delay_s"] = delay
                _api("GET",
                     f"/api/labs/Lab/{quote(ctx.lab_filename, safe='')}/nodes/{node_id}/start",
                     cookies=jar)
                entry["already_running"] = False
                started.append(role)
            nodes.append(entry)

        # E6 + E7 — per-node console port (re-read every run) and the
        # console-ready probe.  Already-running nodes get the SAME
        # checks: an idempotent re-run still proves every console is
        # reachable before the registration stage touches them.
        for entry in nodes:
            entry["console_port"], entry["port_poll_attempts"] = \
                _discover_port(entry["name"])
            ready, evidence, attempts = _probe_console(
                entry["console_port"], entry["name"])
            entry["console_ready"] = ready
            entry["console_evidence"] = evidence
            entry["console_poll_attempts"] = attempts

        detail = {
            "code": ctx.code,
            "lab": ctx.lab_filename,
            "login": {"ok": True, "cookie_names": list(cookie_names)},
            "running_check": {"live_process_lines": stem_lines},
            "nodes": nodes,
            "started": started,
            "already_running": already_running,
            "phantom_resets": phantom_resets,
        }
    finally:
        # E8 — ALWAYS release the session (one session per user: an
        # abandoned login would invalidate the interactive UI session,
        # pitfalls #9).  A failed logout never masks the original error.
        if jar:
            try:
                _api("GET", "/api/auth/logout", cookies=jar)
                logout = {"ok": True}
            except Exception as exc:  # noqa: BLE001 - best-effort release
                error = _sanitized_auth_body(str(exc))
                logout = {"ok": False, "error": error}
                detail.setdefault("cleanup_errors", []).append(error)
        detail["logout"] = logout
        active_error = sys.exc_info()[1]
        if active_error is not None and detail.get("cleanup_errors"):
            failure_detail = dict(detail)
            failure_detail["error"] = _sanitized_auth_body(str(active_error))
            setattr(active_error, "stage_detail", failure_detail)
    return detail


def _execute_summary(base: str, detail: dict[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    parts = [base]
    if detail["started"]:
        parts.append(f"started {', '.join(detail['started'])} "
                     "(staggered mutating start GETs)")
    if detail["already_running"]:
        parts.append(f"already running, start skipped: "
                     f"{', '.join(detail['already_running'])}")
    if detail.get("phantom_resets"):
        parts.append(f"phantom status 2 reset via wrapper stop before "
                     f"start: {', '.join(detail['phantom_resets'])}")
    ports = ", ".join(
        f"{node['name']}:{node['console_port']}" for node in detail["nodes"])
    parts.append(f"every console ready at a login prompt [{ports}]")
    return "; ".join(parts)
