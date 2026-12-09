"""HttpShim 2.0 — execute-mode HTTP for the pipeline (issue #33, chunk 1).

Provider-addressed, ledger-recorded HTTP client used by ``--execute`` stage
wiring (chunks 2-10).  This module is **execute-only by construction**: the
dry-run path never imports it into play, so a dry run cannot touch the
environment.  The existing dry-run shim (``pipeline.stages.HttpShim``) keeps
raising :class:`~pipeline.stages.NetworkDisabled` and is untouched.

Secrets policy (hard rule, same as ``app.builds``):

* Provider tokens come from env (``ORCH_API_KEY``, ``MIST_TOKEN``, ``EVE_*``)
  and their VALUES are never stored in a ledger record, an error string, or a
  log line.  Error body snippets are scrubbed with the same rules as
  ``app.builds.scrub`` — the two regexes and the SECRET_ENV list are mirrored
  here on purpose: ``app.builds`` imports ``pipeline``, so importing it back
  would create a cycle.  Keep the shapes in sync when either side changes.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

#: Mirror of ``app.builds.SECRET_ENV`` (see module docstring for why it is
#: copied rather than imported).  Values >= 4 chars are blanked from any text
#: that can reach a ledger record or an error string.
SECRET_ENV: tuple[str, ...] = (
    "ORCH_HOST", "ORCH_API_KEY", "MIST_TOKEN", "MIST_ORG_ID",
    "UNIFI_HOST", "UNIFI_API_KEY", "EVE_HOST", "EVE_USER", "EVE_PASS",
    "EVE_API_USER", "EVE_API_PASS", "EVE_SSH_USER",
    "CLOUD_PORTAL_ACCOUNT_KEY",
)

#: ``Bearer <jwt-ish>`` — must run BEFORE the assign rule, which would
#: otherwise stop at the space after "Bearer" and leave the token.
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{4,}")
#: ``key: value`` / ``key=value`` shapes that may carry a credential.
_TOKEN_ASSIGN_RE = re.compile(
    r"(?i)\b(authorization|api[_-]?key|apikey|token|secret|password|passwd)"
    r"(\s*[:=]\s*)([^\s,;\"'<>]{4,})"
)

#: A params KEY that is itself credential-shaped — its VALUE is masked
#: outright (scrub on a bare value cannot catch an arbitrary secret).
_TOKEN_KEY_RE = re.compile(
    r"(?i)^(authorization|api[_-]?key|apikey|token|secret|password|passwd)$"
)

#: Mist API base (constant — the org id rides along in the provider).
MIST_BASE = "https://api.mistsys.com/api/v1"

#: Error body snippets are capped before scrubbing so a giant HTML error page
#: can never bloat the ledger.
_SNIPPET_MAX = 300


def scrub(text: Any) -> str:
    """Blank env secret values and token-shaped fragments; never raises.

    Same rules as :func:`app.builds.scrub` minus the server-path part (which is
    app-level): configured env values, ``Bearer <token>`` and
    ``token: value`` / ``token=value`` assigns all collapse to placeholders.
    """
    out = "" if text is None else str(text)
    for key in SECRET_ENV:
        value = os.environ.get(key, "")
        # >= 4 chars: a shorter value would match inside innocent words.
        if len(value) >= 4:
            out = out.replace(value, f"<{key}>")
    out = _BEARER_RE.sub("Bearer ***", out)
    out = _TOKEN_ASSIGN_RE.sub(r"\1\2***", out)
    return out


def _scrub_params(params: Mapping[str, Any] | None) -> dict[str, str]:
    """Token-shaped keys mask to ``***``; every other value is scrubbed.

    ``scrub`` only blanks env values and token-shaped *text* — a bare
    secret string riding as an ordinary param value would pass through,
    so a key that names a credential masks its value outright.
    """
    out: dict[str, str] = {}
    for key, value in dict(params or {}).items():
        k = str(key)
        out[k] = "***" if _TOKEN_KEY_RE.match(k) else scrub(value)
    return out


# --------------------------------------------------------------- exceptions
class HttpCallError(RuntimeError):
    """Base for every typed HTTP failure (legacy ``except RuntimeError``
    paths keep working)."""


class ConfigMissingError(HttpCallError):
    """Named, stage-legible ``config-missing`` error for absent execute env."""

    kind = "config-missing"

    def __init__(self, provider: str, missing: tuple[str, ...] | list[str]) -> None:
        self.provider = provider
        self.missing = tuple(missing)
        names = ", ".join(self.missing)
        super().__init__(
            f"config-missing: provider {provider!r} needs {names} set in the "
            f"environment before execute mode can run"
        )


class HttpError(HttpCallError):
    """A dispatched call came back with a 4xx/5xx status."""

    def __init__(self, status: int, method: str, url: str, snippet: str = "") -> None:
        self.status = status
        self.method = method
        # base carries ORCH_HOST; the query may carry token params.
        self.url = scrub(url)
        self.snippet = snippet
        super().__init__(f"{method} {self.url} -> HTTP {status}: {snippet}")


class AuthError(HttpError):
    """401/403 — the provider rejected our credentials."""


class NotFound(HttpError):
    """404 — the route/resource does not exist."""


class Conflict(HttpError):
    """409 — the resource is in a conflicting state."""


class ServerError(HttpError):
    """5xx — the provider failed server-side."""


class TransportError(HttpCallError):
    """No HTTP response at all: DNS/refused/timeout."""

    def __init__(self, method: str, url: str, reason: str) -> None:
        self.method = method
        self.url = scrub(url)
        self.reason = reason
        super().__init__(f"{method} {self.url} -> transport error: {reason}")


def _map_http_error(status: int, method: str, url: str, snippet: str) -> HttpError:
    """Map a status code to its typed error (401/403→Auth, 404→NotFound,
    409→Conflict, 5xx→Server, anything else plain HttpError)."""
    cls: type[HttpError]
    if status in (401, 403):
        cls = AuthError
    elif status == 404:
        cls = NotFound
    elif status == 409:
        cls = Conflict
    elif status >= 500:
        cls = ServerError
    else:
        cls = HttpError
    return cls(status, method, url, snippet)


# ----------------------------------------------------------------- providers
@dataclass(frozen=True)
class Provider:
    """One API provider: base URL + auth headers, addressable by name."""

    name: str
    base: str | None
    #: Header VALUES are credentials — repr=False keeps them out of any
    #: log line, assert diff, or f-string that prints a Provider.
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    #: Org id rides in request paths (env-secret-shaped) — same rule.
    org_id: str | None = field(default=None, repr=False)
    #: ``ssh`` providers (eve, chunk 9) refuse HTTP dispatch.
    transport: str = "http"


def build_providers(env: Mapping[str, str] | None = None) -> dict[str, Provider]:
    """Build the provider registry from env; execute mode only.

    ``orch`` and ``mist`` are required and raise :class:`ConfigMissingError`
    naming every missing var.  ``eve`` is a chunk-9 placeholder: it appears
    (SSH transport, no HTTP base) only when all three ``EVE_*`` vars are set,
    and its absence never fails an orch/mist build.
    """
    env = os.environ if env is None else env

    orch_host = env.get("ORCH_HOST", "").strip()
    orch_key = env.get("ORCH_API_KEY", "").strip()
    if not orch_host or not orch_key:
        raise ConfigMissingError(
            "orch",
            [name for name, value in (("ORCH_HOST", orch_host),
                                       ("ORCH_API_KEY", orch_key)) if not value],
        )

    mist_token = env.get("MIST_TOKEN", "").strip()
    mist_org = env.get("MIST_ORG_ID", "").strip()
    if not mist_token or not mist_org:
        raise ConfigMissingError(
            "mist",
            [name for name, value in (("MIST_TOKEN", mist_token),
                                       ("MIST_ORG_ID", mist_org)) if not value],
        )

    providers: dict[str, Provider] = {
        "orch": Provider(
            name="orch",
            base=orch_host.rstrip("/") + "/gms/rest",
            headers={"X-Auth-Token": orch_key},
        ),
        "mist": Provider(
            name="mist",
            base=MIST_BASE,
            headers={"Authorization": f"Token {mist_token}"},
            org_id=mist_org,
        ),
    }

    eve_host = env.get("EVE_HOST", "").strip()
    eve_user = env.get("EVE_USER", "").strip()
    eve_pass = env.get("EVE_PASS", "").strip()
    if eve_host and eve_user and eve_pass:
        providers["eve"] = Provider(name="eve", base=None, headers={},
                                    transport="ssh")

    return providers


# -------------------------------------------------------------------- ledger
class CallLedger:
    """Append-before-dispatch call ledger.

    Every dispatched call appends its intent record BEFORE the request leaves
    (``status: "in-flight"``) and is updated on completion — so a hard crash
    mid-call still leaves an accurate report of what was attempted.
    """

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def begin(self, stage: str, provider: str, method: str, path: str,
              params: Mapping[str, Any] | None = None) -> int:
        seq = len(self.records) + 1
        self.records.append({
            "seq": seq,
            "stage": stage,
            "provider": provider,
            "method": method.upper(),
            # Paths interpolate org ids / hosts from env — scrub so a
            # stage's f-string can never smuggle a secret into report.json.
            "path": scrub(path),
            # Contract: stages never put secrets in params; mask
            # token-shaped KEYS outright and scrub every other value.
            "params": _scrub_params(params),
            "status": "in-flight",
            "ok": None,
            "response_id": None,
            "error": None,
            "ts": datetime.now(timezone.utc).isoformat(),
        })
        return seq

    def finish(self, seq: int, *, status: str, ok: bool,
               response_id: Any = None, error: str | None = None) -> None:
        record = self.records[seq - 1]
        record["status"] = status
        record["ok"] = ok
        record["response_id"] = response_id
        record["error"] = error


# -------------------------------------------------------------------- client
def urllib_transport(request: urllib.request.Request,
                     timeout: float) -> tuple[int, bytes]:
    """The real transport (module-level so tests can inject a fake).

    HTTPError/URLError propagate to :meth:`ExecuteHttp.call`, which maps them.
    """
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return response.status, response.read()


class ExecuteHttp:
    """Provider-addressed, ledger-recorded HTTP client for execute mode.

    Chunks 2-10 reach this through ``io.http``; stages never read env
    themselves — the provider registry is injected once per run.
    """

    def __init__(self, providers: Mapping[str, Provider], ledger: CallLedger, *,
                 default_timeout: float = 30.0,
                 transport: Callable[[urllib.request.Request, float],
                                      tuple[int, bytes]] | None = None) -> None:
        self.providers = dict(providers)
        self.ledger = ledger
        self.default_timeout = default_timeout
        self._transport = transport or urllib_transport

    @classmethod
    def from_env(cls, ledger: CallLedger, *,
                 env: Mapping[str, str] | None = None) -> "ExecuteHttp":
        """Registry straight from env (execute mode only — never dry-run)."""
        return cls(build_providers(env), ledger)

    def call(self, stage: str, provider: str, method: str, path: str, *,
             params: Mapping[str, Any] | None = None,
             json: Any = None,
             form: Mapping[str, Any] | None = None,
             timeout: float | None = None,
             id_field: str | None = None,
             retries: int = 0) -> Any:
        """One provider-addressed call, recorded in the ledger.

        ``json`` and ``form`` are mutually exclusive.  ``id_field`` names the
        response key to lift into the ledger record as ``response_id``
        (groupId, discoveryId, actionGroupId, site_id, ...).

        ``retries`` (default 0) re-attempts TRANSPORT failures only
        (URLError / socket timeout — never an HTTP status, which is a
        real answer from the orch).  Each attempt is its own ledger row,
        so the replay/history shows the retry exactly as it happened.
        Opt in ONLY for idempotent calls (config writes the orch
        re-accepts, e.g. the deployment POST) — never for row-creating
        POSTs such as preconfig create, where a blind retry could
        double-stage a row.
        """
        prov = self.providers.get(provider)
        if prov is None:
            known = ", ".join(sorted(self.providers)) or "none registered"
            raise HttpCallError(
                f"unknown provider {provider!r} (registered: {known})")
        if prov.transport != "http":
            raise HttpCallError(
                f"provider {provider!r} uses {prov.transport!r} transport "
                f"(SSH lands in chunk 9) — no HTTP call issued")

        if json is not None and form is not None:
            raise ValueError("json= and form= are mutually exclusive")

        if prov.base is None:
            raise HttpCallError(
                f"provider {provider!r} has no HTTP base configured")
        url = prov.base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(
                {k: str(v) for k, v in params.items()})

        headers = dict(prov.headers)
        data: bytes | None = None
        if json is not None:
            data = json_module.dumps(json).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(dict(form)).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        # [Live calibration 2026-12-09, build c0844a20] a read timeout on
        # the idempotent deployment POST killed an otherwise-green run —
        # opt-in bounded transport retry (see the retries docstring).
        for attempt in range(retries + 1):
            seq = self.ledger.begin(stage, provider, method, path, params)
            request = urllib.request.Request(  # noqa: S310 - base from env config
                url, data=data, headers=headers, method=method.upper()
            )
            try:
                status, payload = self._transport(
                    request, timeout if timeout is not None else self.default_timeout
                )
                break
            except urllib.error.HTTPError as exc:  # FIRST: subclasses URLError
                snippet = _read_snippet(exc)
                err = _map_http_error(exc.code, method.upper(), url, snippet)
                self.ledger.finish(seq, status=str(exc.code), ok=False,
                                   error=str(err))
                raise err from exc
            except urllib.error.URLError as exc:
                err = TransportError(method.upper(), url, scrub(exc.reason))
                self._retry_or_raise(seq, retries, attempt, err, exc)
            except TimeoutError as exc:  # socket.timeout is a TimeoutError alias
                err = TransportError(method.upper(), url, scrub(exc))
                self._retry_or_raise(seq, retries, attempt, err, exc)
        else:  # pragma: no cover - loop always breaks or raises
            raise AssertionError("unreachable retry loop exit")

        response = _parse_payload(payload)
        response_id = None
        if id_field is not None:
            if isinstance(response, dict):
                response_id = response.get(id_field)
            elif isinstance(response, str):
                # [Live calibration 2026-12-08] some replies ARE the id
                # (POST /appliance/discovered/approve returns the nePk as
                # a bare JSON string) — a bare string IS the response_id.
                response_id = response.strip() or None
        self.ledger.finish(seq, status=str(status), ok=True,
                           response_id=response_id)
        return response

    def _retry_or_raise(self, seq: int, retries: int, attempt: int,
                        err: "TransportError",
                        exc: Exception) -> None:
        """Close a transport-failed ledger row; re-raise when the retry
        budget is spent, else sleep briefly and let the loop re-begin."""
        self.ledger.finish(seq, status="transport-error", ok=False,
                           error=str(err))
        if attempt >= retries:
            raise err from exc
        time.sleep(_TRANSPORT_RETRY_SLEEP_S * (attempt + 1))


#: Backoff between transport retries — linear (2s, 4s for the two extra
#: attempts a retries=2 call gets); bounded so a dead orch fails fast.
_TRANSPORT_RETRY_SLEEP_S = 2.0


def _read_snippet(exc: urllib.error.HTTPError) -> str:
    """Read the error body (capped) and scrub it — never echo secrets."""
    try:
        raw = exc.read(_SNIPPET_MAX) or b""  # cap before buffering
    except Exception:  # body already consumed / unreadable
        raw = b""
    snippet = raw[:_SNIPPET_MAX].decode("utf-8", errors="replace")
    return scrub(snippet)


def _parse_payload(payload: bytes) -> Any:
    if not payload:
        return None
    text = payload.decode("utf-8", errors="replace")
    try:
        return json_module.loads(text)
    except ValueError:
        return text


#: Local alias so the ``json`` keyword argument cannot shadow the module.
json_module = json
