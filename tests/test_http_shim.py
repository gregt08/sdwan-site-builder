"""HttpShim 2.0 tests (issue #33 chunk 1) — mocked transport only.

The autouse socket fence in ``tests/conftest.py`` stays untouched and keeps
passing: no test here constructs a real socket.  Everything is exercised
through a fake transport injected into :class:`pipeline.http.ExecuteHttp`,
raising REAL ``urllib.error`` exceptions to verify the typed mapping.

No env VALUE is ever printed; fake tokens are obvious placeholders.
"""
from __future__ import annotations

import email.message
import importlib
import io
import json as json_module
import urllib.error
from typing import Callable

import pytest

from pipeline.http import (
    AuthError,
    CallLedger,
    ConfigMissingError,
    Conflict,
    ExecuteHttp,
    HttpCallError,
    HttpError,
    NotFound,
    Provider,
    ServerError,
    TransportError,
    build_providers,
)
from pipeline.stages import HttpShim, NetworkDisabled

#: Obviously-fake secrets — never a real value, never printed.
ORCH_KEY = "fake-orch-key-000"
MIST_TOKEN = "fake-mist-token-000"

ENV_OK = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": ORCH_KEY,
    "MIST_TOKEN": MIST_TOKEN,
    "MIST_ORG_ID": "org-uuid-000",
}
ENV_EVE = {
    "EVE_HOST": "192.168.1.151",
    "EVE_USER": "root",
    "EVE_PASS": "fake-eve-pass",
}


def make_client(ledger: CallLedger | None = None, **kwargs) -> tuple[ExecuteHttp, FakeTransport, CallLedger]:
    """ExecuteHttp wired to a fake transport + manual providers (no env)."""
    ledger = ledger or CallLedger()
    providers = {
        "orch": Provider(name="orch", base="https://orch.example/gms/rest",
                         headers={"X-Auth-Token": ORCH_KEY}),
        "mist": Provider(name="mist", base="https://api.mistsys.com/api/v1",
                         headers={"Authorization": f"Token {MIST_TOKEN}"},
                         org_id="org-uuid-000"),
    }
    fake = FakeTransport()
    client = ExecuteHttp(providers, ledger, transport=fake, **kwargs)
    return client, fake, ledger


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays outcomes.

    Each outcome is either ``("return", status, body_bytes)`` or an exception
    instance to raise.  ``hook`` runs at dispatch time (before the outcome),
    which is how tests assert the ledger's in-flight intent record.
    """

    def __init__(self) -> None:
        self.seen: list[dict] = []
        self.outcomes: list = []
        self.hook: "Callable[[dict], None] | None" = None

    def add(self, *outcomes) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    def __call__(self, request, timeout):
        headers = {key.lower(): value for key, value in request.header_items()}
        entry = {
            "method": request.get_method(),
            "url": request.full_url,
            "headers": headers,
            "body": request.data,
            "timeout": timeout,
        }
        self.seen.append(entry)
        if self.hook is not None:
            self.hook(entry)
        if not self.outcomes:
            return 200, b"{}"
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        _tag, status, body = outcome
        return status, body


def http_error(code: int, body: bytes = b"") -> urllib.error.HTTPError:
    """A REAL HTTPError (fp-backed) — the type call() must catch first."""
    return urllib.error.HTTPError(
        "https://orch.example/gms/rest/x", code, f"HTTP {code}",
        email.message.Message(), io.BytesIO(body),
    )


RECORD_KEYS = {"seq", "stage", "provider", "method", "path", "params",
               "status", "ok", "response_id", "error", "ts"}


# ---------------------------------------------------------------- providers
def test_build_providers_happy_path() -> None:
    providers = build_providers(dict(ENV_OK, **ENV_EVE))
    assert providers["orch"].base == "https://orch.example/gms/rest"
    assert providers["orch"].headers == {"X-Auth-Token": ORCH_KEY}
    assert providers["mist"].base == "https://api.mistsys.com/api/v1"
    assert providers["mist"].headers == {"Authorization": f"Token {MIST_TOKEN}"}
    assert providers["mist"].org_id == "org-uuid-000"
    # eve placeholder: registered with SSH transport, no HTTP base.
    assert providers["eve"].transport == "ssh"
    assert providers["eve"].base is None


def test_build_providers_eve_absent_without_env() -> None:
    providers = build_providers(ENV_OK)
    assert "eve" not in providers  # optional — never a config-missing error


def test_build_providers_missing_env_names_every_var() -> None:
    with pytest.raises(ConfigMissingError) as excinfo:
        build_providers({})
    err = excinfo.value
    assert err.kind == "config-missing"
    assert "orch" in str(err) and "ORCH_HOST" in str(err) and "ORCH_API_KEY" in str(err)
    assert set(err.missing) == {"ORCH_HOST", "ORCH_API_KEY"}


def test_build_providers_single_missing_var() -> None:
    env = dict(ENV_OK)
    env.pop("MIST_ORG_ID")
    with pytest.raises(ConfigMissingError) as excinfo:
        build_providers(env)
    assert excinfo.value.missing == ("MIST_ORG_ID",)
    assert "mist" in str(excinfo.value)


def test_dry_run_never_reads_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """The dry-run path works with zero env: import, construct, refuse."""
    for name in ENV_OK:
        monkeypatch.delenv(name, raising=False)
    importlib.import_module("pipeline.http")  # import touches no env
    client, fake, ledger = make_client()  # manual providers, no env
    fake.add(("return", 200, b'{"id": "13.Network"}'))
    assert client.call("orch_group", "orch", "GET", "/gms/group",
                       id_field="id") == {"id": "13.Network"}
    # And the existing dry-run shim refuses without touching env either.
    with pytest.raises(NetworkDisabled):
        HttpShim(dry_run=True).request("GET", "https://orch.example/x")


# ------------------------------------------------------------ request shapes
def test_params_query_string_order() -> None:
    client, fake, _ = make_client()
    fake.add(("return", 200, b"[]"))
    client.call("orch_deploy", "orch", "GET", "/appliance/rest",
                params={"nePk": "19.NE", "url": "deployment"})
    assert fake.seen[0]["url"] == (
        "https://orch.example/gms/rest/appliance/rest?nePk=19.NE&url=deployment")


def test_json_body_and_content_type() -> None:
    client, fake, _ = make_client()
    fake.add(("return", 200, b"null"))
    client.call("orch_group", "orch", "POST", "/gms/group/new",
                json={"name": "Orlando", "parentId": 6})
    entry = fake.seen[0]
    assert entry["method"] == "POST"
    assert entry["headers"]["content-type"] == "application/json"
    assert json_module.loads(entry["body"]) == {"name": "Orlando", "parentId": 6}


def test_form_body_is_urlencoded() -> None:
    client, fake, _ = make_client()
    fake.add(("return", 200, b"null"))
    client.call("preconfig_ztp", "orch", "POST",
                "/gms/appliance/preconfiguration",
                form={"name": "ORL-EC01", "configData": "aGVsbG8="})
    entry = fake.seen[0]
    assert entry["headers"]["content-type"] == "application/x-www-form-urlencoded"
    assert entry["body"] == b"name=ORL-EC01&configData=aGVsbG8%3D"


def test_json_and_form_are_exclusive() -> None:
    client, _, ledger = make_client()
    with pytest.raises(ValueError):
        client.call("preconfig_ztp", "orch", "POST", "/x",
                    json={"a": 1}, form={"b": 2})
    assert ledger.records == []  # refused before any dispatch intent


def test_no_body_sends_no_content_type() -> None:
    client, fake, _ = make_client()
    fake.add(("return", 200, b"[]"))
    client.call("orch_group", "orch", "GET", "/gms/group")
    assert "content-type" not in fake.seen[0]["headers"]


def test_per_call_timeout_overrides_default() -> None:
    client, fake, _ = make_client(default_timeout=30.0)
    fake.add(("return", 200, b"null"))
    client.call("orch_group", "orch", "GET", "/gms/group", timeout=120.0)
    assert fake.seen[0]["timeout"] == 120.0


def test_provider_auth_headers_travel_with_call() -> None:
    client, fake, _ = make_client()
    fake.add(("return", 200, b"[]"))
    client.call("mist_site", "mist", "GET", "/orgs/org-uuid-000/sites")
    assert "x-auth-token" not in fake.seen[0]["headers"]  # orch's, not here
    assert fake.seen[0]["headers"]["authorization"] == f"Token {MIST_TOKEN}"


# --------------------------------------------------------------- typed errors
@pytest.mark.parametrize("code,cls", [
    (401, AuthError), (403, AuthError), (404, NotFound),
    (409, Conflict), (500, ServerError), (503, ServerError),
    (400, HttpError), (429, HttpError),
])
def test_http_error_map(code: int, cls: type[HttpError]) -> None:
    client, fake, _ = make_client()
    fake.add(http_error(code, b"boom"))
    with pytest.raises(cls) as excinfo:
        client.call("orch_group", "orch", "GET", "/gms/group")
    err = excinfo.value
    assert isinstance(err, HttpError)
    assert err.status == code
    assert err.method == "GET"
    assert err.url.endswith("/gms/group")
    assert "boom" in err.snippet


def test_error_snippet_is_scrubbed() -> None:
    body = (b'{"detail": "bad Bearer eyJhbGciOi.abc123 '
            b'AND token: supersecretvalue123"}')
    client, fake, _ = make_client()
    fake.add(http_error(400, body))
    with pytest.raises(HttpError) as excinfo:
        client.call("orch_group", "orch", "GET", "/gms/group")
    snippet = excinfo.value.snippet
    assert "Bearer ***" in snippet
    assert "token: ***" in snippet
    assert "supersecretvalue123" not in snippet
    assert "eyJhbGciOi" not in snippet


def test_error_snippet_blanks_env_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ORCH_API_KEY", "EnvSecretValueXYZ")
    client, fake, _ = make_client()
    fake.add(http_error(401, b"invalid key EnvSecretValueXYZ"))
    with pytest.raises(AuthError) as excinfo:
        client.call("orch_group", "orch", "GET", "/gms/group")
    assert "EnvSecretValueXYZ" not in excinfo.value.snippet
    assert "<ORCH_API_KEY>" in excinfo.value.snippet


def test_urlerror_maps_to_transport_error() -> None:
    client, fake, _ = make_client()
    fake.add(urllib.error.URLError("connection refused"))
    with pytest.raises(TransportError):
        client.call("orch_group", "orch", "GET", "/gms/group")


def test_timeout_maps_to_transport_error() -> None:
    client, fake, _ = make_client()
    fake.add(TimeoutError("timed out"))
    with pytest.raises(TransportError):
        client.call("orch_group", "orch", "GET", "/gms/group")


def test_transport_retry_recovers_and_ledgers_each_attempt(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live calibration 2026-12-09, build c0844a20] a read timeout on
    the idempotent deployment POST killed an otherwise-green run —
    retries=2 re-attempts TRANSPORT failures only and each attempt is
    its own ledger row."""
    monkeypatch.setattr("pipeline.http._TRANSPORT_RETRY_SLEEP_S", 0.0)
    client, fake, ledger = make_client()
    fake.add(TimeoutError("timed out"),                 # attempt 1
             urllib.error.URLError("reset"),            # attempt 2
             ("return", 200, b'{"result": true}'))      # attempt 3 lands
    payload = client.call("orch_deploy", "orch", "POST", "/appliance/rest",
                          params={"nePk": "29.NE", "url": "deployment"},
                          json={"sysConfig": {}}, retries=2)
    assert payload == {"result": True}
    assert len(fake.seen) == 3                      # all three attempts hit
    transport_rows = [r for r in ledger.records
                      if r["status"] == "transport-error"]
    assert len(transport_rows) == 2                 # each failure its own row
    assert ledger.records[-1]["status"] == "200" and ledger.records[-1]["ok"]


def test_transport_retry_exhausts_and_raises(
        monkeypatch: pytest.MonkeyPatch) -> None:
    client, fake, ledger = make_client()
    monkeypatch.setattr("pipeline.http._TRANSPORT_RETRY_SLEEP_S", 0.0)
    fake.add(TimeoutError("t1"), TimeoutError("t2"), TimeoutError("t3"))
    with pytest.raises(TransportError):
        client.call("orch_deploy", "orch", "POST", "/appliance/rest",
                    params={"nePk": "29.NE", "url": "deployment"},
                    json={}, retries=2)
    assert len(fake.seen) == 3                      # no attempt past the budget
    assert all(r["status"] == "transport-error" for r in ledger.records)


def test_transport_retry_never_touches_http_errors() -> None:
    """An HTTP status is a real answer — HTTPError never retries, even
    with budget left."""
    client, fake, ledger = make_client()
    fake.add(http_error(500, b"boom"), ("return", 200, b"[]"))
    with pytest.raises(HttpError):
        client.call("orch_deploy", "orch", "GET", "/appliance/approved",
                    retries=3)
    assert len(fake.seen) == 1                      # one attempt, no retry


# -------------------------------------------------------------------- ledger
def test_ledger_records_every_call_once_in_order() -> None:
    client, fake, ledger = make_client()
    fake.add(("return", 200, b'{"id": "13.Network"}'),
             http_error(404, b"nope"),
             ("return", 200, b"[]"))
    client.call("orch_group", "orch", "POST", "/gms/group/new",
                json={"name": "X"}, id_field="id")
    with pytest.raises(NotFound):
        client.call("orch_deploy", "orch", "GET", "/deployment",
                    params={"nePk": "19.NE"})
    client.call("mist_site", "mist", "GET", "/orgs/org-uuid-000/sites")

    assert [r["seq"] for r in ledger.records] == [1, 2, 3]
    assert [r["stage"] for r in ledger.records] == \
        ["orch_group", "orch_deploy", "mist_site"]
    for record in ledger.records:
        assert set(record) == RECORD_KEYS
    ok, failed, ok2 = ledger.records
    assert ok["status"] == "200" and ok["ok"] is True
    assert ok["response_id"] == "13.Network"
    assert failed["status"] == "404" and failed["ok"] is False
    assert "404" in failed["error"] and "nope" in failed["error"]
    assert ok2["provider"] == "mist" and ok2["ok"] is True


def test_intent_record_exists_before_dispatch() -> None:
    client, fake, ledger = make_client()

    def assert_in_flight(entry: dict) -> None:
        assert ledger.records[-1]["status"] == "in-flight"
        assert ledger.records[-1]["ok"] is None

    fake.hook = assert_in_flight
    fake.add(("return", 200, b"[]"))
    client.call("orch_group", "orch", "GET", "/gms/group")
    assert ledger.records[0]["status"] == "200"  # updated on completion


def test_transport_error_lands_in_ledger() -> None:
    client, fake, ledger = make_client()
    fake.add(urllib.error.URLError("connection refused"))
    with pytest.raises(TransportError):
        client.call("orch_group", "orch", "GET", "/gms/group")
    record = ledger.records[0]
    assert record["status"] == "transport-error"
    assert record["ok"] is False
    assert "connection refused" in record["error"]


def test_params_recorded_non_secret() -> None:
    client, fake, ledger = make_client()
    fake.add(("return", 200, b"[]"))
    client.call("orch_deploy", "orch", "GET", "/cluster",
                params={"clusterName": "SPR1"})
    assert ledger.records[0]["params"] == {"clusterName": "SPR1"}


def test_no_token_value_in_ledger_or_errors() -> None:
    client, fake, ledger = make_client()
    fake.add(("return", 200, b"[]"), http_error(500, b"server exploded"))
    client.call("orch_group", "orch", "GET", "/gms/group")
    with pytest.raises(ServerError) as excinfo:
        client.call("orch_group", "orch", "GET", "/gms/group")
    # The transport sees the auth headers (that is its job); the LEDGER and
    # every error string must never carry a token value.
    blob = json_module.dumps(ledger.records) + str(excinfo.value)
    assert ORCH_KEY not in blob and MIST_TOKEN not in blob


# ------------------------------------------------------------- provider edges
def test_unknown_provider_refused_before_ledger() -> None:
    client, _, ledger = make_client()
    with pytest.raises(HttpCallError, match="unknown provider 'nope'"):
        client.call("orch_group", "nope", "GET", "/x")
    assert ledger.records == []


def test_ssh_provider_refuses_http_dispatch() -> None:
    ledger = CallLedger()
    providers = {"eve": Provider(name="eve", base=None, transport="ssh")}
    client = ExecuteHttp(providers, ledger, transport=FakeTransport())
    with pytest.raises(HttpCallError, match="chunk 9"):
        client.call("eve_lab", "eve", "GET", "/anything")
    assert ledger.records == []


def test_from_env_builds_registry() -> None:
    ledger = CallLedger()
    client = ExecuteHttp.from_env(ledger, env=dict(ENV_OK))
    assert client.providers["orch"].base == "https://orch.example/gms/rest"
    with pytest.raises(ConfigMissingError):
        ExecuteHttp.from_env(CallLedger(), env={})


def test_response_shapes_parse() -> None:
    client, fake, _ = make_client()
    fake.add(("return", 200, b""), ("return", 200, b"plain text"),
             ("return", 200, b"[1, 2, 3]"))
    assert client.call("verify", "orch", "GET", "/x1") is None
    assert client.call("verify", "orch", "GET", "/x2") == "plain text"
    assert client.call("verify", "orch", "GET", "/x3") == [1, 2, 3]


# ------------------------------------------- secrets-hygiene regression tests
def test_provider_repr_hides_credentials() -> None:
    providers = build_providers(dict(ENV_OK, **ENV_EVE))
    orch_repr = repr(providers["orch"])
    mist_repr = repr(providers["mist"])
    # repr=False omits headers/org_id entirely — no value can leak through
    # an assert diff, log line, or f-string that prints a Provider.
    assert "X-Auth-Token" not in orch_repr
    assert ORCH_KEY not in orch_repr
    assert MIST_TOKEN not in mist_repr
    assert "org-uuid-000" not in mist_repr


def test_ledger_path_scrubs_env_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MIST_ORG_ID", "org-uuid-000")
    client, fake, ledger = make_client()
    fake.add(("return", 200, b"[]"))
    client.call("mist_site", "mist", "GET", "/orgs/org-uuid-000/sites")
    assert ledger.records[0]["path"] == "/orgs/<MIST_ORG_ID>/sites"


def test_error_message_scrubs_base_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ORCH_HOST", "https://orch.example")
    ledger = CallLedger()
    providers = {"orch": Provider(name="orch",
                                  base="https://orch.example/gms/rest")}
    fake = FakeTransport()
    fake.add(http_error(500, b"boom"))
    client = ExecuteHttp(providers, ledger, transport=fake)
    with pytest.raises(ServerError) as excinfo:
        client.call("orch_deploy", "orch", "GET", "/deployment",
                    params={"nePk": "19.NE"})
    blob = str(excinfo.value) + excinfo.value.url + json_module.dumps(ledger.records)
    assert "orch.example" not in blob
    assert "<ORCH_HOST>" in excinfo.value.url


def test_params_token_key_masked_outright() -> None:
    client, fake, ledger = make_client()
    fake.add(("return", 200, b"[]"))
    client.call("orch_extras", "orch", "GET", "/x",
                params={"api_key": "ArbitraryBareSecret999", "nePk": "19.NE"})
    # scrub() alone cannot catch a bare secret value — the token-shaped
    # KEY must force the mask.
    assert ledger.records[0]["params"] == {"api_key": "***", "nePk": "19.NE"}


def test_scrub_rules_pinned_to_app_builds() -> None:
    """pipeline.http mirrors app.builds — one-sided drift fails loudly."""
    import pipeline.http as http_mod
    from app import builds as app_builds

    assert http_mod.SECRET_ENV == app_builds.SECRET_ENV
    assert http_mod._BEARER_RE.pattern == app_builds._BEARER_RE.pattern
    assert http_mod._TOKEN_ASSIGN_RE.pattern == app_builds._TOKEN_ASSIGN_RE.pattern
