"""EVE administrator slots: the 402 that is not about licences.

[Greg 2026-12-14] EVE-NG allows **two concurrent administrators** and
reports a full pool as ``402 {"reason": "Insufficient Licenses"}``.  Two
things follow, and both are tested here:

* the build log must say *slots are full, sign out of an EVE-UI login* —
  not send the reader hunting for a licence key;
* a stage that logs in must give the slot back, or it starves the
  operator's own logins (and the next stage's).
"""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from pipeline.stages import eve_start, vpc_e2e


def test_eve_402_is_reported_as_a_full_administrator_pool(monkeypatch):
    body = json.dumps({"code": 402, "status": "error",
                       "data": {"reason": "Insufficient Licenses"}}).encode()

    def fake_urlopen(request, timeout=None, context=None):
        raise urllib.error.HTTPError(
            request.full_url, 402, "Payment Required",
            {"Content-Type": "application/json"}, io.BytesIO(body))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(ValueError) as excinfo:
        eve_start.api_call("POST", "/api/auth/login",
                           {"username": "u", "password": "p"},
                           host="eve.example")
    message = str(excinfo.value)
    assert "ADMINISTRATOR" in message
    assert "Sign out of one EVE UI login" in message
    # it must not read as a licensing problem
    assert "licence key" not in message.lower()


def test_other_402s_still_map_to_http_errors(monkeypatch):
    body = b'{"code":402,"data":{"reason":"Payment Required"}}'

    def fake_urlopen(request, timeout=None, context=None):
        raise urllib.error.HTTPError(
            request.full_url, 402, "Payment Required",
            {"Content-Type": "application/json"}, io.BytesIO(body))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(Exception) as excinfo:
        eve_start.api_call("GET", "/api/labs", host="eve.example")
    assert "ADMINISTRATOR" not in str(excinfo.value)


def test_eve_nodes_releases_the_admin_slot(monkeypatch) -> None:
    calls: list[tuple[str, str]] = []

    def fake_api_call(method, path, body=None, *, host=None, cookies=None):
        calls.append((method.upper(), path))
        if path.endswith("/auth/login"):
            return 200, {}, (), {"session": "x"}
        return 200, {"data": {"3": {"id": 3}}}, (), {"session": "x"}

    monkeypatch.setattr(eve_start, "_api_env", lambda: ("eve", "u", "p"))
    monkeypatch.setattr(eve_start, "api_call", fake_api_call)
    nodes = vpc_e2e.eve_nodes(type("C", (), {"code": "TST3"})())
    assert nodes == {"3": {"id": 3}}
    assert ("GET", "/api/auth/logout") in calls, "the admin slot was leaked"


def test_start_node_releases_the_admin_slot(monkeypatch) -> None:
    calls: list[tuple[str, str]] = []

    def fake_api_call(method, path, body=None, *, host=None, cookies=None):
        calls.append((method.upper(), path))
        return 200, {}, (), {"session": "x"}

    monkeypatch.setattr(eve_start, "_api_env", lambda: ("eve", "u", "p"))
    monkeypatch.setattr(eve_start, "api_call", fake_api_call)
    vpc_e2e.start_node(type("C", (), {"code": "TST3"})(), 3)
    assert calls[0] == ("POST", "/api/auth/login")
    assert ("GET", "/api/labs/Lab/TST3.unl/nodes/3/start") in calls
    assert ("GET", "/api/auth/logout") in calls


def test_a_failed_start_still_releases_the_slot(monkeypatch) -> None:
    calls: list[tuple[str, str]] = []

    def fake_api_call(method, path, body=None, *, host=None, cookies=None):
        calls.append((method.upper(), path))
        if path.endswith("/start"):
            raise ValueError("EVE said no")
        return 200, {}, (), {"session": "x"}

    monkeypatch.setattr(eve_start, "_api_env", lambda: ("eve", "u", "p"))
    monkeypatch.setattr(eve_start, "api_call", fake_api_call)
    with pytest.raises(ValueError):
        vpc_e2e.start_node(type("C", (), {"code": "TST3"})(), 3)
    assert ("GET", "/api/auth/logout") in calls
