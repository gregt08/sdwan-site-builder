"""Shared fixtures for the pipeline test package.

The autouse socket guard is the PR #13 review backstop: dry-run safety
rests on stages staying pure, so ANY accidental real network call from
pipeline code under test must fail the suite loudly instead of silently
reaching some LAN host.  DNS resolution is blocked for the same reason.
"""
from __future__ import annotations

import socket

import pytest


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any socket creation or DNS lookup attempted during a test.

    The pipeline's own HttpShim raises NetworkDisabled before any I/O
    (covered directly in test_templating.py); this fixture catches every
    OTHER path a stage might grow over time.
    """

    def _refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError(
            "pipeline test attempted real network I/O — stages must stay "
            "pure in dry-run (HttpShim is the only sanctioned client)"
        )

    monkeypatch.setattr(socket, "socket", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket, "getaddrinfo", _refuse)
    monkeypatch.setattr(socket, "gethostbyname", _refuse)
