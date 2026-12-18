import socket
import sys
from pathlib import Path
from typing import Any

import pytest

# Make the project root importable regardless of how pytest is invoked.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

#: The real class, captured before any test patches the module attribute.
_REAL_SOCKET = socket.socket
#: Families that can reach a host.  AF_UNIX and friends are local IPC
#: (asyncio's event loop self-pipe, socketpair) and are never network.
_NETWORK_FAMILIES = (socket.AF_INET, socket.AF_INET6)


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any INET socket creation or DNS lookup attempted in a test.

    This started as the pipeline-only PR #13 backstop — dry-run safety
    rests on stages staying pure — and now lives at the test-suite ROOT
    so every package is fenced, including ``test_build.py``'s real
    in-process pipeline run through ``POST /api/build``.

    Non-INET sockets stay allowed: the app tests run an ASGI event loop
    whose self-pipe is an AF_UNIX socketpair — local IPC, not network
    I/O, and blocking it would fence the loop itself rather than any
    egress.  Anything that could reach a host (AF_INET/AF_INET6 socket,
    ``create_connection``, DNS) still fails loudly.

    The pipeline's own HttpShim raises NetworkDisabled before any I/O
    (covered directly in test_templating.py); this fixture catches every
    OTHER path a test might grow over time.
    """

    def _refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError(
            "test attempted real network I/O — stages must stay "
            "pure in dry-run (HttpShim is the only sanctioned client)"
        )

    def _guard_socket(*args: Any, **kwargs: Any) -> Any:
        family = args[0] if args else kwargs.get("family", socket.AF_INET)
        if family not in _NETWORK_FAMILIES:
            return _REAL_SOCKET(*args, **kwargs)
        _refuse()

    monkeypatch.setattr(socket, "socket", _guard_socket)
    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket, "getaddrinfo", _refuse)
    monkeypatch.setattr(socket, "gethostbyname", _refuse)


@pytest.fixture(autouse=True)
def _offline_geocoder(monkeypatch: pytest.MonkeyPatch,
                      request: pytest.FixtureRequest) -> None:
    """Deterministic geocoder for the suite — mirrors the real contract.

    A numbered street address geocodes; anything else does not.  The save
    path now geocodes (a site's location must resolve before it can be
    built), and the suite must never reach Nominatim.
    """
    if request.node.get_closest_marker("real_geocoder"):
        return                      # the geocoder's own tests exercise it
    from app import geocode as geocode_mod

    def fake(address: str) -> dict[str, Any] | None:
        text = str(address)
        street_part = text.split(",")[0]
        if not any(ch.isdigit() for ch in street_part):
            # a city-only query: geocodes, but only to a centroid
            return {"lat": 39.59, "lng": -75.17, "display_name": text,
                    "provenance": "test-cache", "precision": "city",
                    "addresstype": "city"}
        return {"lat": 39.5934, "lng": -75.1749, "display_name": address,
                "provenance": "test-cache", "precision": "street",
                "addresstype": "house_number"}

    monkeypatch.setattr(geocode_mod, "geocode", fake)


@pytest.fixture(autouse=True)
def offline_inventory(monkeypatch):
    """Supply complete, non-conflicting evidence for offline API tests."""
    from app import main
    from app.options import OptionsService

    def read(path):
        if path == "/appliance":
            return [{"nePk": "1.NE", "site": "FXTR99"}]
        assert path == "/deployment?nePk=1.NE"
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "10.0.0.1", "mask": 24}]}]}

    service = OptionsService(fetchers={
        "unifi": lambda: [{"ip_subnet": "10.1.0.1/24"}],
        "mist": lambda: [{"name": "Fixture"}],
        "lans": lambda: read,
    })
    monkeypatch.setattr(main, "OPTIONS", service)
    return service
