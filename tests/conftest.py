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
    """Stub the geocoder for the whole suite.

    A numbered street address geocodes; anything else does not.  The save
    path now geocodes (a site's location must resolve before it can be
    built), and the suite must never reach Nominatim.
    """
    if request.node.get_closest_marker("real_geocoder"):
        return                      # the geocoder's own tests exercise it
    from app import geocode as geocode_mod

    def fake(address: str, *, cache_result: bool = True) -> dict[str, Any] | None:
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


# ------------------------------------------------------- live option stubs
#: Extra WAN label names used by legacy API/edit fixtures alongside the
#: canonical lab labels; the stub Orchestrator treats all of them as known.
_TEST_WAN_LABELS = [
    "LOCAL_INET", "LOCAL_INET2", "18", "19",
    "MPLS_PRIMARY", "INET-BACKUP_2",
]


def live_fetchers(
    *,
    unifi_networks: list[dict[str, Any]] | None = None,
    orchestrator_deployed_lans: list[dict[str, Any]] | None = None,
    mist_sites: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Offline fetchers that make all three required sources ``live``.

    Used by API/save tests whose subject is not availability itself.  The
    payloads match the real adapter shapes (including ``deployed_lans`` and
    the Mist list contract) so the fail-closed evaluator sees complete
    fresh evidence without any network access.
    """
    from app.options import STATIC_SOURCE_OPTIONS

    networks = list(unifi_networks or [])
    deployed = list(orchestrator_deployed_lans or [])
    sites = list(mist_sites or [])
    names = [str(s.get("name")) for s in sites if s.get("name")]
    codes = [str(s.get("code")) for s in sites if s.get("code")]

    def orchestrator() -> dict[str, Any]:
        out = {
            "groups": list(STATIC_SOURCE_OPTIONS["orchestrator"]["groups"]),
            "regions": list(STATIC_SOURCE_OPTIONS["orchestrator"]["regions"]),
            "overlays": list(STATIC_SOURCE_OPTIONS["orchestrator"]["overlays"]),
            "template_groups": list(
                STATIC_SOURCE_OPTIONS["orchestrator"]["template_groups"]
            ),
            "wan_labels": list(_TEST_WAN_LABELS),
            "ids_modes": list(STATIC_SOURCE_OPTIONS["orchestrator"]["ids_modes"]),
            "license_tiers": list(
                STATIC_SOURCE_OPTIONS["orchestrator"]["license_tiers"]
            ),
            "deployed_lans": [dict(row) for row in deployed],
        }
        return out

    def mist() -> dict[str, Any]:
        return {
            "sites": [dict(s) for s in sites],
            "names": list(names),
            "codes": list(codes),
        }

    def unifi() -> dict[str, Any]:
        return {"networks": [dict(n) for n in networks]}

    return {"orchestrator": orchestrator, "mist": mist, "unifi": unifi}


@pytest.fixture()
def live_options(monkeypatch: pytest.MonkeyPatch):
    """Factory installing a complete live-stub OptionsService on app.main.OPTIONS."""
    from app import main as main_module
    from app.options import OptionsService

    def _install(
        *,
        unifi_networks: list[dict[str, Any]] | None = None,
        orchestrator_deployed_lans: list[dict[str, Any]] | None = None,
        mist_sites: list[dict[str, Any]] | None = None,
        fetchers: dict[str, Any] | None = None,
        ttl: float = 300.0,
        clock: Any = None,
    ) -> Any:
        if fetchers is None:
            fetchers = live_fetchers(
                unifi_networks=unifi_networks,
                orchestrator_deployed_lans=orchestrator_deployed_lans,
                mist_sites=mist_sites,
            )
        else:
            fetchers = {**live_fetchers(), **fetchers}
        service = OptionsService(fetchers=fetchers, ttl=ttl, clock=clock)
        monkeypatch.setattr(main_module, "OPTIONS", service)
        return service

    return _install
