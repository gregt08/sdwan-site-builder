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
