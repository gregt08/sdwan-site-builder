"""Minimal IAC-aware telnet console client (stdlib socket only).

Why this module exists (spec ``ecv-activation-spec.md`` §E7): the lab's
ad-hoc ``console_probe.py`` reads raw bytes and never performs telnet IAC
negotiation, so the EVE qemu_wrapper console never enters a usable mode
and its output is unreliable (pitfalls #19).  This client sends
``IAC WILL ECHO`` + ``IAC WILL SGA`` on connect — the handshake the
console expects — then de-IACs everything it reads and answers the
server's own negotiation offers instead of leaking them into the data
stream.

Scope:

* Never imported by a dry run, never exercised by the test suite — the
  stages expose ``open_console`` seams that tests monkeypatch, and the
  root conftest socket fence would refuse a real connect anyway.
* ``read_until(pattern, timeout)`` — the console-ready landmark probe
  (stage ``eve_start``) and the paced command sessions (stage
  ``ecv_register``) both ride this one client, so the IAC rules exist
  exactly once.
"""
from __future__ import annotations

import socket
import time

# Telnet protocol bytes (RFC 854/855).
IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240

ECHO = 1   # the console should echo what we type
SGA = 3    # suppress go-ahead: character-at-a-time interaction


class TelnetConsole:
    """One open console session against ``host:port``.

    Usage::

        session = TelnetConsole(host, port)
        line = session.read_until("login:", timeout=15.0)
        session.send_line("admin")
        session.close()
    """

    def __init__(self, host: str, port: int, *,
                 connect_timeout: float = 10.0) -> None:
        self._sock = socket.create_connection((host, int(port)),
                                              timeout=connect_timeout)
        # Make the console usable: WILL ECHO (echo our writes back so
        # read_until can see them) + WILL SGA (no line-mode buffering).
        # The server's replies are consumed by the de-IAC filter below.
        self._sock.sendall(bytes((IAC, WILL, ECHO, IAC, WILL, SGA)))
        self._sock.settimeout(1.0)
        self._buf = ""

    # ------------------------------------------------------------ reads
    def read_until(self, pattern: str, timeout: float) -> str:
        """Read until *pattern* (plain text) appears; return its line.

        Raises :class:`TimeoutError` when *timeout* elapses first — the
        caller decides whether that means "boot still in progress"
        (reconnect and retry) or "console dead".
        """
        deadline = time.monotonic() + timeout
        while True:
            index = self._buf.find(pattern)
            if index != -1:
                start = self._buf.rfind("\n", 0, index) + 1
                return self._buf[start:index + len(pattern)].strip()
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"console never showed {pattern!r} within "
                    f"{timeout:.0f}s (last output: {self._buf[-120:]!r})"
                )
            self._buf += self._recv_some()

    def send_line(self, text: str) -> None:
        """One paced console line (CRLF-terminated)."""
        self._sock.sendall(text.encode("utf-8") + b"\r\n")

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:  # pragma: no cover - close is best-effort
            pass

    # ------------------------------------------------------------ internals
    def _recv_some(self) -> str:
        """Drain the socket: de-IAC the bytes, answer negotiations."""
        try:
            chunk = self._sock.recv(4096)
        except TimeoutError:  # socket.timeout is a TimeoutError alias
            return ""
        if not chunk:
            return ""  # EOF: the deadline in read_until decides the verdict
        text, replies = _filter_iac(chunk)
        if replies:
            try:
                self._sock.sendall(replies)
            except OSError:  # pragma: no cover - mid-probe disconnect
                pass
        return text


def _filter_iac(data: bytes) -> tuple[str, bytes]:
    """Strip telnet commands; answer DO/DONT/WILL/WANT offers.

    Returns ``(text, reply_bytes)`` — in-band data decoded, and the IAC
    reply block the caller should send back (WONT for anything we do not
    implement, WILL for the two options the console handshake needs).
    """
    out = bytearray()
    replies = bytearray()
    i = 0
    size = len(data)
    while i < size:
        byte = data[i]
        if byte != IAC:
            out.append(byte)
            i += 1
            continue
        if i + 1 >= size:
            break  # truncated IAC pair — dropped, the sender will repeat
        command = data[i + 1]
        if command in (DO, DONT, WILL, WONT):
            if i + 2 >= size:
                break  # truncated option — dropped
            option = data[i + 2]
            if command == DO and option in (ECHO, SGA):
                replies += bytes((IAC, WILL, option))
            elif command == DO:
                replies += bytes((IAC, WONT, option))
            else:
                replies += bytes((IAC, DONT, option))
            i += 3
        elif command == SB:
            end = data.find(bytes((IAC, SE)), i + 2)
            i = size if end == -1 else end + 2
        elif command == IAC:
            out.append(IAC)  # escaped 0xFF literal
            i += 2
        else:
            i += 2  # any other two-byte command
    return out.decode("utf-8", errors="replace"), bytes(replies)
