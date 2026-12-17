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

* The stages expose ``open_console`` seams that tests monkeypatch, and
  the root conftest socket fence refuses a real connect — so the client
  itself is covered by PURE unit tests (``tests/pipeline/
  test_telnet_console.py``): a fake in-memory transport is injected,
  no socket is ever created.
* ``read_until(pattern, timeout)`` — the console-ready landmark probe
  (stage ``eve_start``) and the paced command sessions (stage
  ``ecv_register``) both ride this one client, so the IAC rules exist
  exactly once.
* IAC commands split across ``recv()`` chunk boundaries are buffered
  on the instance (``_iac_tail``) and re-offered with the next chunk —
  never dropped, never leaked into the data stream as control bytes.
"""
from __future__ import annotations

import socket
import time
from typing import Any, Callable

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

#: Cap on the partial trailing IAC sequence buffered across ``recv()``
#: chunks.  A subnegotiation block (``IAC SB … IAC SE``) that never
#: terminates would otherwise grow without bound; beyond this the tail
#: is dropped, exactly as the stateless filter always did.
_MAX_IAC_TAIL = 4096

# Console lines and banners can pause across socket/TCP chunks, whereas a
# terminal prompt is silent until input. The caller's deadline still bounds
# this read-ahead window.
_PROMPT_QUIET_WINDOW_S = 0.5


class TelnetConsole:
    """One open console session against ``host:port``.

    Usage::

        session = TelnetConsole(host, port)
        line = session.read_until("login:", timeout=15.0)
        session.send_line("admin")
        session.close()
    """

    def __init__(self, host: str, port: int, *,
                 connect_timeout: float = 10.0,
                 _sock: Any = None) -> None:
        if _sock is None:
            _sock = socket.create_connection((host, int(port)),
                                             timeout=connect_timeout)
        # Duck-typed transport (``sendall``/``settimeout``/``recv``/
        # ``close``) — ``_sock`` is the pure-unit-test injection seam;
        # production callers never pass it.
        self._sock = _sock
        # Make the console usable: WILL ECHO (echo our writes back so
        # read_until can see them) + WILL SGA (no line-mode buffering).
        # The server's replies are consumed by the de-IAC filter below.
        self._sock.sendall(bytes((IAC, WILL, ECHO, IAC, WILL, SGA)))
        self._sock.settimeout(1.0)
        self._buf = ""
        #: A telnet command split across two ``recv()`` chunks (the
        #: chunk ends inside the sequence) is held here and re-offered
        #: with the next chunk — see :func:`_filter_iac_parts`.
        self._iac_tail = b""

    # ------------------------------------------------------------ reads
    def read_until(self, pattern: str, timeout: float) -> str:
        """Read until *pattern* (plain text) appears; return the span.

        The span is EVERYTHING received since the last read — echo,
        command output, and the landmark — and it is CONSUMED: the
        buffer never re-offers a prompt a previous read already
        returned (live evidence 2026-12-08: the old line-slice
        semantics left stale prompts in the buffer, so every read
        after the first matched yesterday's prompt and the stage
        parsed its own echoes while the real output sat unread).

        Raises :class:`TimeoutError` when *timeout* elapses first —
        the caller decides whether that means "boot still in progress"
        (reconnect and retry) or "console dead".
        """
        deadline = time.monotonic() + timeout
        while True:
            index = self._buf.find(pattern)
            if index != -1:
                end = index + len(pattern)
                span, self._buf = self._buf[:end], self._buf[end:]
                # [ALP1 2026-12-09] LEADING whitespace only: the span
                # ends inside the pattern, and a pattern like '> ' or
                # ' #' carries its own trailing space — the caller's
                # membership test needs it.  span.strip() ate it and the
                # live stage fell into the credential branch at an
                # already-authenticated console.
                return span.lstrip()
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"console never showed {pattern!r} within "
                    f"{timeout:.0f}s (last output: {self._buf[-120:]!r})"
                )
            self._buf += self._recv_some()

    def drain(self, window: float) -> str:
        """Collect everything the tty says in *window* seconds (consumed).

        Mode detection needs the WHOLE prompt tail, not a landmark: a
        vJunos tty can sit in three contexts whose prompts share their
        last character — shell ``root@:~ #``, configuration
        ``root@host#``, operational ``root@host>``.  Matching ``#`` alone
        confuses the FreeBSD shell with configuration mode, and every
        ``set`` line then lands in bash (where ``set`` is a builtin that
        silently succeeds and ``commit`` is "Command not found").
        """
        deadline = time.monotonic() + window
        while time.monotonic() < deadline:
            self._buf += self._recv_some()
        text, self._buf = self._buf, ""
        return text

    def read_until_any(self, patterns: list[str], timeout: float, *,
                       preserve_leading: bool = False) -> str:
        """Read until ANY of *patterns* appears; return the span.

        ECOS consoles alternate prompt shapes — operator ``... > ``,
        privileged ``... #``, configure-mode ``...(config)#`` — so a
        command reply is bounded by whichever prompt follows it.  Same
        consume-the-span contract as :meth:`read_until`:
        :class:`TimeoutError` on deadline. Set ``preserve_leading`` to
        retain leading whitespace in the consumed span.
        """
        deadline = time.monotonic() + timeout
        while True:
            hit = None
            for pattern in patterns:
                index = self._buf.find(pattern)
                if index != -1 and (hit is None or index < hit[0]):
                    hit = (index, pattern)
            if hit is not None:
                index, pattern = hit
                end = index + len(pattern)
                span, self._buf = self._buf[:end], self._buf[end:]
                # [ALP1 2026-12-09] leading whitespace only — see
                # read_until: the pattern's trailing space is semantic.
                return span if preserve_leading else span.lstrip()
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"console never showed any of {patterns!r} within "
                    f"{timeout:.0f}s (last output: {self._buf[-120:]!r})"
                )
            self._buf += self._recv_some()

    def read_terminal_prompt(self, patterns: list[str], timeout: float,
                             is_prompt: Callable[[str], bool]) -> str:
        """Read a prompt landmark and check that its line has finished."""
        deadline = time.monotonic() + timeout
        text = ""
        try:
            while True:
                hit = None
                for pattern in patterns:
                    index = self._buf.find(pattern)
                    if index != -1 and (hit is None or index < hit[0]):
                        hit = (index, pattern)
                if hit is not None:
                    index, pattern = hit
                    end = index + len(pattern)
                    span, self._buf = self._buf[:end], self._buf[end:]
                    text += span if text else span.lstrip()
                    if is_prompt(text.rsplit("\n", 1)[-1].strip()):
                        if self._prompt_line_complete(deadline):
                            return text
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if len(patterns) == 1:
                        landmark = repr(patterns[0])
                    else:
                        landmark = f"any of {patterns!r}"
                    raise TimeoutError(
                        f"console never showed {landmark} within "
                        f"{timeout:.0f}s (last output: "
                        f"{(text + self._buf)[-120:]!r})"
                    )
                self._sock.settimeout(min(1.0, remaining))
                self._buf += self._recv_some()
        finally:
            self._sock.settimeout(1.0)

    def _prompt_line_complete(self, deadline: float) -> bool:
        """Confirm an identity-matched prompt line has finished.

        Called only after the caller's predicate accepted the trailing
        line's host identity; quiet silence alone never proves a prompt.
        A genuine prompt has no trailing newline, so a quiet window
        with nothing further buffered confirms completion.
        """
        quiet_deadline = min(deadline, time.monotonic() + _PROMPT_QUIET_WINDOW_S)
        while True:
            line, separator, _rest = self._buf.partition("\n")
            if line.strip() or separator:
                return False
            remaining = quiet_deadline - time.monotonic()
            if remaining <= 0:
                return True
            self._sock.settimeout(remaining)
            try:
                chunk = self._sock.recv(4096)
            except TimeoutError:
                continue
            if not chunk:
                return True
            self._buf += self._decode_chunk(chunk)

    def send_text(self, text: str) -> None:
        """Raw console text with NO line terminator.

        The burst-typing seam for LONG lines (``vex_console_apply``): a
        multi-hundred-char key line is sent in short chunks so the console
        never overruns, then the caller terminates it with
        :meth:`send_line` ``("")`` (a bare CRLF).  Plain callers keep using
        :meth:`send_line`, which is unchanged.
        """
        self._sock.sendall(text.encode("utf-8"))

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
        """Drain the socket: de-IAC the bytes, answer negotiations.

        A command the chunk boundary cut in half is NOT dropped: the
        incomplete tail is kept on the instance and re-offered with
        the next chunk (``_iac_tail``), so ``IAC DO <opt>`` split as
        ``…IAC DO`` + ``<opt>…`` still answers ``IAC WILL <opt>`` and
        never emits the option byte as data.
        """
        try:
            chunk = self._sock.recv(4096)
        except TimeoutError:  # socket.timeout is a TimeoutError alias
            return ""
        if not chunk:
            return ""  # EOF: the deadline in read_until decides the verdict
        return self._decode_chunk(chunk)

    def _decode_chunk(self, chunk: bytes) -> str:
        text, replies, tail = _filter_iac_parts(self._iac_tail + chunk)
        if len(tail) > _MAX_IAC_TAIL:  # pragma: no cover - pathological peer
            tail = b""  # never-terminated SB: fall back to the old drop
        self._iac_tail = tail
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

    Pure helper for the COMPLETE-buffer case: a trailing sequence the
    buffer cuts short is dropped here — :class:`TelnetConsole` keeps
    that tail (:attr:`TelnetConsole._iac_tail`) and re-offers it with
    the next chunk, so the split is never lost or leaked as data.
    """
    text, replies, _tail = _filter_iac_parts(data)
    return text, replies


def _filter_iac_parts(data: bytes) -> tuple[str, bytes, bytes]:
    """``(text, reply_bytes, pending_tail)`` — :func:`_filter_iac` plus
    the pending tail: the maximal SUFFIX of *data* that is an incomplete
    telnet command (a lone ``IAC``, ``IAC`` + option opcode without its
    option byte, or an ``IAC SB`` whose ``IAC SE`` has not arrived yet).

    An empty tail means *data* ended exactly on a command boundary.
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
            # Truncated IAC pair — held for the next chunk.
            return (out.decode("utf-8", errors="replace"),
                    bytes(replies), data[i:])
        command = data[i + 1]
        if command in (DO, DONT, WILL, WONT):
            if i + 2 >= size:
                # Truncated option — held for the next chunk.
                return (out.decode("utf-8", errors="replace"),
                        bytes(replies), data[i:])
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
            if end == -1:
                # Subnegotiation not terminated yet — everything to the
                # end of the buffer is held for the next chunk.
                return (out.decode("utf-8", errors="replace"),
                        bytes(replies), data[i:])
            i = end + 2
        elif command == IAC:
            out.append(IAC)  # escaped 0xFF literal
            i += 2
        else:
            i += 2  # any other two-byte command
    return out.decode("utf-8", errors="replace"), bytes(replies), b""
