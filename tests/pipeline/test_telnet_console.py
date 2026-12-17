"""Pure unit tests for ``pipeline.telnet_console`` — no sockets, ever.

The root conftest fence refuses any INET socket / DNS call, so the
client is exercised with an injected in-memory transport (the
``_sock=`` test seam on ``__init__``); the public seam shape
(connect / read_until / send_line / close) is unchanged.

Covers:

1. ``_filter_iac`` — plain pass-through, DO/DONT/WILL/WONT stripping
   with the correct negotiation replies, ``IAC SB … IAC SE``
   subnegotiation skipping, and the escaped ``IAC IAC`` literal;
2. ``read_until`` against the fake wire — handshake on connect, the
   returned landmark line, negotiation answers sent back;
3. the timeout DEADLINE — no landmark before the deadline raises
   ``TimeoutError`` carrying the last output;
4. the chunk-SPLIT case: a telnet command whose bytes straddle two
   ``recv()`` chunks must be reassembled by the instance tail buffer
   (never dropped, never emitted as data) — ``IAC DO <opt>`` split
   across chunks still answers ``IAC WILL <opt>``, and an
   ``IAC SB …`` whose ``IAC SE`` arrives in the next chunk never leaks
   subnegotiation bytes into the text.
"""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from pipeline import telnet_console
from pipeline.telnet_console import (
    DO,
    DONT,
    ECHO,
    IAC,
    SB,
    SE,
    SGA,
    WILL,
    WONT,
    TelnetConsole,
    _filter_iac,
    _filter_iac_parts,
)

#: The bytes the client writes on connect: WILL ECHO + WILL SGA.
HANDSHAKE = bytes((IAC, WILL, ECHO, IAC, WILL, SGA))


class FakeWire:
    """An in-memory socket stand-in: replays scripted ``recv()``
    chunks, records every byte the client writes."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.sent: list[bytes] = []
        self.timeout: float | None = None
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def recv(self, size: int) -> bytes:
        if not self._chunks:
            return b""  # EOF: the deadline in read_until decides
        return self._chunks.pop(0)

    def close(self) -> None:
        self.closed = True


def connect(chunks: list[bytes]) -> tuple[TelnetConsole, FakeWire]:
    wire = FakeWire(chunks)
    return TelnetConsole("console.local", 12345, _sock=wire), wire


# ------------------------------------------------------- _filter_iac (pure)
def test_filter_iac_pass_through() -> None:
    """Plain data with no IAC anywhere: bytes decode, no replies."""
    assert _filter_iac(b"Spring login: \r\n") == ("Spring login: \r\n", b"")
    assert _filter_iac(b"") == ("", b"")


def test_filter_iac_strips_option_commands_and_answers_them() -> None:
    """DO/DONT/WILL/WONT never reach the data stream; DO of an option
    we implement answers WILL (ECHO/SGA), everything else WONT/DONT."""
    data = (b"a"
            + bytes((IAC, DO, ECHO)) + b"b"
            + bytes((IAC, DO, SGA)) + b"c"
            + bytes((IAC, DO, 42)) + b"d"
            + bytes((IAC, DONT, 7)) + b"e"
            + bytes((IAC, WILL, 7)) + b"f"
            + bytes((IAC, WONT, 7)) + b"g")
    text, replies = _filter_iac(data)
    assert text == "abcdefg"
    assert replies == (bytes((IAC, WILL, ECHO))
                       + bytes((IAC, WILL, SGA))
                       + bytes((IAC, WONT, 42))
                       + bytes((IAC, DONT, 7))
                       + bytes((IAC, DONT, 7))
                       + bytes((IAC, DONT, 7)))
    # no control byte survives into the text
    assert "\xff" not in text


def test_filter_iac_skips_subnegotiation_block() -> None:
    """IAC SB … IAC SE is consumed whole; its payload never decodes
    into the text and it produces no reply."""
    data = b"pre" + bytes((IAC, SB, 24, 1, 2, 3, IAC, SE)) + b"post"
    text, replies = _filter_iac(data)
    assert text == "prepost"
    assert replies == b""
    # the subnegotiation option byte (24) must not leak
    assert "\x18" not in text


def test_filter_iac_escapes_a_doubled_iac_as_a_literal() -> None:
    """IAC IAC is the escaped 0xFF data byte, not a command: it stays
    in the stream (decoded UTF-8 turns the raw 0xFF into U+FFFD) and
    earns no reply — the point is that it is DATA, not a command."""
    text, replies = _filter_iac(b"x" + bytes((IAC, IAC)) + b"y")
    assert text == "x\ufffdy"
    assert replies == b""


def test_filter_iac_drops_an_incomplete_tail_but_parts_reports_it() -> None:
    """The PURE helper keeps the complete-buffer contract (an
    incomplete trailing command is dropped); ``_filter_iac_parts``
    additionally reports that tail so the client can buffer it."""
    # lone IAC at the end
    assert _filter_iac(b"ab" + bytes((IAC,))) == ("ab", b"")
    assert _filter_iac_parts(b"ab" + bytes((IAC,))) == ("ab", b"", b"\xff")
    # IAC + option opcode without the option byte
    assert _filter_iac(b"ab" + bytes((IAC, DO))) == ("ab", b"")
    text, replies, tail = _filter_iac_parts(b"ab" + bytes((IAC, DO)))
    assert (text, replies) == ("ab", b"")
    assert tail == bytes((IAC, DO))
    # unterminated subnegotiation: everything after IAC SB is held
    text, replies, tail = _filter_iac_parts(
        b"ab" + bytes((IAC, SB, 24, 1)) + b"cd")
    assert (text, replies) == ("ab", b"")
    assert tail == bytes((IAC, SB, 24, 1)) + b"cd"
    # a complete buffer ends on the boundary: no tail at all
    assert _filter_iac_parts(b"abc") == ("abc", b"", b"")
    assert _filter_iac_parts(bytes((IAC, DO, ECHO))) == ("", bytes((IAC, WILL, ECHO)), b"")


# ------------------------------------------------------- read_until (wire)
def test_connect_sends_the_handshake_and_sets_a_read_timeout() -> None:
    _client, wire = connect([])
    assert wire.sent == [HANDSHAKE]
    assert wire.timeout == 1.0


def test_read_until_returns_the_landmark_line() -> None:
    client, wire = connect([b"Spring-Taylor-ec01 login: "])
    line = client.read_until("login:", timeout=1.0)
    assert line == "Spring-Taylor-ec01 login:"
    # only the handshake left the client: the filter answered nothing
    assert wire.sent == [HANDSHAKE]


def test_read_until_answers_a_negotiation_offer() -> None:
    """An in-band ``IAC DO ECHO`` is answered (IAC WILL ECHO) and never
    appears in the returned text."""
    client, wire = connect([bytes((IAC, DO, ECHO)) + b"login: "])
    line = client.read_until("login:", timeout=1.0)
    assert line == "login:"
    assert "\x01" not in line
    assert wire.sent == [HANDSHAKE, bytes((IAC, WILL, ECHO))]


def test_read_until_raises_a_timeout_deadline_with_last_output() -> None:
    """No landmark before the deadline -> TimeoutError naming the
    pattern and carrying the last console output (the raw tail the
    ecv_register stage must redact before recording)."""
    client, _wire = connect([b"booting...\n"])
    with pytest.raises(TimeoutError) as excinfo:
        client.read_until("login:", timeout=0.05)
    message = str(excinfo.value)
    assert "login:" in message
    assert "booting..." in message


def test_read_until_deadline_is_honoured_when_the_wire_is_silent() -> None:
    """An EOF/silent wire (recv returns b'') still trips the deadline
    instead of looping forever."""
    client, _wire = connect([])  # every recv() answers EOF at once
    with pytest.raises(TimeoutError):
        client.read_until("Password:", timeout=0.05)


def test_reads_consume_no_stale_prompt_rematch() -> None:
    """[2026-12-08 live evidence] a read CONSUMES what it returns: a
    second read must never re-match the prompt the first one already
    returned (the old line-slice semantics left it in the buffer, so
    the live stage matched yesterday's prompt and parsed its own
    echoes while the real command output sat unread)."""
    client, _wire = connect([b"silverpeak-x # \n"])
    first = client.read_until(" #", timeout=1.0)
    assert first == "silverpeak-x #"
    with pytest.raises(TimeoutError):
        client.read_until(" #", timeout=0.05)


def test_read_span_keeps_multi_line_command_output() -> None:
    """A command reply spans many lines (fields above the prompt): the
    read returns the WHOLE span, not just the prompt's line — the live
    registration verify false-negatived on exactly this (the tag was
    set on the box; the parser only ever saw the prompt line)."""
    client, _wire = connect([
        b"Account Key:\t\txxxx\n"
        b"Appliance Site Name:\tORO1-EC01\n"
        b"silverpeak-x # \n",
    ])
    span = client.read_until_any(["> ", " #"], timeout=1.0)
    assert "ORO1-EC01" in span
    assert "Account Key" in span
    assert " #" in span


@pytest.mark.parametrize(("options", "expected"), [
    ({}, "node #"),
    ({"preserve_leading": False}, "node #"),
    ({"preserve_leading": True}, "\r\n  node #"),
])
def test_read_until_any_preserves_leading_only_when_requested(
        options: dict[str, bool], expected: str) -> None:
    client, _wire = connect([b"\r\n  node # "])
    assert client.read_until_any([" #"], timeout=1.0, **options) == expected


# ------------------------------------------- chunk-split IAC sequences
def test_iac_option_split_across_two_chunks_is_reassembled() -> None:
    """The chunk boundary lands INSIDE a command: ``IAC DO`` in chunk
    one, its option byte in chunk two.  The instance tail buffer must
    reassemble it — the option byte is consumed as the option (a reply
    goes out), never emitted as data, and the command is never lost."""
    client, wire = connect([
        b"login: " + bytes((IAC, DO)),     # chunk 1 ends mid-command
        bytes((ECHO,)) + b"password: ",    # chunk 2 opens with the option
    ])
    line = client.read_until("password:", timeout=1.0)
    assert line == "login: password:"
    assert "\x01" not in line            # ECHO=1 never became data
    assert wire.sent == [HANDSHAKE, bytes((IAC, WILL, ECHO))]
    # the buffered tail was consumed, not left pending
    assert client._iac_tail == b""


def test_subnegotiation_split_across_two_chunks_is_reassembled() -> None:
    """``IAC SB …`` in chunk one, ``IAC SE`` in chunk two: the block is
    skipped whole and the data after SE survives."""
    client, wire = connect([
        b"abc" + bytes((IAC, SB, 24, 1, 2)),   # subnegotiation unterminated
        bytes((IAC, SE)) + b"def",
    ])
    line = client.read_until("def", timeout=1.0)
    assert line == "abcdef"
    assert "\x18" not in line            # the SB option byte never leaked
    assert wire.sent == [HANDSHAKE]      # subnegotiation earns no reply
    assert client._iac_tail == b""


def test_lone_iac_split_across_two_chunks_is_an_escaped_literal() -> None:
    """A bare ``IAC`` at the chunk end is the first half of an escaped
    ``IAC IAC`` literal: it must wait for the next chunk, not be
    dropped or turned into a replacement character."""
    client, _wire = connect([
        b"ab" + bytes((IAC,)),           # chunk 1 ends on a lone IAC
        bytes((IAC,)) + b"cd",           # chunk 2 completes the literal
    ])
    # read until the full text is in the buffer
    line = client.read_until("cd", timeout=1.0)
    # the two IAC bytes are one escaped 0xFF DATA byte (UTF-8 decoding
    # maps the raw 0xFF to U+FFFD), not a dropped/replaced command
    assert line == "ab\ufffdcd"


def test_iac_tail_never_accumulates_past_the_cap() -> None:
    """A never-terminated subnegotiation block must not grow the
    instance tail without bound (the cap falls back to the old drop)."""
    from pipeline.telnet_console import _MAX_IAC_TAIL

    client, _wire = connect([
        b"start\n" + bytes((IAC, SB)) + b"x" * (_MAX_IAC_TAIL + 100),
    ])
    with pytest.raises(TimeoutError):
        client.read_until("never", timeout=0.05)
    assert len(client._iac_tail) <= _MAX_IAC_TAIL


# ------------------------------------------------------------ send / close
def test_send_line_is_crlf_terminated_and_close_is_idempotent() -> None:
    client, wire = connect([])
    client.send_line("admin")
    assert wire.sent == [HANDSHAKE, b"admin\r\n"]
    client.close()
    client.close()          # close is best-effort, never raises
    assert wire.closed is True


def test_read_span_preserves_the_trailing_prompt_space() -> None:
    """[ALP1 2026-12-09 live evidence] the operator prompt is
    ``silverpeak-9341c8 > `` — the stage's ``'> ' in first`` adopt test
    needs the trailing space the pattern consumed.  ``span.strip()``
    ate it, the adopt test failed, and the live stage fell into the
    credential branch at an ALREADY-AUTHENTICATED console (sending
    'admin' as a command).  The span keeps everything from its first
    printable char through the end of the pattern."""
    client, _wire = connect(
        [b"\x1b]0;alpharetta-taylor-ecv01\x07\r\r\n"
         b"\rsilverpeak-9341c8 > "])
    first = client.read_until_any(["login:", "> ", " #"], timeout=1.0)
    assert first.endswith("silverpeak-9341c8 > ")
    assert "> " in first                 # the adopt test, live shape
    assert "login:" not in first


def test_show_read_continues_after_banner_with_shared_budget(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from pipeline.stages import mac_assign

    addresses = {
        "lan0": "52:01:00:01:16:01",
        "mgmt0": "52:01:00:01:16:00",
        "wan0": "52:01:00:01:16:02",
        "wan1": "52:01:00:01:16:03",
    }

    def block(name: str) -> str:
        return f"Interface {name} state\r\n   HW address: {addresses[name]}\r\n"

    client, wire = connect([
        b"silverpeak-0b18dc # ",
        ("show interfaces\r\n" + block("lan0")
         + "License reference # 1\r\n").encode(),
        ("".join(block(name) for name in ("mgmt0", "wan0", "wan1"))
         + "silverpeak-0b18dc # ").encode(),
    ])
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(mac_assign, "time",
                        SimpleNamespace(monotonic=lambda: clock.now))
    read = client.read_until_any
    budgets: list[float] = []

    def timed_read(patterns: list[str], timeout: float, **kwargs: bool) -> str:
        budgets.append(timeout)
        text = read(patterns, timeout, **kwargs)
        clock.now += 37.0
        return text

    monkeypatch.setattr(client, "read_until_any", timed_read)
    client.send_line("show interfaces")
    raw = mac_assign._read_show(
        client, "ec01", 34655, "verify", expected_hosts=("SAN1-ec01",))

    assert mac_assign._parse_show_interfaces(raw, tuple(addresses)) == addresses
    assert "License reference #" in raw
    assert raw.endswith("silverpeak-0b18dc #")
    assert wire.sent == [HANDSHAKE, b"show interfaces\r\n"]
    assert budgets == [180.0, 143.0, 106.0]
    assert not wire._chunks


def test_show_read_preserves_line_separator_after_false_prompt(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from pipeline.stages import mac_assign

    addresses = {
        "lan0": "52:01:00:01:16:01",
        "mgmt0": "52:01:00:01:16:00",
        "wan0": "52:01:00:01:16:02",
        "wan1": "52:01:00:01:16:03",
    }
    dump = "show interfaces\r\n" + "".join(
        f"Interface {name} state\r\n   HW address: {address}\r\n"
        for name, address in addresses.items()
    ) + "License reference #"
    client, wire = connect([
        dump.encode(),
        b"\r\nSAN1-ec01 # ",
    ])
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(mac_assign, "time",
                        SimpleNamespace(monotonic=lambda: clock.now))
    read = client.read_until_any
    budgets: list[float] = []

    def timed_read(patterns: list[str], timeout: float, **kwargs: bool) -> str:
        budgets.append(timeout)
        assert len(budgets) <= 2, "unexpected read after final prompt"
        text = read(patterns, timeout, **kwargs)
        clock.now += 37.0
        return text

    monkeypatch.setattr(client, "read_until_any", timed_read)
    client.send_line("show interfaces")
    raw = mac_assign._read_show(
        client, "ec01", 34655, "verify", expected_hosts=("SAN1-ec01",))

    assert raw == dump + "\r\nSAN1-ec01 #"
    assert mac_assign._parse_show_interfaces(raw, tuple(addresses)) == addresses
    assert wire.sent == [HANDSHAKE, b"show interfaces\r\n"]
    assert budgets == [180.0, 143.0]
    assert not wire._chunks


def test_prompt_probe_continues_through_split_telnet_negotiation() -> None:
    from pipeline.stages.ecv_register import read_until_terminal_prompt

    client, wire = connect([
        b"Documentation login:",
        bytes((IAC, DO)),
        bytes((ECHO,)),
        b" unavailable\r\nnode login: ",
    ])

    text = read_until_terminal_prompt(client, ["login:"], 1.0,
                                      expected_hosts=["node"])

    assert text == "Documentation login: unavailable\r\nnode login:"
    assert client._buf == " "
    assert wire.sent == [HANDSHAKE, bytes((IAC, WILL, ECHO))]
    assert not wire._chunks


def test_prompt_probe_retries_early_timeout_before_accepting_prompt(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from pipeline.stages.ecv_register import read_until_terminal_prompt

    monkeypatch.setattr(telnet_console, "_PROMPT_QUIET_WINDOW_S", 0.2)

    class DelayedWire(FakeWire):
        def __init__(self) -> None:
            super().__init__([
                b"Documentation login:",
                b" unavailable\r\nnode login: ",
            ])
            self.probed = False

        def recv(self, size: int) -> bytes:
            if len(self._chunks) == 1 and not self.probed:
                self.probed = True
                time.sleep(0.06)
                raise TimeoutError("early timeout")
            return super().recv(size)

    wire = DelayedWire()
    client = TelnetConsole("console.local", 12345, _sock=wire)

    text = read_until_terminal_prompt(client, ["login:"], 1.0,
                                      expected_hosts=["node"])

    assert text == "Documentation login: unavailable\r\nnode login:"
    assert client._buf == " "
    assert not wire._chunks
    assert wire.sent == [HANDSHAKE]
    assert wire.timeout == 1.0


@pytest.mark.parametrize(("timeout", "quiet_duration"), [(0.08, 0.08), (2.0, 0.5)])
def test_prompt_probe_waits_for_quiet_or_caller_deadline(
        monkeypatch: pytest.MonkeyPatch, timeout: float,
        quiet_duration: float) -> None:
    from pipeline.stages.ecv_register import read_until_terminal_prompt

    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(telnet_console, "time",
                        SimpleNamespace(monotonic=lambda: clock.now))

    class EarlyTimeoutWire(FakeWire):
        def __init__(self) -> None:
            super().__init__([b"node login:"])
            self.probe_timeouts: list[float] = []

        def recv(self, size: int) -> bytes:
            if self._chunks:
                return super().recv(size)
            assert self.timeout is not None
            self.probe_timeouts.append(self.timeout)
            clock.now += min(0.03, self.timeout)
            raise TimeoutError("early timeout")

    wire = EarlyTimeoutWire()
    client = TelnetConsole("console.local", 12345, _sock=wire)

    assert read_until_terminal_prompt(
        client, ["login:"], timeout,
        expected_hosts=["node"]) == "node login:"
    assert clock.now == pytest.approx(100.0 + quiet_duration)
    assert wire.probe_timeouts[0] == pytest.approx(quiet_duration)
    assert len(wire.probe_timeouts) > 1
    assert wire.timeout == 1.0


@pytest.mark.parametrize("chunks", [
    [b"Documentation login:\r\nnode login: "],
    [b"Documentation login:", b"\r\nnode login: "],
    [b"Documentation login: \t\r\nnode login: "],
])
def test_prompt_probe_skips_completed_banner_line(chunks: list[bytes]) -> None:
    from pipeline.stages.ecv_register import read_until_terminal_prompt

    client, wire = connect(chunks)

    text = read_until_terminal_prompt(client, ["login:"], 1.0,
                                      expected_hosts=["node"])

    assert text == b"".join(chunks).decode().removesuffix(" ")
    assert client._buf == " "
    assert not wire._chunks


def test_prompt_probe_rejects_fragment_whose_continuation_outlives_quiet_window(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from pipeline.stages.ecv_register import read_until_terminal_prompt

    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(telnet_console, "time",
                        SimpleNamespace(monotonic=lambda: clock.now))

    class StallWire(FakeWire):
        def __init__(self) -> None:
            super().__init__([b"Documentation login:",
                              b" unavailable\r\nnode login: "])
            self.stalled = False

        def recv(self, size: int) -> bytes:
            if len(self._chunks) == 1 and not self.stalled:
                self.stalled = True
                clock.now += 0.7
                raise TimeoutError("stall")
            return super().recv(size)

    wire = StallWire()
    client = TelnetConsole("console.local", 12345, _sock=wire)

    text = read_until_terminal_prompt(client, ["login:"], 2.0,
                                      expected_hosts=["node"])

    assert text == "Documentation login: unavailable\r\nnode login:"
    assert wire.stalled
    assert clock.now >= 100.0 + 0.7


def test_prompt_probe_ignores_wrong_host_prompt_until_expected_host() -> None:
    from pipeline.stages.ecv_register import read_until_terminal_prompt

    client, wire = connect([b"other-host login: ", b"\r\nnode login: "])

    text = read_until_terminal_prompt(client, ["login:"], 1.0,
                                      expected_hosts=["node"])

    assert text == "other-host login: \r\nnode login:"
    assert not wire._chunks


@pytest.mark.parametrize(("line", "expected_hosts", "appliance", "matches"), [
    ("Other-Site-ec01 login:", ("Spring-Taylor-ec01",), "ec01", False),
    ("Other-Site-ec01 #", ("Spring-Taylor-ec01",), "ec01", False),
    ("Spring-Taylor-ec01 login:", ("Spring-Taylor-ec01",), "ec01", True),
    ("Other-Site-ec01 login:", (), "ec01", True),
])
def test_prompt_line_matches_uses_exact_host_when_supplied(
        line: str, expected_hosts: tuple[str, ...], appliance: str,
        matches: bool) -> None:
    from pipeline.stages.ecv_register import prompt_line_matches

    assert prompt_line_matches(line, expected_hosts, appliance) is matches


def test_prompt_probe_rejects_appliance_suffix_until_expected_host() -> None:
    from pipeline.stages.ecv_register import read_until_terminal_prompt

    client, wire = connect([
        b"Other-Site-ec01 login: ",
        b"\r\nSpring-Taylor-ec01 login: ",
    ])

    text = read_until_terminal_prompt(
        client, ["login:"], 1.0,
        expected_hosts=["Spring-Taylor-ec01"], appliance="ec01")

    assert text == "Other-Site-ec01 login: \r\nSpring-Taylor-ec01 login:"
    assert client._buf == " "
    assert not wire._chunks
