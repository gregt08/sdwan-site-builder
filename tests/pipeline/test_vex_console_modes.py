"""Console-mode tests for ``vex_console_apply``.

The stage's console layer is a MODE state machine, and these tests model
the tty the way the live boxes behave: three contexts, three prompts::

    root@:~ #          FreeBSD shell        (set = bash builtin: silent no-op)
    root@lab-vex>      operational mode
    root@lab-vex#      configuration mode

Written after TST2/TST3 (2026-12-13): the old implementation waited for
the character ``#``, so the SHELL prompt satisfied every gate, the whole
preconfig was typed into bash (where ``set`` is a builtin that succeeds
silently and ``commit`` is "command not found"), and the stage reported
``commit ok`` on a box holding no configuration — which then never
phoned home and failed 600 s later as "no NEW vJUNOS row".
"""

from __future__ import annotations

import pytest

from pipeline.stages import vex_console_apply as vca

SHELL = "root@:~ # "
OPERATIONAL = "root@lab-vex> "
CONFIG = "root@lab-vex# "

BLOB = [
    "set system services outbound-ssh client mist device-id \"org.mac\"",
    "set system services outbound-ssh client mist services netconf",
    "set system services outbound-ssh client mist secret \"x\"",
]


class FakeDevice:
    """One vJunos box: mode, staged config, committed config."""

    def __init__(self, mode: str = "shell", *, honours_config: bool = True):
        self.mode = mode
        self.staged: list[str] = []
        self.committed: list[str] = []
        self.honours_config = honours_config
        self.lines: list[str] = []

    @property
    def prompt(self) -> str:
        return {"shell": SHELL, "operational": OPERATIONAL,
                "config": CONFIG}[self.mode]


class FakeSession:
    """A console attachment: prompt-after-every-line, like a real tty."""

    def __init__(self, device: FakeDevice):
        self.device = device
        self.buf = device.prompt
        self.closed = False

    # ------------------------------------------------------------- writes
    def send_line(self, text: str) -> None:
        # burst-typed lines arrive via send_text and are terminated here
        pending, self.pending = getattr(self, "pending", ""), ""
        line = (pending + text).strip()
        self.device.lines.append(line)
        if not pending:
            self.buf += text + "\r\n"
        else:
            self.buf += "\r\n"
        self._handle(line)
        self.buf += self.device.prompt

    def send_text(self, text: str) -> None:
        """Raw chunks: echoed, but the command is only run when terminated."""
        self.pending = getattr(self, "pending", "") + text
        self.buf += text

    def _handle(self, line: str) -> None:
        dev = self.device
        if dev.mode == "shell":
            if line == "cli":
                dev.mode = "operational"
            elif line.startswith("show "):
                self.buf += "bash: show: command not found\r\n"
            # every other line is bash's `set` builtin: silent success
            return
        if dev.mode == "operational":
            if line == "configure":
                dev.mode = "config"
                self.buf += "Entering configuration mode\r\n\r\n[edit]\r\n"
            elif line == "exit":
                dev.mode = "shell"
            elif line == "cli":
                self.buf += "unknown command: cli\r\n"
            elif line.startswith("show "):
                self.buf += self._show(line)
            return
        # configuration mode
        if line.startswith(("set ", "delete ")):
            if dev.honours_config:
                dev.staged.append(line)
        elif line == "commit check":
            pass
        elif line == "commit":
            dev.committed.extend(dev.staged)
            dev.staged = []
            self.buf += "commit complete\r\n"
        elif line.startswith("show "):
            self.buf += self._show(line)
        elif line == "exit":
            dev.mode = "operational"

    def _show(self, line: str) -> str:
        if "outbound" not in line:
            return ""
        hits = [c for c in self.device.committed if "outbound-ssh" in c]
        return "".join(c[len("set "):] + "\r\n" for c in hits)

    # -------------------------------------------------------------- reads
    def drain(self, window: float) -> str:
        out, self.buf = self.buf, ""
        return out

    def read_until_any(self, patterns: list[str], timeout: float) -> str:
        best: tuple[int, str] | None = None
        for pattern in patterns:
            index = self.buf.find(pattern)
            if index != -1 and (best is None or index < best[0]):
                best = (index, pattern)
        if best is None:
            raise TimeoutError(f"console never showed any of {patterns!r}")
        end = best[0] + len(best[1])
        span, self.buf = self.buf[:end], self.buf[end:]
        return span.lstrip()

    def read_until(self, pattern: str, timeout: float) -> str:
        return self.read_until_any([pattern], timeout)

    def close(self) -> None:
        self.closed = True


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    """The stage's live pacing (2-8 s settles) is not what is under test."""
    for name in ("SETTLE_SHORT_S", "SETTLE_LONG_S", "SETTLE_COMMIT_S",
                 "CONSOLE_READ_TIMEOUT_S", "CONSOLE_OPEN_RETRY_S"):
        monkeypatch.setattr(vca, name, 0.0, raising=False)
    # a POSITIVE budget: zero would skip the mode loop entirely
    monkeypatch.setattr(vca, "MODE_PROMPT_TIMEOUT_S", 5.0, raising=False)
    monkeypatch.setattr(vca, "CONSOLE_OPEN_ATTEMPTS", 1, raising=False)
    monkeypatch.setattr(vca, "_root_auth_hash", lambda: "FAKEHASH")


def wire(monkeypatch, device: FakeDevice) -> list[FakeSession]:
    opened: list[FakeSession] = []

    def fake_open(host, port, **kwargs):
        session = FakeSession(device)
        opened.append(session)
        return session

    monkeypatch.setattr(vca, "open_console", fake_open)
    return opened


# --------------------------------------------------------------- mode model
def test_a_hostnameless_box_prompts_without_the_at_sign() -> None:
    """Live TST3: no hostname set, so the prompts are just root> / root#."""
    assert vca.prompt_mode("root> ") == vca.MODE_OPERATIONAL
    assert vca.prompt_mode("root# ") == vca.MODE_CONFIG
    assert vca.prompt_mode("root@:~ # ") == vca.MODE_SHELL


def test_enter_mode_walks_from_a_bare_operational_prompt(monkeypatch) -> None:
    device = FakeDevice(mode="operational")
    session = FakeSession(device)
    session.buf = "root> "
    vca._enter_mode(session, vca.MODE_CONFIG, host="h", port=1, step="t")
    assert device.mode == "config"


def test_the_shell_prompt_is_not_configuration_mode() -> None:
    """The bug in one line: both prompts end in '#'."""
    assert vca.prompt_mode(SHELL) == vca.MODE_SHELL
    assert vca.prompt_mode(CONFIG) == vca.MODE_CONFIG
    assert vca.prompt_mode(OPERATIONAL) == vca.MODE_OPERATIONAL


def test_the_last_prompt_in_a_block_decides_the_mode() -> None:
    text = (f"{SHELL}cli\r\n{OPERATIONAL}configure\r\n"
            "Entering configuration mode\r\n[edit]\r\n" + CONFIG)
    assert vca.prompt_mode(text) == vca.MODE_CONFIG


def test_a_block_without_a_prompt_has_no_mode() -> None:
    assert vca.prompt_mode("commit complete\r\n") is None


# ------------------------------------------------------------- mode driving
def test_enter_mode_bridges_shell_to_configuration(monkeypatch) -> None:
    device = FakeDevice(mode="shell")
    session = FakeSession(device)
    vca._enter_mode(session, vca.MODE_CONFIG, host="h", port=1, step="t")
    assert device.mode == "config"
    assert "cli" in device.lines and "configure" in device.lines


def test_enter_mode_refuses_a_tty_that_never_leaves_the_shell(
        monkeypatch) -> None:
    device = FakeDevice(mode="shell")
    session = FakeSession(device)

    def never_cli(line: str) -> None:
        session.buf += line + "\r\n" + SHELL   # cli does nothing

    session.send_line = lambda line: (device.lines.append(line),
                                      never_cli(line))[0]
    with pytest.raises(ValueError) as excinfo:
        vca._enter_mode(session, vca.MODE_CONFIG, host="h", port=1, step="t")
    assert "never reached config" in str(excinfo.value)


# ------------------------------------------------------------- the read-back
def test_drive_console_commits_from_a_fresh_shell_tty(monkeypatch) -> None:
    """TST2/TST3 regression: a brand-new box lands in the SHELL."""
    device = FakeDevice(mode="shell")
    wire(monkeypatch, device)
    result = vca._drive_console(None, "h", 1, list(BLOB))
    assert result["committed"] is True
    assert result["config_readback"] is True
    assert result["blob_lines_applied"] == len(BLOB)
    joined = "\n".join(device.committed)
    assert "device-id" in joined, "the blob never reached configuration mode"
    assert any("cli" == line for line in device.lines)
    assert any("configure" == line for line in device.lines)


def test_drive_console_fails_when_the_box_only_ran_the_lines_in_bash(
        monkeypatch) -> None:
    """A tty that reports prompts but never stages config must fail."""
    device = FakeDevice(mode="shell", honours_config=False)
    wire(monkeypatch, device)
    with pytest.raises(ValueError) as excinfo:
        vca._drive_console(None, "h", 1, list(BLOB))
    assert "no outbound-ssh client" in str(excinfo.value)


def test_each_long_secret_line_rides_its_own_session(monkeypatch) -> None:
    device = FakeDevice(mode="operational")
    opened = wire(monkeypatch, device)
    vca._drive_console(None, "h", 1, list(BLOB))
    # purge + one session for all SHORT lines (if any) + one per long line
    # + the read-back session — the burst threshold decides the split, so it
    # is read from the stage rather than restated here.
    long_lines = [line for line in BLOB
                  if vca._is_long_line(line) or vca._SECRET_LINE_RE.search(line)]
    short_lines = [line for line in BLOB if line not in long_lines]
    expected = 1 + (1 if short_lines else 0) + len(long_lines) + 1
    assert len(opened) == expected
    assert all(session.closed for session in opened)


def test_drive_console_leaves_the_tty_out_of_configuration(monkeypatch) -> None:
    device = FakeDevice(mode="shell")
    wire(monkeypatch, device)
    vca._drive_console(None, "h", 1, list(BLOB))
    assert device.mode != "config", "a dangling edit buffer invites a re-paste"
