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

from types import SimpleNamespace

import pytest

from pipeline.stages import vex_console_apply as vca

CTX = SimpleNamespace(name="Lab", code="LAB1", vex_hostname="Lab-vEX", mist_org_id="org")
SHELL = "root@:~ # "
OPERATIONAL = "root@lab-vex> "
CONFIG = "root@lab-vex# "

BLOB = [
    "set system services outbound-ssh client mist device-id \"org.020004000001\"",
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
        elif line.startswith("run show "):
            self.buf += self._show(line)
        elif line.startswith("show configuration"):
            self.buf += "syntax error.\r\n"
        elif line == "exit":
            dev.mode = "operational"

    def _show(self, line: str) -> str:
        if "device-id" not in line:
            return ""
        hits = [c for c in self.device.committed if "device-id" in c]
        return "".join(c + "\r\n" for c in hits)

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
    for name in ("BURST_DELAY_S", "SETTLE_SHORT_S", "SETTLE_LONG_S", "SETTLE_COMMIT_S",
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
    result = vca._drive_console(CTX, "h", 1, list(BLOB))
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
        vca._drive_console(CTX, "h", 1, list(BLOB))
    assert "no outbound-ssh client" in str(excinfo.value)


def test_each_long_secret_line_rides_its_own_session(monkeypatch) -> None:
    device = FakeDevice(mode="operational")
    opened = wire(monkeypatch, device)
    vca._drive_console(CTX, "h", 1, list(BLOB))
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
    vca._drive_console(CTX, "h", 1, list(BLOB))
    assert device.mode != "config", "a dangling edit buffer invites a re-paste"

TARGET = "020004000001"
OTHER = "020004000002"


@pytest.mark.parametrize("value", ["other.020004000001", "org.invalid", "org.000000000000"])
def test_foreign_or_bad_id_is_rejected(value):
    with pytest.raises(ValueError) as exc:
        vca._device_id(BLOB[0].replace("org." + TARGET, value), "org")
    assert value not in str(exc.value)


def test_readback_distinguishes_pending_empty_and_error():
    assert vca._device_id(BLOB[0], "org") == TARGET
    assert vca._device_id(BLOB[0].replace("." + TARGET, ""), "org") == ""
    assert vca._device_id("[edit]\nroot#", "org") is None
    for reply in ("syntax error.", BLOB[0] + "\n" + BLOB[0]):
        with pytest.raises(ValueError):
            vca._device_id(reply, "org")


def test_duplicate_wrapper_processes_are_one_console(monkeypatch):
    wrapper = "/opt/unetlab/wrappers/qemu_wrapper -C 56721 -D 5 -t Lab-vEX -F x"
    output = "\n".join([
        wrapper,
        wrapper,
        wrapper,
        "sh -c -- TAG=T2D5- chroot . qemu-system-x86_64",
        "/opt/qemu-5.2.0/bin/qemu-system-x86_64 -name Lab-vEX",
    ])
    monkeypatch.setattr(vca, "ssh_exec", lambda cmd: (0, output, ""))
    assert vca._discover_port(CTX) == 56721


def test_distinct_ports_for_exact_console_name_are_refused(monkeypatch):
    output = "-t Lab-vEX -C 56721\n-t Lab-vEX -C 56722\n"
    monkeypatch.setattr(vca, "ssh_exec", lambda cmd: (0, output, ""))
    with pytest.raises(ValueError) as exc:
        vca._discover_port(CTX)
    assert "Lab-vEX" in str(exc.value)
    assert "56721" in str(exc.value)
    assert "56722" in str(exc.value)


def test_no_exact_console_name_points_to_eve_start(monkeypatch):
    monkeypatch.setattr(
        vca, "ssh_exec", lambda cmd: (0, "-t OtherLab-vEX -C 56721\n", ""))
    with pytest.raises(ValueError, match="not running: run eve_start first"):
        vca._discover_port(CTX)


def test_different_console_name_sharing_port_is_ignored(monkeypatch):
    output = "-t OtherLab-vEX -C 56721\n-t Lab-vEX -C 56721\n"
    monkeypatch.setattr(vca, "ssh_exec", lambda cmd: (0, output, ""))
    assert vca._discover_port(CTX) == 56721


class Inventory:
    def __init__(self, rows):
        self.rows = rows
        self.writes = []

    def call(self, stage, provider, method, path, **kwargs):
        if method == "GET":
            if path.endswith("/sites"):
                return [{"name": "Lab", "id": "site"}]
            if path.endswith("/outbound_ssh_cmd"):
                return {"cmd": "\n".join(BLOB)}
            assert path.endswith("/inventory")
            return self.rows
        self.writes.append(kwargs["json"])
        if path.endswith("/inventory"):
            assert kwargs["json"]["macs"] == [TARGET]
            self.rows[-1]["site_id"] = "site"
        else:
            assert path.endswith(TARGET)
            self.rows[-1].update(name="Lab-vEX", connected=True)


def prepare(monkeypatch, committed):
    from pipeline.stages import eve_lab
    monkeypatch.setattr(eve_lab, "_ssh_env", lambda: ("h", "u", "k"))
    monkeypatch.setattr(vca, "_discover_port", lambda ctx: 1)
    monkeypatch.setattr(vca, "_ensure_managed", lambda *args: False)
    monkeypatch.setattr(vca, "COLD_ROW_POLL_BUDGET_S", 0)
    monkeypatch.setattr(vca, "POLL_BUDGET_S", 0)
    generation = {
        "node_id": "5", "node_uuid": "generation-uuid",
        "node_firstmac": "520100050000",
        "trunk_neighbours": {"ge-0/0/0": "Lab-EC01",
                             "ge-0/0/1": "Lab-EC02"},
        "source": "LAB1.unl", "observed_at": "test",
    }
    monkeypatch.setattr(vca, "_generation_evidence",
                        lambda ctx, io: generation)
    monkeypatch.setattr(vca, "_write_adoption_proof",
                        lambda *args, **kwargs: {"proved": True})
    device = FakeDevice()
    device.committed = list(committed)
    wire(monkeypatch, device)
    return device


@pytest.mark.parametrize("retry", [True, False])
def test_console_id_wins_over_inventory_order(monkeypatch, retry):
    device = prepare(monkeypatch, BLOB if retry else [])
    io = Inventory([dict(model="VJUNOS", mac=OTHER),
                    dict(model="VJUNOS", mac="02:00:04:00:00:01")])
    result = vca._execute(CTX, io)
    assert result["mac"] == TARGET and len(io.writes) == 2
    assert ("commit" in device.lines) == (not retry)
    assert "run show configuration | display set | match device-id" in device.lines


@pytest.mark.parametrize("rows", [
    [dict(model="VJUNOS", mac=OTHER)],
    [dict(model="VJUNOS", mac=TARGET)] * 2,
    [dict(model="VJUNOS", mac=TARGET, site_id="elsewhere")],
    [dict(model="VJUNOS", mac=TARGET, name="Other-vEX")],
    [dict(model="EC-V", mac=TARGET)],
])
def test_no_mist_writes_without_unique_ownership(monkeypatch, rows):
    prepare(monkeypatch, BLOB)
    io = Inventory(rows)
    with pytest.raises(ValueError):
        vca._execute(CTX, io)
    assert not io.writes


def test_pending_id_does_not_claim_the_only_row(monkeypatch):
    device = prepare(monkeypatch, [BLOB[0].replace("." + TARGET, "")])
    io = Inventory([dict(model="VJUNOS", mac=OTHER)])
    with pytest.raises(ValueError, match="no verified"):
        vca._execute(CTX, io)
    assert not io.writes and "commit" not in device.lines

def test_interrupted_assignment_requires_same_console_before_rename(monkeypatch):
    prepare(monkeypatch, BLOB)
    io = Inventory([dict(model="VJUNOS", mac=OTHER, site_id="site")])
    with pytest.raises(ValueError, match="differs"):
        vca._execute(CTX, io)
    assert not io.writes


def test_bootstrap_id_can_settle_without_a_second_commit(monkeypatch):
    device = prepare(monkeypatch, [BLOB[0].replace("." + TARGET, "")])
    monkeypatch.setattr(vca, "COLD_ROW_POLL_BUDGET_S", 5)
    monkeypatch.setattr(vca, "POLL_INTERVAL_S", 0)
    original = vca._drive_console
    def settle(*args):
        result = original(*args)
        device.committed = list(BLOB)
        return result
    monkeypatch.setattr(vca, "_drive_console", settle)
    io = Inventory([dict(model="VJUNOS", mac=TARGET)])
    assert vca._execute(CTX, io)["mac"] == TARGET
    assert "commit" not in device.lines
