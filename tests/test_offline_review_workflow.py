"""Offline tests for the independent Codex review launcher.

Uses local temporary git repositories, a stub `codex` executable inside the
bubblewrap sandbox, and a local stub HTTP upstream for the host-side credential
proxy; no external network or live infrastructure is touched.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "independent_codex_review.sh"
TEMPLATE = ROOT / "review" / "independent-codex-review-prompt.md"
PROXY = ROOT / "scripts" / "review_credential_proxy.py"
SCANNER = ROOT / "scripts" / "scan_review_report.py"

SYNTHETIC_TOKEN = "SYNTHETIC_REVIEW_AUTH_TOKEN_must_never_enter_sandbox"
SYNTHETIC_ACCOUNT = "synthetic-account-id"

FAKE_CODEX = '''#!/usr/bin/env python3
import hashlib
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import time
import urllib.request

MODE = __MODE__
SENTINEL = __SENTINEL__
SYNTHETIC_TOKEN = __TOKEN__

args = sys.argv[1:]
prompt = sys.stdin.read()
home = pathlib.Path(os.environ["HOME"])
codex_home = pathlib.Path(os.environ["CODEX_HOME"])


def opt(flag):
    if flag in args:
        return args[args.index(flag) + 1]
    return None


def token_visible():
    for root in (home,):
        if not root.exists():
            continue
        for path in root.rglob("*"):
            try:
                if path.is_file() and SYNTHETIC_TOKEN in path.read_text(encoding="utf-8", errors="ignore"):
                    return str(path)
            except Exception:
                continue
    return None


def external_network_ok():
    try:
        s = socket.create_connection(("1.1.1.1", 443), timeout=0.5)
        s.close()
        return True
    except Exception:
        return False


def unauth_proxy_status():
    cfg = next((a for a in args if "base_url" in a and "review-proxy" in a), "")
    m = re.search(r'base_url\\s*=\\s*"([^"]+)"', cfg)
    if not m:
        return None
    url = m.group(1).rstrip("/") + "/responses"
    request = urllib.request.Request(url, data=b"{}", method="POST")
    last = "URLError"
    for _ in range(20):
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except Exception as exc:
            last = type(exc).__name__
            time.sleep(0.1)
    return last


cdir = opt("-C")
out = opt("-o")
diag = {
    "argv": args,
    "env_keys": sorted(os.environ.keys()),
    "home": os.environ.get("HOME"),
    "codex_home": os.environ.get("CODEX_HOME"),
    "cwd": os.getcwd(),
    "home_entries": sorted(p.name for p in home.iterdir()),
    "codex_home_entries": sorted(p.name for p in codex_home.iterdir()),
    "sentinel_exists": pathlib.Path(SENTINEL).exists(),
    "root_hermes_auth_exists": pathlib.Path("/root/.hermes/auth.json").exists(),
    "root_codex_exists": pathlib.Path("/root/.codex").exists(),
    "token_visible": token_visible(),
    "proxy_key": os.environ.get("REVIEW_PROXY_KEY"),
    "external_network_ok": external_network_ok(),
    "unauth_proxy_status": unauth_proxy_status(),
    "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
}
print("FAKE_CODEX_DIAG=" + json.dumps(diag), file=sys.stderr)

if "--ephemeral" not in args or opt("--sandbox") != "read-only" or out is None or cdir is None:
    sys.stderr.write("unexpected invocation flags\\n")
    sys.exit(9)
if not any("review-proxy" in a and "base_url" in a for a in args):
    sys.stderr.write("missing proxy provider config\\n")
    sys.exit(10)

head = subprocess.check_output(["git", "-C", cdir, "rev-parse", "HEAD"], text=True).strip()
mbase = re.search(r"Base SHA:\\s*([0-9a-f]{40})", prompt)
base = mbase.group(1) if mbase else ""

if MODE == "fail":
    sys.stderr.write("simulated codex failure\\n")
    sys.exit(1)
if MODE == "fail_secret":
    sys.stderr.write("simulated failure with leaked ghp_" + "B" * 36 + "\\n")
    sys.exit(1)
if MODE == "empty":
    pathlib.Path(out).write_text("", encoding="utf-8")
    sys.exit(0)

if MODE == "pass":
    body = (
        "VERDICT: PASS\\n\\n## Summary\\nFixture review.\\n\\n"
        "## Findings\\nNone.\\n\\n## Tests run or missing\\nNot run in fixture.\\n\\n"
        "## Residual risks\\nNone.\\n\\n## Reviewed revision\\n"
        f"Head: {head}\\nDiff range: {base}..{head}\\n"
    )
elif MODE == "findings":
    body = (
        "VERDICT: FINDINGS\\n\\n## Summary\\nFixture findings.\\n\\n"
        "## Findings\\n### Finding 1: Fixture issue\\n"
        "- Severity: low\\n- Location: target.txt:1\\n"
        "- Evidence: fixture evidence\\n- Reproduction: open target.txt\\n"
        "- Impact: fixture impact\\n- Suggested correction: fixture correction\\n\\n"
        "## Tests run or missing\\nNone.\\n\\n## Residual risks\\nNone.\\n\\n"
        "## Reviewed revision\\n"
        f"Head: {head}\\nDiff range: {base}..{head}\\n"
    )
elif MODE == "secret":
    body = f"VERDICT: PASS\\n\\nLeaked ghp_{'A' * 36}\\n\\n## Reviewed revision\\n{head}\\n"
elif MODE == "missing_verdict":
    body = "## Summary\\nNo verdict line here.\\n"
elif MODE == "lowercase_verdict":
    body = "VERDICT: pass\\n\\n## Summary\\nx\\n## Findings\\nNone.\\n## Tests run or missing\\nNone.\\n## Residual risks\\nNone.\\n"
elif MODE == "wrong_revision":
    body = (
        "VERDICT: PASS\\n\\n## Summary\\nHead is " + head + "\\n\\n"
        "## Findings\\nNone.\\n\\n## Tests run or missing\\nNone.\\n\\n"
        "## Residual risks\\nNone.\\n\\n## Reviewed revision\\n"
        "Head: " + ("0" * 40) + "\\nDiff range: " + ("0" * 40) + ".." + ("0" * 40) + "\\n"
    )
else:
    sys.exit(11)

pathlib.Path(out).write_text(body, encoding="utf-8")
'''


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        text=True,
        capture_output=True,
    )
    return result.stdout.strip()


def _trusted_copy(tmp_path: Path) -> Path:
    """Copy workflow scripts + prompt into a trusted directory outside the repo."""
    trusted = tmp_path / "trusted"
    scripts = trusted / "scripts"
    review = trusted / "review"
    scripts.mkdir(parents=True)
    review.mkdir(parents=True)
    for name in ("independent_codex_review.sh", "scan_review_report.py", "review_credential_proxy.py"):
        shutil.copy2(ROOT / "scripts" / name, scripts / name)
    shutil.copy2(TEMPLATE, review / TEMPLATE.name)
    (scripts / "independent_codex_review.sh").chmod(0o755)
    return trusted


@pytest.fixture()
def repo(tmp_path: Path) -> tuple[Path, str, str]:
    repo_path = tmp_path / "repo"
    repo_path.mkdir()
    _git(repo_path, "init", "-q")
    _git(repo_path, "config", "user.email", "fixture@example.invalid")
    _git(repo_path, "config", "user.name", "Fixture")
    (repo_path / "target.txt").write_text("base\n", encoding="utf-8")
    _git(repo_path, "add", "target.txt")
    _git(repo_path, "commit", "-q", "-m", "base")
    base = _git(repo_path, "rev-parse", "HEAD")
    (repo_path / "target.txt").write_text("head\n", encoding="utf-8")
    _git(repo_path, "add", "target.txt")
    _git(repo_path, "commit", "-q", "-m", "head")
    head = _git(repo_path, "rev-parse", "HEAD")
    return repo_path, base, head


def _run(
    tmp_path: Path,
    repo: Path,
    base: str,
    head: str,
    mode: str = "pass",
    extra: list[str] | None = None,
    with_auth: bool = True,
    trusted: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    trusted = trusted or _trusted_copy(tmp_path)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    sentinel = home / ".env"
    sentinel.write_text("LAB_SECRET=must-not-be-visible\n", encoding="utf-8")
    codex_home = home / ".codex"
    codex_home.mkdir(exist_ok=True)
    (codex_home / "config.toml").write_text(
        '[mcp_servers.lab]\ncommand = "write-capable"\n', encoding="utf-8"
    )
    if with_auth:
        (codex_home / "auth.json").write_text(
            json.dumps(
                {
                    "auth_mode": "chatgpt",
                    "tokens": {
                        "access_token": SYNTHETIC_TOKEN,
                        "account_id": SYNTHETIC_ACCOUNT,
                    },
                }
            ),
            encoding="utf-8",
        )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "real-codex"
    fake.write_text(
        FAKE_CODEX.replace("__MODE__", repr(mode))
        .replace("__SENTINEL__", repr(str(sentinel)))
        .replace("__TOKEN__", repr(SYNTHETIC_TOKEN)),
        encoding="utf-8",
    )
    fake.chmod(0o755)
    (bin_dir / "codex").symlink_to(fake.name)
    out_dir = tmp_path / "out"
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["CODEX_HOME"] = str(codex_home)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["ORCH_PASSWORD"] = "lab-secret-must-not-leak"
    env["MIST_TOKEN"] = "lab-token-must-not-leak"
    cmd = [
        str(trusted / "scripts" / "independent_codex_review.sh"),
        "--pr",
        "236",
        "--base",
        base,
        "--head",
        head,
        "--repo",
        str(repo),
        "--out-dir",
        str(out_dir),
        "--repo-slug",
        "fixture/repo",
        *(extra or []),
    ]
    result = subprocess.run(cmd, text=True, capture_output=True, env=env)
    return result, out_dir, home


def _meta(out_dir: Path) -> dict:
    return json.loads((out_dir / "meta.json").read_text(encoding="utf-8"))


def _diag(out_dir: Path) -> dict:
    log = (out_dir / "codex.log").read_text(encoding="utf-8")
    for line in log.splitlines():
        if line.startswith("FAKE_CODEX_DIAG="):
            return json.loads(line.split("=", 1)[1])
    raise AssertionError(f"no fake-codex diagnostics in log:\n{log}")


def test_template_is_neutral_and_has_required_fields() -> None:
    text = TEMPLATE.read_text(encoding="utf-8")
    for placeholder in ("{{REPO_SLUG}}", "{{PR_NUMBER}}", "{{BASE_SHA}}", "{{HEAD_SHA}}"):
        assert placeholder in text
    for topic in (
        "device identity and ownership",
        "stale records",
        "zero-write reruns",
        "safe deletion and protected resources",
        "partial failures and recovery",
        "regression coverage",
        "one-click operation without agent intervention",
        "VERDICT",
        "Reproduction",
        "Tests run or missing",
        "Residual risks",
    ):
        assert topic in text
    assert "should flag" not in text.lower()
    assert "236" not in text and "238" not in text


def test_launcher_reviews_exact_head_in_isolated_sandbox(
    tmp_path: Path, repo: tuple[Path, str, str]
) -> None:
    repo_path, base, head = repo
    result, out_dir, home = _run(tmp_path, repo_path, base, head)
    assert result.returncode == 0, result.stderr
    meta = _meta(out_dir)
    assert meta["status"] == "completed"
    assert meta["verdict"] == "PASS"
    assert meta["base_sha"] == base
    assert meta["head_sha"] == head
    assert meta["merge_base"] == base
    assert meta["worktree_removed"] is True
    assert meta["isolation_method"] == "bubblewrap"
    assert meta["auth_isolation"] == "host-side-credential-proxy"
    assert len(meta["diff_sha256"]) == 64
    assert meta["secret_scan"] == {"status": "clean", "matches": 0, "rules": []}
    assert meta["log_secret_scan"] == {"status": "clean", "matches": 0, "rules": []}
    assert "VERDICT: PASS" in (out_dir / "report.md").read_text(encoding="utf-8")
    assert head in (out_dir / "report.md").read_text(encoding="utf-8")

    # Artifacts are private.
    for name in ("report.md", "codex.log", "meta.json", "prompt.md"):
        assert (out_dir / name).stat().st_mode & 0o077 == 0
    assert out_dir.stat().st_mode & 0o077 == 0

    prompt = (out_dir / "prompt.md").read_text(encoding="utf-8")
    assert "{{" not in prompt
    assert base in prompt and head in prompt
    assert "fixture/repo" in prompt
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()

    diag = _diag(out_dir)
    assert diag["prompt_sha256"] == prompt_sha
    assert diag["home"] == "/home/reviewer"
    assert diag["codex_home"] == "/home/reviewer/.codex"
    assert diag["cwd"] == "/work"
    assert diag["home_entries"] == [".codex", "review-output", "run-review.sh"]
    assert diag["codex_home_entries"] == []  # no auth.json inside sandbox
    assert diag["sentinel_exists"] is False
    assert diag["root_hermes_auth_exists"] is False
    assert diag["root_codex_exists"] is False
    assert diag["token_visible"] is None
    assert diag["proxy_key"] and diag["proxy_key"] != "review-proxy-dummy-key"
    assert len(diag["proxy_key"]) >= 24
    assert diag["external_network_ok"] is False
    assert diag["unauth_proxy_status"] == 403
    assert "ORCH_PASSWORD" not in diag["env_keys"]
    assert "MIST_TOKEN" not in diag["env_keys"]

    argv = diag["argv"]
    assert "--ephemeral" in argv
    assert argv[argv.index("--sandbox") + 1] == "read-only"
    assert "--ignore-user-config" in argv
    assert "--ignore-rules" in argv
    assert (home / ".codex" / "config.toml").exists()  # host file untouched

    # The source repository never received a worktree; cleanup removed the
    # sanitized temporary review repo and worktree.
    worktrees = _git(repo_path, "worktree", "list", "--porcelain")
    assert worktrees.count("worktree ") == 1
    assert not list(tmp_path.glob("independent-codex-review-wt.*"))


def test_launcher_refuses_to_run_from_inside_reviewed_repo(
    tmp_path: Path, repo: tuple[Path, str, str]
) -> None:
    repo_path, base, head = repo
    trusted = _trusted_copy(tmp_path)
    inside = repo_path / "trusted"
    shutil.copytree(trusted, inside)
    result, _out_dir, _home = _run(tmp_path, repo_path, base, head, trusted=inside)
    assert result.returncode == 2
    assert "trusted copy outside the repository" in result.stderr


def test_launcher_refuses_nonempty_output_directory(
    tmp_path: Path, repo: tuple[Path, str, str]
) -> None:
    repo_path, base, head = repo
    trusted = _trusted_copy(tmp_path)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "stale.md").write_text("old passing review\n", encoding="utf-8")
    result, _out_dir, _home = _run(tmp_path, repo_path, base, head, trusted=trusted)
    assert result.returncode == 2
    assert "output directory is not empty" in result.stderr


def test_findings_verdict_is_completed(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="findings")
    assert result.returncode == 0, result.stderr
    assert _meta(out_dir)["verdict"] == "FINDINGS"


def test_secret_report_is_quarantined_and_blocked(
    tmp_path: Path, repo: tuple[Path, str, str]
) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="secret")
    assert result.returncode == 3
    assert "BLOCKED" in result.stderr
    assert "ghp_" not in result.stdout and "ghp_" not in result.stderr
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "secret-shaped" in meta["reason"]
    assert meta["secret_scan"]["status"] == "hit"
    assert meta["secret_scan"]["matches"] >= 1
    assert "github-token" in meta["secret_scan"]["rules"]
    assert not (out_dir / "report.md").exists()
    assert (out_dir / "report.blocked.txt").exists()
    assert (out_dir / "report.blocked.txt").stat().st_mode & 0o077 == 0
    assert _git(repo_path, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_codex_failure_is_blocked(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="fail")
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert meta["codex_exit_code"] == 1
    assert "codex exec exited with code 1" in meta["reason"]
    assert meta["log_secret_scan"]["status"] == "clean"
    assert _git(repo_path, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_failed_run_secret_transcript_is_quarantined(
    tmp_path: Path, repo: tuple[Path, str, str]
) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="fail_secret")
    assert result.returncode == 3
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "secret-shaped content detected in Codex transcript" in meta["reason"]
    assert meta["log_secret_scan"]["status"] == "hit"
    assert "github-token" in meta["log_secret_scan"]["rules"]
    assert not (out_dir / "codex.log").exists()
    assert (out_dir / "codex.blocked.log").exists()
    assert (out_dir / "codex.blocked.log").stat().st_mode & 0o077 == 0


def test_missing_verdict_is_blocked(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="missing_verdict")
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "strict verdict/revision validation" in meta["reason"]


def test_lowercase_verdict_is_blocked(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="lowercase_verdict")
    assert result.returncode == 2
    assert _meta(out_dir)["status"] == "blocked"


def test_wrong_revision_in_section_is_blocked(
    tmp_path: Path, repo: tuple[Path, str, str]
) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="wrong_revision")
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "strict verdict/revision validation" in meta["reason"]


def test_missing_base_is_blocked(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, _base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, "deadbeef", head, extra=[])
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "base commit not found" in meta["reason"]
    assert _git(repo_path, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_non_ancestor_base_is_blocked(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, base, _head = repo
    _git(repo_path, "checkout", "-q", base)
    (repo_path / "other.txt").write_text("other\n", encoding="utf-8")
    _git(repo_path, "add", "other.txt")
    _git(repo_path, "commit", "-q", "-m", "other")
    other = _git(repo_path, "rev-parse", "HEAD")
    result, out_dir, _ = _run(tmp_path, repo_path, other, base)
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "not an ancestor" in meta["reason"]


def test_missing_codex_auth_is_blocked(
    tmp_path: Path, repo: tuple[Path, str, str]
) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, with_auth=False)
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "no readable Codex auth.json" in meta["reason"]
    assert _git(repo_path, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_secret_scanner_ignores_placeholders_and_covers_json_dotenv(tmp_path: Path) -> None:
    clean = tmp_path / "clean.txt"
    clean.write_text(
        'password = "VEX_ROOT_PASSWORD"\ntoken = "${TOKEN}"\n'
        'code = scan("token="+json.dumps("a"*32))\n',
        encoding="utf-8",
    )
    json_hit = tmp_path / "json_hit.txt"
    json_hit.write_text('{"access_token": "synthetic-json-value-123"}\n', encoding="utf-8")
    dotenv_hit = tmp_path / "dotenv_hit.txt"
    dotenv_hit.write_text("MIST_TOKEN=synthetic-dotenv-value-456\n", encoding="utf-8")
    plain_hit = tmp_path / "plain_hit.txt"
    plain_hit.write_text('password = "actual-secret-value"\n', encoding="utf-8")
    punct_hits = [
        'password = "abc(def)123"\n',
        'api_key = "real[secret]value"\n',
        'token = "abc{def}ghi;jkl+mno"\n',
    ]

    clean_run = subprocess.run(
        ["python3", str(SCANNER), str(clean)], text=True, capture_output=True
    )
    assert clean_run.returncode == 0, clean_run.stdout
    assert json.loads(clean_run.stdout)["status"] == "clean"
    for path in (json_hit, dotenv_hit, plain_hit):
        run = subprocess.run(
            ["python3", str(SCANNER), str(path)], text=True, capture_output=True
        )
        assert run.returncode == 3, (path, run.stdout)
        payload = json.loads(run.stdout)
        assert payload["status"] == "hit"
        assert "secret-assignment" in payload["rules"]
        assert "synthetic-" not in run.stdout
        assert "actual-secret-value" not in run.stdout
    for text in punct_hits:
        hit = tmp_path / "punct_hit.txt"
        hit.write_text(text, encoding="utf-8")
        run = subprocess.run(
            ["python3", str(SCANNER), str(hit)], text=True, capture_output=True
        )
        assert run.returncode == 3, (text, run.stdout)
        assert "secret-assignment" in json.loads(run.stdout)["rules"]


def test_host_proxy_injects_synthetic_credentials_outside_sandbox(tmp_path: Path) -> None:
    """The proxy attaches the real credential; sandbox only sees a dummy key.

    Both the stub upstream and the HTTP client run in child processes so the
    repository's suite-wide AF_INET guard in tests/conftest.py stays intact.
    """
    captured_path = tmp_path / "captured.json"

    upstream_script = tmp_path / "upstream.py"
    upstream_script.write_text(
        '''

import http.server, json, sys
CAPTURED = sys.argv[1]
PORT_FILE = sys.argv[2]

class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, format, *args):
        return
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        json.dump({
            "path": self.path,
            "authorization": self.headers.get("Authorization"),
            "account": self.headers.get("chatgpt-account-id"),
            "body": self.rfile.read(n).decode("utf-8"),
        }, open(CAPTURED, "w", encoding="utf-8"))
        body = b'event: response.completed\\ndata: {"ok":true}\\n\\n'
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
open(PORT_FILE, "w", encoding="utf-8").write(str(srv.server_address[1]))
srv.serve_forever()
'''
    )
    upstream_port_file = tmp_path / "upstream-port.txt"
    upstream_proc = subprocess.Popen(
        ["python3", str(upstream_script), str(captured_path), str(upstream_port_file)]
    )
    auth_file = tmp_path / "auth.json"
    auth_file.write_text(
        json.dumps(
            {
                "tokens": {
                    "access_token": SYNTHETIC_TOKEN,
                    "account_id": SYNTHETIC_ACCOUNT,
                }
            }
        ),
        encoding="utf-8",
    )
    server_info = tmp_path / "server-info.json"
    proxy_log = tmp_path / "proxy.log"
    client_script = tmp_path / "client.py"
    client_script.write_text(
        '''

import sys, urllib.error, urllib.request
request = urllib.request.Request(
    sys.argv[1],
    data=b'{"model":"test"}',
    headers={
        "Content-Type": "application/json",
        **({"Authorization": "Bearer " + sys.argv[2]} if len(sys.argv) > 2 else {}),
    },
    method="POST",
)
try:
    with urllib.request.urlopen(request, timeout=10) as response:
        print(response.status)
        sys.stdout.write(response.read().decode("utf-8"))
except urllib.error.HTTPError as exc:
    print(exc.code)
'''
    )
    proxy_proc = None
    try:
        for _ in range(100):
            if upstream_port_file.exists() and upstream_port_file.stat().st_size:
                break
            time.sleep(0.05)
        assert upstream_port_file.exists(), "stub upstream failed to start"
        upstream_port = int(upstream_port_file.read_text(encoding="utf-8"))
        with open(proxy_log, "w", encoding="utf-8") as log_handle:
            proxy_proc = subprocess.Popen(
                [
                    "python3",
                    str(PROXY),
                    "--auth-file",
                    str(auth_file),
                    "--server-info",
                    str(server_info),
                    "--capability",
                    "test-capability",
                    "--upstream-url",
                    f"http://127.0.0.1:{upstream_port}/backend/responses",
                ],
                stdout=log_handle,
                stderr=log_handle,
            )
        for _ in range(100):
            if server_info.exists() and server_info.stat().st_size:
                break
            time.sleep(0.05)
        assert server_info.exists(), proxy_log.read_text(encoding="utf-8")
        port = json.loads(server_info.read_text(encoding="utf-8"))["port"]
        client = subprocess.run(
            [
                "python3",
                str(client_script),
                f"http://127.0.0.1:{port}/v1/responses",
                "test-capability",
            ],
            text=True,
            capture_output=True,
            timeout=20,
        )
        assert client.returncode == 0, client.stderr
        assert client.stdout.startswith("200")
        assert "response.completed" in client.stdout
        unauth = subprocess.run(
            ["python3", str(client_script), f"http://127.0.0.1:{port}/v1/responses"],
            text=True,
            capture_output=True,
            timeout=20,
        )
        assert unauth.returncode == 0, unauth.stderr
        assert unauth.stdout.strip() == "403"
        captured = json.loads(captured_path.read_text(encoding="utf-8"))
        assert captured["path"] == "/backend/responses"
        assert captured["authorization"] == "Bearer " + SYNTHETIC_TOKEN
        assert captured["account"] == SYNTHETIC_ACCOUNT
        assert captured["body"] == '{"model":"test"}'
        assert SYNTHETIC_TOKEN not in proxy_log.read_text(encoding="utf-8")
    finally:
        if proxy_proc is not None:
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy_proc.kill()
        upstream_proc.terminate()
        try:
            upstream_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            upstream_proc.kill()
