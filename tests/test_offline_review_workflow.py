"""Offline tests for the independent Codex review launcher.

Uses local temporary git repositories and a stub `codex` executable inside the
bubblewrap sandbox; no network or live infrastructure is touched.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "independent_codex_review.sh"
TEMPLATE = ROOT / "review" / "independent-codex-review-prompt.md"

FAKE_CODEX = '''#!/usr/bin/env python3
import hashlib
import json
import os
import pathlib
import subprocess
import sys

MODE = __MODE__
SENTINEL = __SENTINEL__

args = sys.argv[1:]
prompt = sys.stdin.read()
home = pathlib.Path(os.environ["HOME"])
codex_home = pathlib.Path(os.environ["CODEX_HOME"])


def opt(flag):
    if flag in args:
        return args[args.index(flag) + 1]
    return None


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
    "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
}
print("FAKE_CODEX_DIAG=" + json.dumps(diag), file=sys.stderr)

if "--ephemeral" not in args or opt("--sandbox") != "read-only" or out is None or cdir is None:
    sys.stderr.write("unexpected invocation flags\\n")
    sys.exit(9)

head = subprocess.check_output(["git", "-C", cdir, "rev-parse", "HEAD"], text=True).strip()

if MODE == "fail":
    sys.stderr.write("simulated codex failure\\n")
    sys.exit(1)
if MODE == "empty":
    pathlib.Path(out).write_text("", encoding="utf-8")
    sys.exit(0)

if MODE == "pass":
    body = (
        "VERDICT: PASS\\n\\n## Summary\\nFixture review.\\n\\n"
        "## Findings\\nNone.\\n\\n## Tests run or missing\\nNot run in fixture.\\n\\n"
        "## Residual risks\\nNone.\\n\\n## Reviewed revision\\n"
        f"{head} base...head\\n"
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
        f"{head}\\n"
    )
elif MODE == "secret":
    body = f"VERDICT: PASS\\n\\nLeaked ghp_{'A' * 36}\\n\\n## Reviewed revision\\n{head}\\n"
elif MODE == "missing_verdict":
    body = "## Summary\\nNo verdict line here.\\n"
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
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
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
        (codex_home / "auth.json").write_text('{"tokens": {}}\n', encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "real-codex"
    fake.write_text(
        FAKE_CODEX.replace("__MODE__", repr(mode)).replace(
            "__SENTINEL__", repr(str(sentinel))
        ),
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
        str(SCRIPT),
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
    assert len(meta["diff_sha256"]) == 64
    assert meta["secret_scan"] == {"status": "clean", "matches": 0, "rules": []}
    assert "VERDICT: PASS" in (out_dir / "report.md").read_text(encoding="utf-8")
    assert head in (out_dir / "report.md").read_text(encoding="utf-8")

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
    assert diag["home_entries"] == [".codex", "review-output"]
    assert diag["codex_home_entries"] == ["auth.json"]
    assert diag["sentinel_exists"] is False
    assert diag["root_hermes_auth_exists"] is False
    assert diag["root_codex_exists"] is False
    assert "ORCH_PASSWORD" not in diag["env_keys"]
    assert "MIST_TOKEN" not in diag["env_keys"]

    argv = diag["argv"]
    assert "--ephemeral" in argv
    assert argv[argv.index("--sandbox") + 1] == "read-only"
    assert "--ignore-user-config" in argv
    assert "--ignore-rules" in argv
    assert (home / ".codex" / "config.toml").exists()  # host file untouched

    worktrees = _git(repo_path, "worktree", "list", "--porcelain")
    assert worktrees.count("worktree ") == 1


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
    assert _git(repo_path, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_codex_failure_is_blocked(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="fail")
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert meta["codex_exit_code"] == 1
    assert "codex exec exited with code 1" in meta["reason"]
    assert _git(repo_path, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_missing_verdict_is_blocked(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, base, head = repo
    result, out_dir, _ = _run(tmp_path, repo_path, base, head, mode="missing_verdict")
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "no valid VERDICT" in meta["reason"]


def test_missing_base_is_blocked(tmp_path: Path, repo: tuple[Path, str, str]) -> None:
    repo_path, _base, head = repo
    result, out_dir, _ = _run(
        tmp_path, repo_path, "deadbeef", head, extra=[]
    )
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
    result, out_dir, _ = _run(
        tmp_path, repo_path, base, head, with_auth=False
    )
    assert result.returncode == 2
    meta = _meta(out_dir)
    assert meta["status"] == "blocked"
    assert "no readable Codex auth.json" in meta["reason"]
    assert _git(repo_path, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_secret_scanner_ignores_placeholders(tmp_path: Path) -> None:
    clean = tmp_path / "clean.txt"
    clean.write_text('password = "VEX_ROOT_PASSWORD"\ntoken = "${TOKEN}"\n', encoding="utf-8")
    hit = tmp_path / "hit.txt"
    hit.write_text('password = "actual-secret-value"\n', encoding="utf-8")
    scanner = ROOT / "scripts" / "scan_review_report.py"
    clean_run = subprocess.run(
        ["python3", str(scanner), str(clean)], text=True, capture_output=True
    )
    assert clean_run.returncode == 0
    assert json.loads(clean_run.stdout)["status"] == "clean"
    hit_run = subprocess.run(
        ["python3", str(scanner), str(hit)], text=True, capture_output=True
    )
    assert hit_run.returncode == 3
    payload = json.loads(hit_run.stdout)
    assert payload["status"] == "hit"
    assert "actual-secret-value" not in hit_run.stdout
