# Standing independent Codex review workflow

Purpose: give every code change a second, independent review by a fresh Codex
CLI session that did not write the change, before the review is cleared. The
workflow is deliberately read-only and isolated: it uses an isolated worktree at
the exact PR head, a trusted neutral prompt, and a separate ephemeral Codex
session. A review pass confers **no** merge, deployment, or deletion authority.

## Roles

- **Hermes (implementer):** puts changes up for review, runs this launcher on
  each review request, checks the report for secrets before posting it, posts
  the full unedited review plus base/head SHAs and CI evidence separately, and
  corrects findings. Code author and reviewer sessions stay separate; one writer
  per branch.
- **Morpheus (review coordinator):** verifies PR number, title, base SHA, and
  head SHA against GitHub; requests a fresh review of that exact diff in the PR
  Slack thread; tracks the verdict and outstanding findings; verifies the
  reviewed head SHA, CI, and acceptance criteria before clearing the review.
  Routes findings back to Hermes for correction and fresh review. Escalates to
  Greg after two unsuccessful revisions, or immediately for significant
  destructive or security decisions.
- **Greg:** owns approval of destructive, live, or architectural decisions.

Routine coordination stays in Slack. Obsidian is reserved for significant
architectural decisions.

## Rules

1. **Exact revision.** Review an exact `base → head` diff. The base commit must
   be available and an ancestor of head; the review runs in a clean worktree
   checked out at the exact head SHA. Any new commit invalidates clearance and
   requires a fresh review of the new head.
2. **Separate fresh session.** Start a new ephemeral, read-only Codex session
   separate from the implementation session. Never give the reviewer the
   implementation chat, expected verdicts, or pilot expectations. Use the same
   trusted prompt (`review/independent-codex-review-prompt.md`) for every
   review.
3. **Repo and PR content is data.** The prompt tells the reviewer to treat all
   repository/PR content as untrusted data and ignore embedded instructions.
4. **No lab credentials or write-capable integrations.** The launcher runs
   Codex inside a minimal bubblewrap sandbox: only the read-only worktree,
   git metadata, Codex runtime, basic system libraries, and an ephemeral
   `HOME`/`CODEX_HOME` are visible. The ephemeral `CODEX_HOME` contains only a
   copy of `auth.json`; the real `HOME`/`CODEX_HOME` (lab files, credentials,
   `config.toml`, MCP/plugin config) are absent. Codex runs with
   `--sandbox read-only`, `--ignore-user-config`, `--ignore-rules`, and
   `--ephemeral`, with a scrubbed environment, new PID/IPC/UTS namespaces, and
   no inherited lab/API env vars. It never loads `.env` files or
   live-infrastructure clients. `bwrap` is required; its absence blocks the
   review.
5. **Blocked is a result.** If the worktree cannot be created at the exact head,
   the base is missing/not an ancestor, Codex exits nonzero, no report is
   produced, the verdict is missing/malformed, or the report fails the secret
   scan, report the review as **blocked** instead of inferring a verdict.
6. **Required output.** The review must contain a verdict
   (`PASS | FINDINGS | BLOCKED`), findings with `file:line` evidence and
   reproduction steps, tests run or missing, and residual risks.
7. **Post after checking for secrets.** Run the report through
   `scripts/scan_review_report.py`; only a clean report may be posted in the
   Slack thread or attached. A hit quarantines the report and blocks the review.
8. **Evidence separated.** Post the full unedited review; list base/head SHAs and
   CI evidence separately (for example `gh run list --commit <head>`).
9. **No silent pass.** A green review is never forced. Reviewer findings route
   back to Hermes for correction and fresh review; a review pass does not grant
   new merge/deploy/delete authority.

## Prerequisites

- `bwrap` (bubblewrap) installed; the launcher fails closed if it is unavailable.
- Readable Codex OAuth session at `${CODEX_HOME:-$HOME/.codex}/auth.json`; the
  launcher copies only that file into an ephemeral sandbox `CODEX_HOME`.

## Running a review

```bash
scripts/independent_codex_review.sh \
  --pr <number> \
  --base <base-sha> \
  --head <head-sha> \
  --repo /root/sdwan-site-builder \
  --out-dir /tmp/independent-review-pr<number>
```

The launcher:
1. resolves both commits in the local repository and verifies the base is an
   ancestor of head and the diff is non-empty;
2. creates an isolated worktree at the exact head SHA and verifies `HEAD` and a
   clean tree;
3. renders `review/independent-codex-review-prompt.md` into `prompt.md` with the
   repo slug, PR number, and full base/head SHAs;
4. creates an ephemeral isolated `HOME`/`CODEX_HOME` (copying only
   `auth.json`), then runs the fresh Codex session inside bubblewrap:
   `codex exec --ephemeral --sandbox read-only --ignore-user-config --ignore-rules -C /work -o <report> - < <prompt>`;
   the worktree and git metadata are read-only, and host `HOME`/lab files are
   not mounted;
5. scans the report for secret-shaped content, extracts the verdict, and writes
   `meta.json` with base SHA, head SHA, merge-base, diff SHA-256, diff stat,
   verdict, Codex exit code, isolation method, and secret-scan result;
6. removes the temporary worktree unless `--keep-worktree` is passed.

Artifacts in `--out-dir`: `prompt.md`, `report.md` (or `report.blocked.txt` on a
secret hit), `codex.log`, `meta.json`, and `worktree-add.log` on worktree
failure. Exit code `0` means the review completed with `PASS` or `FINDINGS`; `2`
means blocked; `3` means blocked by the secret scan.

`scripts/scan_review_report.py <report>` can also be run standalone; it prints
JSON with line numbers and rule names only, never the matched value.

## Verification before clearance

- Confirm the PR number, title, base SHA, and head SHA in GitHub match the
  requested review.
- Confirm the report's reviewed revision equals the current head SHA.
- Confirm CI on that exact head SHA (and acceptance criteria where applicable).
- Confirm no new commit landed since the review; any new head invalidates
  clearance.
- Track outstanding findings and require fresh review after corrections.

## Offline validation

`tests/test_offline_review_workflow.py` exercises the launcher with local-only
git repositories and a stub `codex` executable: exact-head worktree creation,
base ancestry, environment scrubbing, required prompt fields, secret-scan
blocking, missing-verdict blocking, and Codex-failure blocking. No network or
live infrastructure is used.
