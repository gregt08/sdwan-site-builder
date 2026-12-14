# Standing independent Codex review workflow

Purpose: give every code change a second, independent review by a fresh Codex
CLI session that did not write the change, before the review is cleared. The
workflow is deliberately read-only and isolated: it uses a fresh checkout at the
exact PR head, a trusted neutral prompt, a trusted launcher outside the reviewed
repository, and a separate ephemeral Codex session. A review pass confers **no**
merge, deployment, or deletion authority.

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
4. **Trusted launcher outside the reviewed branch.** Install/copy
   `scripts/independent_codex_review.sh`, `scripts/scan_review_report.py`,
   `scripts/review_credential_proxy.py`, and
   `review/independent-codex-review-prompt.md` into a trusted location outside
   the repository under review. The launcher refuses to run when its own
   directory is inside `--repo`, and the prompt template must resolve inside the
   trusted workflow's `review/` directory (no override); a PR cannot supply its
   own launcher, prompt, or scanner.
5. **Authentication stays outside the reviewer sandbox.** The sandbox contains
   no `auth.json` and no host `HOME`/`CODEX_HOME` config or lab files. Codex
   receives only a per-run capability key and a loopback relay URL for the
   host-side credential proxy (`scripts/review_credential_proxy.py`). The proxy
   runs outside the sandbox, reads `auth.json` on the host, and injects the real
   Authorization/account headers only for `POST /v1/responses`; it never logs or
   returns the credential. The proxy accepts only the allowlisted HTTPS
   destination `https://chatgpt.com/backend-api/codex/responses` and validates
   the destination before reading credentials; arbitrary or plain-HTTP upstreams
   are rejected. The sandbox has its own network namespace
   (`--unshare-net`); the proxy is exposed there only through a bind-mounted
   Unix socket relayed by `socat` on loopback, and every proxy request must
   carry a per-run random capability token supplied only to Codex. There is no
   public `/shutdown` route; the launcher terminates the proxy by PID. Reviewer
   Codex runs under an overall deadline (`--review-timeout`, default 900s,
   `REVIEW_TIMEOUT` env override); expiry terminates the sandbox process group,
   stops the proxy, removes the temporary checkout, and records a blocked
   result. Reviewer commands can neither read the auth file, inherit host
   lab/API env vars, nor reach external networks. `bwrap` and `socat` are
   required; their absence blocks the review.
6. **Sanitized checkout.** The launcher fetches the exact base/head objects into
   a fresh temporary repository with no remotes, source hooks, or user Git
   config, and checks out a detached worktree at the exact head. Source hooks,
   filters, and existing worktree metadata are not mounted into the sandbox.
7. **Private artifacts, fresh output directory.** Artifacts are created under
   `umask 077` in a `0700` output directory; a non-empty or stale output
   directory is rejected so an old passing report cannot survive a failed rerun.
   Both the report and the Codex transcript are secret-scanned before
   publication; a hit quarantines the output and blocks the review.
8. **Blocked is a result.** If the worktree cannot be created at the exact head,
   the base is missing/not an ancestor, Codex exits nonzero, no report is
   produced, the strict verdict/revision check fails, or a secret scan fails,
   report the review as **blocked** instead of inferring a verdict.
9. **Required output.** The review must start with exactly one canonical
   verdict line (`VERDICT: PASS | FINDINGS | BLOCKED`), include the required
   sections, findings with `file:line` evidence and reproduction steps, tests
   run or missing, residual risks, and the reviewed revision. The launcher
   validates the first-line canonical verdict, single verdict occurrence,
   exactly one of each required section heading, and exact anchored `Head:`
   and `Diff range: <base>..<head>` fields inside `## Reviewed revision`
   (prose mentions or contradictory fields are rejected).
10. **Post after checking for secrets.** Run the report and transcript through
    `scripts/scan_review_report.py`; only clean output may be posted in the
    Slack thread or attached. A hit quarantines the report/transcript and blocks
    the review.
11. **Evidence separated.** Post the full unedited review; list base/head SHAs
    and CI evidence separately (for example `gh run list --commit <head>`).
12. **No silent pass.** A green review is never forced. Reviewer findings route
    back to Hermes for correction and fresh review; a review pass does not grant
    new merge/deploy/delete authority.

## Prerequisites

- `bwrap` (bubblewrap) and `socat` installed; the launcher fails closed if
  either is unavailable.
- Readable Codex auth at `${CODEX_HOME:-$HOME/.codex}/auth.json` on the host for
  the credential proxy. The launcher never copies or mounts it into the sandbox.
- A trusted copy of the workflow files installed outside the repository under
  review.

## Running a review

```bash
/path/to/trusted/review-workflow/scripts/independent_codex_review.sh \
  --pr <number> \
  --base <base-sha> \
  --head <head-sha> \
  --repo /root/sdwan-site-builder \
  --out-dir /tmp/independent-review-pr<number>-<head-sha>
```

The launcher:
1. refuses to run if its workflow directory is inside the repository under
   review, and rejects a non-empty output directory;
2. resolves both commits in the local repository and verifies the base is an
   ancestor of head and the diff is non-empty;
3. fetches the exact base/head objects into a sanitized temporary Git repository
   and creates a detached worktree at the exact head SHA, verifying `HEAD`,
   cleanliness, and base ancestry;
4. renders `review/independent-codex-review-prompt.md` into a private
   `prompt.md` with the repo slug, PR number, and full base/head SHAs;
5. starts the host-side credential proxy on a private Unix socket (real auth
   read on the host only) and runs the fresh Codex session inside bubblewrap
   with an isolated network namespace, an ephemeral empty `CODEX_HOME`, a
   per-run random `REVIEW_PROXY_KEY` capability, a `socat` loopback relay to the
   Unix socket, and a provider config pointing at the relay:
   `codex exec --ephemeral --sandbox read-only --ignore-user-config --ignore-rules -C /work -m <model> -c model_provider="review-proxy" -c model_providers.review-proxy="{...}" -o <report> - < <prompt>`;
   the worktree and sanitized Git metadata are read-only, and host
   `HOME`/`CODEX_HOME`/auth are not mounted;
6. secret-scans both `report.md` and `codex.log`, validates the strict verdict
   and required sections, and writes private `meta.json` with base/head SHAs,
   merge-base, diff SHA-256, diff stat, verdict, isolation method, auth
   isolation method, Codex exit code, and both secret-scan results;
7. removes the temporary worktree and sanitized repository unless
   `--keep-worktree` is passed; cleanup failure blocks completion.

Artifacts in `--out-dir` (mode `0600` in a `0700` directory): `prompt.md`,
`report.md` (or `report.blocked.txt` on a secret hit), `codex.log` (or
`codex.blocked.log`), `proxy.log`, `meta.json`, and `worktree-add.log` on
checkout failure. Exit code `0` means the review completed with `PASS` or
`FINDINGS`; `2` means blocked; `3` means blocked by the secret scan.

`scripts/scan_review_report.py <report>` can also be run standalone; it prints
JSON with line numbers and rule names only, never the matched value. It covers
secret prefixes, quoted JSON keys, prefixed environment names, and unquoted
dotenv-style values.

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
git repositories, a stub `codex` executable inside bubblewrap, and a local stub
upstream for the host-side proxy. It covers trusted-launcher location refusal,
fresh output directory enforcement, exact-head sanitized checkout, base
ancestry, no sandbox-visible auth or lab sentinels, per-run-capability-only
sandbox env, denied external networking, unauthenticated proxy rejection,
proxy credential injection, private artifact permissions, strict verdict and
reviewed-revision validation, secret-scan quarantine of report and transcript,
missing-verdict and Codex-failure blocking, and scanner placeholder/JSON/dotenv
coverage. No external network or live infrastructure is used.
