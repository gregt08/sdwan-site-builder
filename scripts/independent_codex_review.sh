#!/usr/bin/env bash
# Launch an independent, read-only Codex review of an exact PR base..head diff.
#
# The launcher must live OUTSIDE the repository under review (a trusted copy of
# scripts/ + review/ installed elsewhere); it refuses to run from inside --repo.
# It builds a self-contained review checkout at the exact head SHA from a
# sanitized temporary Git repository, starts a host-side credential-injecting
# proxy (the real Codex auth never enters the sandbox), runs a fresh ephemeral
# read-only Codex session inside a minimal bubblewrap sandbox, scans both the
# report and transcript for secrets, validates the verdict, and records SHAs.
#
# Usage:
#   scripts/independent_codex_review.sh --pr 236 --base <sha> --head <sha> \
#       [--repo <path>] [--out-dir <path>] [--repo-slug owner/repo] \
#       [--codex-bin codex] [--model gpt-5.6-sol] [--review-timeout 900] \
#       [--keep-worktree] [--print-report]
#
# Exit codes: 0 review completed (PASS/FINDINGS), 2 blocked, 3 secret-scan block.

set -euo pipefail
umask 077

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

pr=""
base_arg=""
head_arg=""
repo_arg=""
repo_slug_arg=""
out_dir_arg=""
template=""
codex_bin="codex"
model="${REVIEW_MODEL:-gpt-5.6-sol}"
review_timeout="${REVIEW_TIMEOUT:-900}"
keep_worktree=false
print_report=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --pr)
      [ "$#" -ge 2 ] || { echo "missing value for --pr" >&2; usage >&2; exit 2; }
      pr="$2"; shift 2 ;;
    --base)
      [ "$#" -ge 2 ] || { echo "missing value for --base" >&2; usage >&2; exit 2; }
      base_arg="$2"; shift 2 ;;
    --head)
      [ "$#" -ge 2 ] || { echo "missing value for --head" >&2; usage >&2; exit 2; }
      head_arg="$2"; shift 2 ;;
    --repo)
      [ "$#" -ge 2 ] || { echo "missing value for --repo" >&2; usage >&2; exit 2; }
      repo_arg="$2"; shift 2 ;;
    --repo-slug)
      [ "$#" -ge 2 ] || { echo "missing value for --repo-slug" >&2; usage >&2; exit 2; }
      repo_slug_arg="$2"; shift 2 ;;
    --out-dir)
      [ "$#" -ge 2 ] || { echo "missing value for --out-dir" >&2; usage >&2; exit 2; }
      out_dir_arg="$2"; shift 2 ;;
    --codex-bin)
      [ "$#" -ge 2 ] || { echo "missing value for --codex-bin" >&2; usage >&2; exit 2; }
      codex_bin="$2"; shift 2 ;;
    --model)
      [ "$#" -ge 2 ] || { echo "missing value for --model" >&2; usage >&2; exit 2; }
      model="$2"; shift 2 ;;
    --review-timeout)
      [ "$#" -ge 2 ] || { echo "missing value for --review-timeout" >&2; usage >&2; exit 2; }
      review_timeout="$2"; shift 2 ;;
    --keep-worktree)
      keep_worktree=true; shift ;;
    --print-report)
      print_report=true; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$template" ]; then
  template="${script_dir}/../review/independent-codex-review-prompt.md"
fi
if [ -z "$repo_arg" ]; then
  repo_arg="${script_dir}/.."
fi

if [ -z "$pr" ] || [ -z "$base_arg" ] || [ -z "$head_arg" ]; then
  echo "--pr, --base and --head are required" >&2
  usage >&2
  exit 2
fi
if ! [[ "$pr" =~ ^[0-9]+$ ]]; then
  echo "--pr must be numeric" >&2
  exit 2
fi
if ! [[ "$base_arg" =~ ^[0-9a-fA-F]{7,40}$ ]] || ! [[ "$head_arg" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
  echo "--base and --head must be hexadecimal git revisions (7-40 chars)" >&2
  exit 2
fi

# Reject a reused/non-private output directory before producing artifacts.
if [ -e "$out_dir_arg" ] && [ ! -d "$out_dir_arg" ]; then
  echo "BLOCKED: output path exists and is not a directory: $out_dir_arg" >&2
  exit 2
fi
if [ -d "$out_dir_arg" ] && [ -n "$(ls -A "$out_dir_arg" 2>/dev/null || true)" ]; then
  echo "BLOCKED: output directory is not empty (use a fresh directory per review): $out_dir_arg" >&2
  exit 2
fi
if [ -z "$out_dir_arg" ]; then
  out_dir_arg="$(mktemp -d "${TMPDIR:-/tmp}/independent-codex-review.XXXXXX")"
else
  mkdir -p "$out_dir_arg"
fi
chmod 700 "$out_dir_arg"
out_dir="$(cd "$out_dir_arg" && pwd -P)"
meta_path="${out_dir}/meta.json"

# Mutable metadata / cleanup state.
status="blocked"
reason=""
repo=""
repo_slug=""
base_sha=""
head_sha=""
merge_base=""
diff_sha256=""
diff_stat=""
wt_parent=""
wt=""
sandbox_repo=""
wt_created=false
worktree_removed=false
cleanup_error=""
prompt_path=""
report_path=""
log_path=""
codex_rc=""
verdict=""
scan_status=""
scan_matches=""
scan_rules=""
log_scan_status=""
log_scan_matches=""
log_scan_rules=""
isolation_method=""
auth_isolation=""
session_home=""
proxy_pid=""
proxy_log=""
proxy_info=""
proxy_port=""
started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

git_safe() {
  env -u GIT_EXTERNAL_DIFF GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
    GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"
}

write_meta() {
  local finished_at
  finished_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  IR_STATUS="$status" \
  IR_REASON="$reason" \
  IR_REPO="$repo" \
  IR_REPO_SLUG="$repo_slug" \
  IR_PR="$pr" \
  IR_BASE_INPUT="$base_arg" \
  IR_HEAD_INPUT="$head_arg" \
  IR_BASE_SHA="$base_sha" \
  IR_HEAD_SHA="$head_sha" \
  IR_MERGE_BASE="$merge_base" \
  IR_DIFF_SHA256="$diff_sha256" \
  IR_DIFF_STAT="$diff_stat" \
  IR_WORKTREE="$wt" \
  IR_WORKTREE_REMOVED="$worktree_removed" \
  IR_CLEANUP_ERROR="$cleanup_error" \
  IR_PROMPT_PATH="$prompt_path" \
  IR_REPORT_PATH="$report_path" \
  IR_LOG_PATH="$log_path" \
  IR_CODEX_RC="$codex_rc" \
  IR_VERDICT="$verdict" \
  IR_SCAN_STATUS="$scan_status" \
  IR_SCAN_MATCHES="$scan_matches" \
  IR_SCAN_RULES="$scan_rules" \
  IR_LOG_SCAN_STATUS="$log_scan_status" \
  IR_LOG_SCAN_MATCHES="$log_scan_matches" \
  IR_LOG_SCAN_RULES="$log_scan_rules" \
  IR_ISOLATION_METHOD="$isolation_method" \
  IR_AUTH_ISOLATION="$auth_isolation" \
  IR_MODEL="$model" \
  IR_WORKFLOW_DIR="$script_dir" \
  IR_STARTED_AT="$started_at" \
  IR_FINISHED_AT="$finished_at" \
  python3 - "$meta_path" <<'PY'
import json
import os
import sys

def text(key):
    value = os.environ.get(key, "")
    return value if value != "" else None

def integer(key):
    value = os.environ.get(key, "")
    try:
        return int(value)
    except (TypeError, ValueError):
        return None

def boolean(key):
    return os.environ.get(key, "false") == "true"

meta = {
    "status": text("IR_STATUS"),
    "reason": text("IR_REASON"),
    "repo": text("IR_REPO"),
    "repo_slug": text("IR_REPO_SLUG"),
    "pr": integer("IR_PR"),
    "base_input": text("IR_BASE_INPUT"),
    "head_input": text("IR_HEAD_INPUT"),
    "base_sha": text("IR_BASE_SHA"),
    "head_sha": text("IR_HEAD_SHA"),
    "merge_base": text("IR_MERGE_BASE"),
    "diff_sha256": text("IR_DIFF_SHA256"),
    "diff_stat": text("IR_DIFF_STAT"),
    "worktree": text("IR_WORKTREE"),
    "worktree_removed": boolean("IR_WORKTREE_REMOVED"),
    "cleanup_error": text("IR_CLEANUP_ERROR"),
    "prompt_path": text("IR_PROMPT_PATH"),
    "report_path": text("IR_REPORT_PATH"),
    "log_path": text("IR_LOG_PATH"),
    "codex_exit_code": integer("IR_CODEX_RC"),
    "verdict": text("IR_VERDICT"),
    "secret_scan": {
        "status": text("IR_SCAN_STATUS"),
        "matches": integer("IR_SCAN_MATCHES"),
        "rules": [r for r in (os.environ.get("IR_SCAN_RULES") or "").split(",") if r],
    },
    "log_secret_scan": {
        "status": text("IR_LOG_SCAN_STATUS"),
        "matches": integer("IR_LOG_SCAN_MATCHES"),
        "rules": [r for r in (os.environ.get("IR_LOG_SCAN_RULES") or "").split(",") if r],
    },
    "isolation_method": text("IR_ISOLATION_METHOD"),
    "auth_isolation": text("IR_AUTH_ISOLATION"),
    "model": text("IR_MODEL"),
    "workflow_dir": text("IR_WORKFLOW_DIR"),
    "started_at": text("IR_STARTED_AT"),
    "finished_at": text("IR_FINISHED_AT"),
}
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(meta, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
  chmod 600 "$meta_path" 2>/dev/null || true
}

stop_proxy() {
  if [ -n "$proxy_pid" ] && kill -0 "$proxy_pid" 2>/dev/null; then
    kill "$proxy_pid" 2>/dev/null || true
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$proxy_pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -9 "$proxy_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
  fi
  proxy_pid=""
}

remove_worktree() {
  if [ "$wt_created" != true ] || [ "$keep_worktree" = true ]; then
    return 0
  fi
  if [ "$worktree_removed" = true ]; then
    return 0
  fi
  if [ -z "$sandbox_repo" ] || [ -z "$wt" ]; then
    cleanup_error="missing worktree metadata"
    return 0
  fi
  if git_safe -C "$sandbox_repo" worktree remove --force "$wt" >/dev/null 2>&1; then
    if git_safe -C "$sandbox_repo" worktree list --porcelain 2>/dev/null | grep -Fq "worktree $wt"; then
      cleanup_error="worktree still listed after remove: $wt"
    else
      worktree_removed=true
    fi
  else
    cleanup_error="git worktree remove failed: $wt"
  fi
}

cleanup() {
  stop_proxy
  remove_worktree
  if [ "$keep_worktree" != true ] && [ -n "$wt_parent" ]; then
    if [ "$worktree_removed" = true ] || [ "$wt_created" != true ]; then
      rm -rf "$wt_parent"
    fi
  fi
  if [ -n "$session_home" ]; then
    rm -rf "$session_home"
  fi
}
trap cleanup EXIT

block() {
  local message="$1"
  local code="${2:-2}"
  status="blocked"
  reason="$message"
  remove_worktree
  stop_proxy
  write_meta
  echo "BLOCKED: $message" >&2
  exit "$code"
}

# Resolve repository and require the launcher to live outside it.
if [ ! -d "$repo_arg" ]; then
  block "repository directory not found: $repo_arg"
fi
if [ ! -d "$script_dir" ]; then
  block "trusted workflow directory not found: $script_dir"
fi
repo="$(cd "$repo_arg" && pwd -P)"
case "${script_dir}/" in
  "${repo}/"*)
    block "launcher must be a trusted copy outside the repository under review (workflow_dir=${script_dir} is inside repo=${repo})"
    ;;
esac
if ! git_safe -C "$repo" rev-parse --git-dir >/dev/null 2>&1; then
  block "not a git repository: $repo"
fi
if [ -n "$repo_slug_arg" ]; then
  repo_slug="$repo_slug_arg"
else
  origin_url="$(git_safe -C "$repo" remote get-url origin 2>/dev/null || true)"
  if [[ "$origin_url" =~ github\.com[:/]([^/]+/[^/]+?)(\.git)?$ ]]; then
    repo_slug="${BASH_REMATCH[1]}"
  else
    repo_slug="$(basename "$repo")"
  fi
fi
if ! [[ "$repo_slug" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  block "invalid --repo-slug: $repo_slug"
fi

# Resolve exact commits and require base to be an ancestor of head.
base_sha="$(git_safe -C "$repo" rev-parse --verify --quiet "${base_arg}^{commit}" || true)"
if [ -z "$base_sha" ]; then
  block "base commit not found in repository: $base_arg"
fi
head_sha="$(git_safe -C "$repo" rev-parse --verify --quiet "${head_arg}^{commit}" || true)"
if [ -z "$head_sha" ]; then
  block "head commit not found in repository: $head_arg"
fi
merge_base="$(git_safe -C "$repo" merge-base "$base_sha" "$head_sha" 2>/dev/null || true)"
if [ "$merge_base" != "$base_sha" ]; then
  block "base commit is not an ancestor of head (base=${base_sha} merge-base=${merge_base})"
fi
if git_safe -C "$repo" diff --no-textconv --no-ext-diff --quiet "$base_sha" "$head_sha"; then
  block "empty diff between base and head"
fi
diff_sha256="$(git_safe -C "$repo" diff --no-textconv --no-ext-diff "$base_sha" "$head_sha" | sha256sum | awk '{print $1}')"
diff_stat="$(git_safe -C "$repo" diff --no-textconv --no-ext-diff --stat "$base_sha" "$head_sha" | tail -n 1 | tr -s ' ')"

if [ ! -f "$template" ]; then
  block "review prompt template not found: $template"
fi
trusted_root="$(cd "${script_dir}/.." && pwd -P)"
template_real="$(readlink -f "$template" 2>/dev/null || true)"
if [ -z "$template_real" ] || [[ "$template_real" != "${trusted_root}/review/"* ]]; then
  block "trusted review prompt must resolve inside the trusted workflow directory (${trusted_root}/review/)"
fi
scanner="${script_dir}/scan_review_report.py"
proxy_script="${script_dir}/review_credential_proxy.py"
if [ ! -f "$scanner" ]; then
  block "trusted secret scanner not found: $scanner"
fi
if [ ! -f "$proxy_script" ]; then
  block "trusted credential proxy not found: $proxy_script"
fi

# Build a self-contained, sanitized review repository (no source remotes,
# hooks, or user git config) and check out the exact head in a detached worktree.
wt_parent="$(mktemp -d "${TMPDIR:-/tmp}/independent-codex-review-wt.XXXXXX")"
chmod 700 "$wt_parent"
sandbox_repo="${wt_parent}/review-repo"
wt="${wt_parent}/worktree"
if ! git_safe init -q "$sandbox_repo" >"${out_dir}/worktree-add.log" 2>&1; then
  block "git init failed for sanitized review repo"
fi
if ! git_safe -C "$sandbox_repo" fetch -q --no-tags --no-write-fetch-head "$repo" "$base_sha" "$head_sha" >>"${out_dir}/worktree-add.log" 2>&1; then
  block "git fetch of exact base/head into sanitized review repo failed"
fi
if ! git_safe -C "$sandbox_repo" worktree add --detach "$wt" "$head_sha" >>"${out_dir}/worktree-add.log" 2>&1; then
  block "git worktree add failed (see ${out_dir}/worktree-add.log)"
fi
wt_created=true
actual_head="$(git_safe -C "$wt" rev-parse HEAD)"
if [ "$actual_head" != "$head_sha" ]; then
  block "worktree HEAD mismatch: expected ${head_sha}, got ${actual_head}"
fi
if [ -n "$(git_safe -C "$wt" status --porcelain)" ]; then
  block "worktree is not clean at head ${head_sha}"
fi
if [ "$(git_safe -C "$wt" merge-base "$base_sha" "$head_sha" 2>/dev/null || true)" != "$base_sha" ]; then
  block "sanitized review repo lost base ancestry"
fi

prompt_path="${out_dir}/prompt.md"
sed \
  -e "s|{{REPO_SLUG}}|${repo_slug}|g" \
  -e "s|{{PR_NUMBER}}|${pr}|g" \
  -e "s|{{BASE_SHA}}|${base_sha}|g" \
  -e "s|{{HEAD_SHA}}|${head_sha}|g" \
  "$template" > "$prompt_path"
chmod 600 "$prompt_path"
if grep -q '{{' "$prompt_path"; then
  block "unresolved placeholder in rendered review prompt"
fi

codex_bin_path="$(command -v "$codex_bin" || true)"
if [ -z "$codex_bin_path" ]; then
  block "codex executable not found: $codex_bin"
fi
if ! command -v bwrap >/dev/null 2>&1; then
  block "bubblewrap (bwrap) is required for the isolated review sandbox"
fi
if ! command -v socat >/dev/null 2>&1; then
  block "socat is required for the sandbox loopback-to-Unix-socket relay"
fi
source_codex_home="${CODEX_HOME:-$HOME/.codex}"
auth_file="${source_codex_home}/auth.json"
if [ ! -r "$auth_file" ]; then
  block "no readable Codex auth.json at ${auth_file}; cannot start host-side credential proxy"
fi

codex_real="$(readlink -f "$codex_bin_path")"
if [[ "$codex_real" == */lib/node_modules/* ]]; then
  codex_install_root="${codex_real%%/lib/node_modules/*}"
else
  codex_install_root="$(dirname "$codex_real")"
fi
if [ ! -d "$codex_install_root" ]; then
  block "cannot determine Codex install directory from: $codex_bin_path"
fi
codex_exec_path="$codex_real"
sandbox_path="$(dirname "$codex_exec_path"):${codex_install_root}/bin:/usr/local/bin:/usr/bin:/bin"

# Host-side credential proxy: reads auth.json outside the sandbox and injects
# the real Authorization header for POST /v1/responses only. The sandbox has
# its own network namespace; the proxy is exposed only as a Unix socket and
# requires a per-run capability token.
proxy_info="${wt_parent}/proxy-info.json"
proxy_log="${out_dir}/proxy.log"
proxy_sock="${wt_parent}/proxy.sock"
proxy_capability="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
python3 "$proxy_script" \
  --auth-file "$auth_file" \
  --server-info "$proxy_info" \
  --unix-socket "$proxy_sock" \
  --capability="$proxy_capability" >"$proxy_log" 2>&1 &
proxy_pid=$!
chmod 600 "$proxy_log" 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50; do
  [ -s "$proxy_info" ] && break
  kill -0 "$proxy_pid" 2>/dev/null || break
  sleep 0.1
done
if [ ! -s "$proxy_info" ] || [ ! -S "$proxy_sock" ]; then
  block "host-side credential proxy failed to start"
fi
proxy_url="http://127.0.0.1:18080/v1"

# Ephemeral sandbox HOME/CODEX_HOME: no auth.json, no host config, no lab files.
session_home="$(mktemp -d "${TMPDIR:-/tmp}/independent-codex-review-home.XXXXXX")"
chmod 700 "$session_home"
mkdir -p "${session_home}/.codex" "${session_home}/review-output"
chmod 700 "${session_home}/.codex" "${session_home}/review-output"
report_tmp="${session_home}/review-output/report.md"
report_in_sandbox="/home/reviewer/review-output/report.md"
log_path="${out_dir}/codex.log"
wrapper_path="${session_home}/run-review.sh"
printf '%s\n' \
  '#!/bin/sh' \
  'socat TCP4-LISTEN:18080,reuseaddr,fork,bind=127.0.0.1 UNIX-CONNECT:/run/review-proxy.sock >/dev/null 2>&1 &' \
  'socat_pid=$!' \
  '"$@"' \
  'codex_rc=$?' \
  'kill "$socat_pid" 2>/dev/null || true' \
  'wait "$socat_pid" 2>/dev/null || true' \
  'exit "$codex_rc"' > "$wrapper_path"
chmod 700 "$wrapper_path"

bwrap_args=(
  --die-with-parent
  --unshare-pid
  --unshare-ipc
  --unshare-uts
  --unshare-net
  --ro-bind /usr /usr
  --symlink usr/bin /bin
  --symlink usr/lib /lib
  --symlink usr/lib64 /lib64
  --symlink usr/sbin /sbin
  --proc /proc
  --dev /dev
  --tmpfs /tmp
  --dir /root
  --dir /home
  --dir /run
  --bind "$session_home" /home/reviewer
  --bind "$proxy_sock" /run/review-proxy.sock
  --ro-bind "${sandbox_repo}/.git" "${sandbox_repo}/.git"
  --ro-bind "$wt" /work
  --chdir /work
)
for optional_path in \
  /etc/ssl /etc/ca-certificates /etc/resolv.conf /etc/hosts \
  /etc/nsswitch.conf /etc/passwd /etc/group /etc/localtime; do
  if [ -e "$optional_path" ]; then
    bwrap_args+=(--ro-bind "$optional_path" "$optional_path")
  fi
done
if [ "$codex_install_root" != "/usr" ] && [[ "$codex_install_root" != /usr/* ]]; then
  bwrap_args+=(--ro-bind "$codex_install_root" "$codex_install_root")
fi

isolation_method="bubblewrap"
auth_isolation="host-side-credential-proxy"
provider_cfg="model_providers.review-proxy={ name = \"Trusted review proxy\", base_url = \"${proxy_url}\", wire_api = \"responses\", env_key = \"REVIEW_PROXY_KEY\" }"

scan_file_json() {
  local file="$1"
  set +e
  local out
  out="$(python3 "$scanner" "$file")"
  local rc=$?
  set -e
  printf '%s\n%s\n' "$rc" "$out"
}

set +e
(
  timeout --kill-after=15 "${review_timeout}" bwrap "${bwrap_args[@]}" \
    --clearenv \
    --setenv HOME /home/reviewer \
    --setenv CODEX_HOME /home/reviewer/.codex \
    --setenv PATH "$sandbox_path" \
    --setenv LANG "${LANG:-C.UTF-8}" \
    --setenv LC_ALL "${LC_ALL:-C.UTF-8}" \
    --setenv TERM "${TERM:-dumb}" \
    --setenv GIT_OPTIONAL_LOCKS 0 \
    --setenv REVIEW_PROXY_KEY "$proxy_capability" \
    /bin/sh /home/reviewer/run-review.sh \
    "$codex_exec_path" exec \
      --ephemeral \
      --sandbox read-only \
      --ignore-user-config \
      --ignore-rules \
      -C /work \
      -m "$model" \
      -c 'model_provider="review-proxy"' \
      -c "$provider_cfg" \
      -c 'shell_environment_policy.include_only=["PATH","HOME","LANG","LC_ALL","TERM"]' \
      -o "$report_in_sandbox" \
      - < "$prompt_path" > "$log_path" 2>&1
)
codex_rc=$?
set -e
chmod 600 "$log_path" 2>/dev/null || true

# Always scan the transcript first — including nonzero-exit and empty-report
# paths. The emitted report is scanned next, also before branching on Codex
# success, so secret-shaped output from failed runs is quarantined.
log_scan="$(scan_file_json "$log_path")"
log_scan_rc="$(printf '%s' "$log_scan" | sed -n '1p')"
log_scan_json="$(printf '%s' "$log_scan" | sed -n '2p')"
log_scan_status="$(printf '%s' "$log_scan_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status","error"))' 2>/dev/null || echo error)"
log_scan_matches="$(printf '%s' "$log_scan_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("matches",""))' 2>/dev/null || echo "")"
log_scan_rules="$(printf '%s' "$log_scan_json" | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin).get("rules",[])))' 2>/dev/null || echo "")"
if [ "$log_scan_rc" -ne 0 ] || [ "$log_scan_status" != "clean" ]; then
  mv "$log_path" "${out_dir}/codex.blocked.log"
  chmod 600 "${out_dir}/codex.blocked.log" 2>/dev/null || true
  log_path="${out_dir}/codex.blocked.log"
  if [ -f "$report_tmp" ]; then
    mv "$report_tmp" "${out_dir}/report.blocked.txt"
    chmod 600 "${out_dir}/report.blocked.txt" 2>/dev/null || true
    report_path="${out_dir}/report.blocked.txt"
  fi
  block "secret-shaped content detected in Codex transcript (rules: ${log_scan_rules:-unknown}); output quarantined" 3
fi

# Scan the emitted report before branching on codex_rc: a failed or hanging
# run can still have written a secret-shaped report, which must be quarantined
# and recorded instead of deleted unscanned with the ephemeral session home.
if [ -s "$report_tmp" ]; then
  report_scan="$(scan_file_json "$report_tmp")"
  scan_rc="$(printf '%s' "$report_scan" | sed -n '1p')"
  scan_json="$(printf '%s' "$report_scan" | sed -n '2p')"
  scan_status="$(printf '%s' "$scan_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status","error"))' 2>/dev/null || echo error)"
  scan_matches="$(printf '%s' "$scan_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("matches",""))' 2>/dev/null || echo "")"
  scan_rules="$(printf '%s' "$scan_json" | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin).get("rules",[])))' 2>/dev/null || echo "")"
  if [ "$scan_rc" -ne 0 ] || [ "$scan_status" != "clean" ]; then
    report_path="${out_dir}/report.blocked.txt"
    mv "$report_tmp" "$report_path"
    chmod 600 "$report_path" 2>/dev/null || true
    block "secret-shaped content detected in review report (rules: ${scan_rules:-unknown}); report quarantined" 3
  fi
fi

if [ "$codex_rc" -eq 124 ] || [ "$codex_rc" -eq 137 ]; then
  block "review exceeded overall deadline of ${review_timeout}s; process group terminated"
fi
if [ "$codex_rc" -ne 0 ]; then
  block "codex exec exited with code ${codex_rc} (see ${log_path})"
fi
if [ ! -s "$report_tmp" ]; then
  block "codex produced no review report (see ${log_path})"
fi

report_path="${out_dir}/report.md"
mv "$report_tmp" "$report_path"
chmod 600 "$report_path"

# Strict verdict: canonical verdict on the first line, exactly one verdict line,
# required sections present, and the reviewed head SHA referenced.
verdict="$(python3 - "$report_path" "$base_sha" "$head_sha" <<'PY'
import re
import sys

try:
    with open(sys.argv[1], "r", encoding="utf-8", errors="strict") as handle:
        text = handle.read()
except (OSError, UnicodeError):
    print("")
    raise SystemExit(0)
lines = text.splitlines()
base = sys.argv[2]
head = sys.argv[3]
if not lines:
    print("")
    raise SystemExit(0)
first = lines[0].strip()
m = re.fullmatch(r"VERDICT: (PASS|FINDINGS|BLOCKED)", first)
if not m:
    print("")
    raise SystemExit(0)
verdict_lines = [ln for ln in lines if re.match(r"\s*(?:[>#*_\-]+\s*)?VERDICT\s*:", ln)]
if len(verdict_lines) != 1:
    print("")
    raise SystemExit(0)
for section in ("## Summary", "## Findings", "## Tests run or missing", "## Residual risks", "## Reviewed revision"):
    if len(re.findall(r"(?m)^" + re.escape(section) + r"\s*$", text)) != 1:
        print("")
        raise SystemExit(0)
rev_headers = re.findall(r"(?m)^## Reviewed revision\s*$", text)
if len(rev_headers) != 1:
    print("")
    raise SystemExit(0)
msec = re.search(r"(?ms)^## Reviewed revision\s*$\n(.*?)(?=^## |\Z)", text)
if not msec:
    print("")
    raise SystemExit(0)
section_text = msec.group(1)
head_fields = re.findall(r"(?m)^Head:\s*([0-9a-f]{40})\s*$", section_text)
range_fields = re.findall(
    r"(?m)^Diff range:\s*([0-9a-f]{40})\.\.([0-9a-f]{40})\s*$", section_text
)
if len(head_fields) != 1 or head_fields[0] != head:
    print("")
    raise SystemExit(0)
if len(range_fields) != 1 or range_fields[0] != (base, head):
    print("")
    raise SystemExit(0)
print(m.group(1))
PY
)"
if [ -z "$verdict" ]; then
  block "review report failed strict verdict/revision validation (expected single canonical VERDICT line first, required sections, reviewed head SHA)"
fi
if [ "$verdict" = "BLOCKED" ]; then
  block "reviewer reported BLOCKED"
fi

stop_proxy
remove_worktree
if [ "$keep_worktree" != true ] && [ "$worktree_removed" != true ]; then
  status="blocked"
  reason="worktree cleanup failed: ${cleanup_error:-unknown}"
  write_meta
  echo "BLOCKED: $reason" >&2
  exit 2
fi

status="completed"
reason=""
write_meta

echo "status: ${status}"
echo "verdict: ${verdict}"
echo "base_sha: ${base_sha}"
echo "head_sha: ${head_sha}"
echo "diff_sha256: ${diff_sha256}"
echo "secret_scan: ${scan_status}"
echo "log_secret_scan: ${log_scan_status}"
echo "prompt: ${prompt_path}"
echo "report: ${report_path}"
echo "meta: ${meta_path}"
if [ "$print_report" = true ]; then
  cat "$report_path"
fi
exit 0
