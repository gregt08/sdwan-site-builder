#!/usr/bin/env bash
# Launch an independent, read-only Codex review of an exact PR base..head diff.
#
# Creates an isolated worktree checked out at the exact head SHA, renders the
# trusted neutral prompt from review/independent-codex-review-prompt.md, runs a
# fresh ephemeral read-only Codex session inside a minimal bubblewrap sandbox
# (empty isolated HOME/CODEX_HOME, auth.json only, no lab env/files/MCP config),
# scans the report for secret-shaped content, and records SHA evidence.
#
# Usage:
#   scripts/independent_codex_review.sh --pr 236 --base <sha> --head <sha> \
#       [--repo <path>] [--out-dir <path>] [--repo-slug owner/repo] \
#       [--template <path>] [--codex-bin codex] [--keep-worktree] [--print-report]
#
# Exit codes: 0 review completed (PASS/FINDINGS), 2 blocked, 3 secret-scan block.

set -euo pipefail

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

pr=""
base_arg=""
head_arg=""
repo_arg="$script_dir/.."
repo_slug_arg=""
out_dir_arg=""
template="${script_dir}/../review/independent-codex-review-prompt.md"
codex_bin="codex"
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
    --template)
      [ "$#" -ge 2 ] || { echo "missing value for --template" >&2; usage >&2; exit 2; }
      template="$2"; shift 2 ;;
    --codex-bin)
      [ "$#" -ge 2 ] || { echo "missing value for --codex-bin" >&2; usage >&2; exit 2; }
      codex_bin="$2"; shift 2 ;;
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

if [ -z "$out_dir_arg" ]; then
  out_dir_arg="$(mktemp -d "${TMPDIR:-/tmp}/independent-codex-review.XXXXXX")"
fi
mkdir -p "$out_dir_arg"
out_dir="$(cd "$out_dir_arg" && pwd)"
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
wt_created=false
worktree_removed=false
prompt_path=""
report_path=""
log_path=""
codex_rc=""
verdict=""
scan_status=""
scan_matches=""
scan_rules=""
isolation_method=""
session_home=""
started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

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
  IR_PROMPT_PATH="$prompt_path" \
  IR_REPORT_PATH="$report_path" \
  IR_LOG_PATH="$log_path" \
  IR_CODEX_RC="$codex_rc" \
  IR_VERDICT="$verdict" \
  IR_SCAN_STATUS="$scan_status" \
  IR_SCAN_MATCHES="$scan_matches" \
  IR_SCAN_RULES="$scan_rules" \
  IR_ISOLATION_METHOD="$isolation_method" \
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
    "isolation_method": text("IR_ISOLATION_METHOD"),
    "started_at": text("IR_STARTED_AT"),
    "finished_at": text("IR_FINISHED_AT"),
}
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(meta, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
}

remove_worktree() {
  if [ "$wt_created" != true ]; then
    return 0
  fi
  if [ "$keep_worktree" = true ]; then
    worktree_removed=false
    return 0
  fi
  if [ "$worktree_removed" != true ]; then
    git -C "$repo" worktree remove --force "$wt" >/dev/null 2>&1 || true
    worktree_removed=true
  fi
}

cleanup() {
  remove_worktree
  if [ "$keep_worktree" != true ] && [ -n "$wt_parent" ]; then
    rm -rf "$wt_parent"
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
  write_meta
  echo "BLOCKED: $message" >&2
  exit "$code"
}

# Resolve the repository and slug first.
if [ ! -d "$repo_arg" ]; then
  block "repository directory not found: $repo_arg"
fi
repo="$(cd "$repo_arg" && pwd)"
if ! git -C "$repo" rev-parse --git-dir >/dev/null 2>&1; then
  block "not a git repository: $repo"
fi
if [ -n "$repo_slug_arg" ]; then
  repo_slug="$repo_slug_arg"
else
  origin_url="$(git -C "$repo" remote get-url origin 2>/dev/null || true)"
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
base_sha="$(git -C "$repo" rev-parse --verify --quiet "${base_arg}^{commit}" || true)"
if [ -z "$base_sha" ]; then
  block "base commit not found in repository: $base_arg"
fi
head_sha="$(git -C "$repo" rev-parse --verify --quiet "${head_arg}^{commit}" || true)"
if [ -z "$head_sha" ]; then
  block "head commit not found in repository: $head_arg"
fi
merge_base="$(git -C "$repo" merge-base "$base_sha" "$head_sha" 2>/dev/null || true)"
if [ "$merge_base" != "$base_sha" ]; then
  block "base commit is not an ancestor of head (base=${base_sha} merge-base=${merge_base})"
fi
if git -C "$repo" diff --quiet "$base_sha" "$head_sha"; then
  block "empty diff between base and head"
fi

diff_sha256="$(git -C "$repo" diff "$base_sha" "$head_sha" | sha256sum | awk '{print $1}')"
diff_stat="$(git -C "$repo" diff --stat "$base_sha" "$head_sha" | tail -n 1 | tr -s ' ')"

if [ ! -f "$template" ]; then
  block "review prompt template not found: $template"
fi

wt_parent="$(mktemp -d "${TMPDIR:-/tmp}/independent-codex-review-wt.XXXXXX")"
wt="${wt_parent}/worktree"
if ! git -C "$repo" worktree add --detach "$wt" "$head_sha" >"${out_dir}/worktree-add.log" 2>&1; then
  block "git worktree add failed (see ${out_dir}/worktree-add.log)"
fi
wt_created=true
actual_head="$(git -C "$wt" rev-parse HEAD)"
if [ "$actual_head" != "$head_sha" ]; then
  block "worktree HEAD mismatch: expected ${head_sha}, got ${actual_head}"
fi
if [ -n "$(git -C "$wt" status --porcelain)" ]; then
  block "worktree is not clean at head ${head_sha}"
fi

prompt_path="${out_dir}/prompt.md"
sed \
  -e "s|{{REPO_SLUG}}|${repo_slug}|g" \
  -e "s|{{PR_NUMBER}}|${pr}|g" \
  -e "s|{{BASE_SHA}}|${base_sha}|g" \
  -e "s|{{HEAD_SHA}}|${head_sha}|g" \
  "$template" > "$prompt_path"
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

source_codex_home="${CODEX_HOME:-$HOME/.codex}"
if [ ! -r "${source_codex_home}/auth.json" ]; then
  block "no readable Codex auth.json at ${source_codex_home}/auth.json; cannot provision isolated CODEX_HOME"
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

# Ephemeral HOME/CODEX_HOME: only auth.json is provisioned, so lab files under
# the real HOME/CODEX_HOME and any user config/MCP servers are absent.
session_home="$(mktemp -d "${TMPDIR:-/tmp}/independent-codex-review-home.XXXXXX")"
chmod 700 "$session_home"
mkdir -p "${session_home}/.codex" "${session_home}/review-output"
chmod 700 "${session_home}/.codex" "${session_home}/review-output"
cp "${source_codex_home}/auth.json" "${session_home}/.codex/auth.json"
chmod 600 "${session_home}/.codex/auth.json"

report_tmp="${session_home}/review-output/report.md"
report_in_sandbox="/home/reviewer/review-output/report.md"
log_path="${out_dir}/codex.log"

bwrap_args=(
  --die-with-parent
  --unshare-pid
  --unshare-ipc
  --unshare-uts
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
  --bind "$session_home" /home/reviewer
  --ro-bind "${repo}/.git" "${repo}/.git"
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
set +e
(
  bwrap "${bwrap_args[@]}" \
    --clearenv \
    --setenv HOME /home/reviewer \
    --setenv CODEX_HOME /home/reviewer/.codex \
    --setenv PATH "$sandbox_path" \
    --setenv LANG "${LANG:-C.UTF-8}" \
    --setenv LC_ALL "${LC_ALL:-C.UTF-8}" \
    --setenv TERM "${TERM:-dumb}" \
    --setenv GIT_OPTIONAL_LOCKS 0 \
    "$codex_exec_path" exec \
      --ephemeral \
      --sandbox read-only \
      --ignore-user-config \
      --ignore-rules \
      -C /work \
      -o "$report_in_sandbox" \
      - < "$prompt_path" > "$log_path" 2>&1
)
codex_rc=$?
set -e
if [ "$codex_rc" -ne 0 ]; then
  block "codex exec exited with code ${codex_rc} (see ${log_path})"
fi
if [ ! -s "$report_tmp" ]; then
  block "codex produced no review report (see ${log_path})"
fi

set +e
scan_json="$(python3 "${script_dir}/scan_review_report.py" "$report_tmp")"
scan_rc=$?
set -e
scan_status="$(printf '%s' "$scan_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status","error"))' 2>/dev/null || echo error)"
scan_matches="$(printf '%s' "$scan_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("matches",""))' 2>/dev/null || echo "")"
scan_rules="$(printf '%s' "$scan_json" | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin).get("rules",[])))' 2>/dev/null || echo "")"

if [ "$scan_rc" -ne 0 ] || [ "$scan_status" != "clean" ]; then
  report_path="${out_dir}/report.blocked.txt"
  mv "$report_tmp" "$report_path"
  chmod 600 "$report_path" 2>/dev/null || true
  block "secret-shaped content detected in review report (rules: ${scan_rules:-unknown}); report quarantined" 3
fi

report_path="${out_dir}/report.md"
mv "$report_tmp" "$report_path"

verdict="$(python3 - "$report_path" <<'PY'
import re
import sys

try:
    with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
except OSError:
    text = ""
match = re.search(
    r"(?im)^[\s>#*_\-]*VERDICT[\s#*_\-]*:\s*(PASS|FINDINGS|BLOCKED)\b", text
)
print(match.group(1) if match else "")
PY
)"
if [ -z "$verdict" ]; then
  block "review report has no valid VERDICT line (expected PASS, FINDINGS, or BLOCKED)"
fi
if [ "$verdict" = "BLOCKED" ]; then
  block "reviewer reported BLOCKED"
fi

status="completed"
reason=""
remove_worktree
write_meta

echo "status: ${status}"
echo "verdict: ${verdict}"
echo "base_sha: ${base_sha}"
echo "head_sha: ${head_sha}"
echo "diff_sha256: ${diff_sha256}"
echo "secret_scan: ${scan_status}"
echo "prompt: ${prompt_path}"
echo "report: ${report_path}"
echo "meta: ${meta_path}"
if [ "$print_report" = true ]; then
  cat "$report_path"
fi
exit 0
