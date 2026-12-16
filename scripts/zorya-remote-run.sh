#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
#
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

usage() {
  cat <<'EOF'
zorya-remote-run.sh — run Zorya on a remote Linux x86_64 host

Usage:
  scripts/zorya-remote-run.sh \
    --host user@linux-host \
    --binary /absolute/path/to/local/binary \
    [--remote-zorya-dir ~/zorya] \
    [--remote-run-root <remote-dir>] \
    [--output-dir ./zorya-remote-results] \
    [--ssh-port 22] \
    [--identity ~/.ssh/id_rsa] \
    [--keep-remote] \
    [--dry-run] \
    -- [zorya args...]

Notes:
  - Everything after '--' is passed to remote 'zorya' unchanged.
  - If no extra args are passed, defaults are:
      --mode main --lang go --compiler gc --thread-scheduling all-threads \
      --arg a --negate-path-exploration
  - The local binary is copied to a unique remote run directory.
  - After completion, '<remote-zorya-dir>/results' is downloaded locally.
  - --dry-run: print every ssh/scp command instead of executing it (no SSH needed).

Examples:
  scripts/zorya-remote-run.sh \
    --host user@linux-host \
    --binary /tmp/panic-send-closed-channel \
    -- --mode main --lang go --compiler gc --thread-scheduling all-threads \
       --arg "a" --negate-path-exploration

  scripts/zorya-remote-run.sh \
    --host user@linux-host \
    --binary /tmp/race-counter-c-gated \
    -- --mode main --lang c --thread-scheduling all-threads \
       --arg "a" --negate-path-exploration
EOF
}

HOST=""
BINARY=""
REMOTE_ZORYA_DIR="~/zorya"
REMOTE_RUN_ROOT=""
OUTPUT_DIR="./zorya-remote-results"
SSH_PORT="22"
IDENTITY=""
KEEP_REMOTE="false"
DRY_RUN="false"

ZORYA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      HOST="${2:-}"; shift 2 ;;
    --binary)
      BINARY="${2:-}"; shift 2 ;;
    --remote-zorya-dir)
      REMOTE_ZORYA_DIR="${2:-}"; shift 2 ;;
    --remote-run-root)
      REMOTE_RUN_ROOT="${2:-}"; shift 2 ;;
    --output-dir)
      OUTPUT_DIR="${2:-}"; shift 2 ;;
    --ssh-port)
      SSH_PORT="${2:-}"; shift 2 ;;
    --identity)
      IDENTITY="${2:-}"; shift 2 ;;
    --keep-remote)
      KEEP_REMOTE="true"; shift ;;
    --dry-run)
      DRY_RUN="true"; shift ;;
    --help|-h)
      usage; exit 0 ;;
    --)
      shift
      ZORYA_ARGS=("$@")
      break ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1 ;;
  esac
done

if [[ -z "$HOST" || -z "$BINARY" ]]; then
  echo "Error: --host and --binary are required." >&2
  usage
  exit 1
fi

if [[ ! -f "$BINARY" ]]; then
  echo "Error: binary not found: $BINARY" >&2
  exit 1
fi

if [[ ${#ZORYA_ARGS[@]} -eq 0 ]]; then
  ZORYA_ARGS=(
    --mode main
    --lang go
    --compiler gc
    --thread-scheduling all-threads
    --arg a
    --negate-path-exploration
  )
fi

SSH_OPTS=(-p "$SSH_PORT")
SCP_OPTS=(-P "$SSH_PORT")
if [[ -n "$IDENTITY" ]]; then
  SSH_OPTS+=(-i "$IDENTITY")
  SSH_OPTS+=(-o IdentitiesOnly=yes)
  SCP_OPTS+=(-i "$IDENTITY")
  SCP_OPTS+=(-o IdentitiesOnly=yes)
fi

# Dry-run helpers: print instead of executing
run_ssh() { ssh "${SSH_OPTS[@]}" "$@"; }
run_scp() { scp "${SCP_OPTS[@]}" "$@"; }
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[DRY-RUN] SSH opts: ${SSH_OPTS[*]}"
  echo "[DRY-RUN] SCP opts: ${SCP_OPTS[*]}"
  run_ssh() { echo "[DRY-RUN] ssh ${SSH_OPTS[*]} $*"; }
  run_scp() { echo "[DRY-RUN] scp ${SCP_OPTS[*]} $*"; }
fi

timestamp="$(date +%Y%m%d-%H%M%S)"
raw_binary_name="$(basename -- "$BINARY")"
# Restrict remote/local derived names to a strict allow-list so no byte of the
# local file name can ever be interpreted as shell syntax or path traversal.
safe_binary_name="$(printf '%s' "$raw_binary_name" | tr -c 'A-Za-z0-9._-' '_')"
safe_binary_name="${safe_binary_name#"${safe_binary_name%%[!.-]*}"}"
if [[ -z "$safe_binary_name" ]]; then
  safe_binary_name="target"
fi

mkdir -p -- "$OUTPUT_DIR"
local_result_dir="${OUTPUT_DIR%/}/${safe_binary_name}-${timestamp}"
mkdir -p -- "$local_result_dir"

echo "[1/5] Creating private remote run directory"
q_run_root="$(printf '%q' "$REMOTE_RUN_ROOT")"
create_run_dir_cmd="
set -euo pipefail
umask 077
root=${q_run_root}
if [[ -z \"\$root\" ]]; then
  root=\"\${XDG_CACHE_HOME:-\$HOME/.cache}/zorya-runs\"
else
  case \"\$root\" in
    '~') root=\"\$HOME\" ;;
    '~/'*) root=\"\$HOME/\${root#~/}\" ;;
  esac
fi
if [[ -L \"\$root\" ]]; then
  echo \"Error: remote run root is a symlink: \$root\" >&2
  exit 1
fi
if [[ -e \"\$root\" ]]; then
  if [[ ! -d \"\$root\" ]] || [[ ! -O \"\$root\" ]]; then
    echo \"Error: remote run root must be a directory owned by the current user: \$root\" >&2
    exit 1
  fi
  perm=\"\$(stat -c '%a' -- \"\$root\")\"
  if (( (8#\$perm & 8#022) != 0 )); then
    echo \"Error: remote run root is group/world writable (mode \$perm): \$root\" >&2
    exit 1
  fi
else
  mkdir -p -m 0700 -- \"\$root\"
fi
if [[ ! -d \"\$root\" ]] || [[ -L \"\$root\" ]] || [[ ! -O \"\$root\" ]]; then
  echo \"Error: remote run root ownership/type check failed: \$root\" >&2
  exit 1
fi
chmod 0700 -- \"\$root\"
# If staging inside a shared tmp directory, ensure no ancestor below it is owned by another user.
case \"\$root\" in
  /tmp/*|/var/tmp/*)
    cur=\"\$root\"
    while [[ \"\$cur\" != \"/tmp\" && \"\$cur\" != \"/var/tmp\" && \"\$cur\" != \"/\" ]]; do
      if [[ -L \"\$cur\" ]] || [[ ! -O \"\$cur\" ]]; then
        echo \"Error: untrusted path component under shared tmp: \$cur\" >&2
        exit 1
      fi
      cur=\"\$(dirname -- \"\$cur\")\"
    done
    ;;
esac
mktemp -d -- \"\${root%/}/run-XXXXXXXXXX\"
"

if [[ "$DRY_RUN" == "true" ]]; then
  remote_run_dir="${REMOTE_RUN_ROOT:-~/.cache/zorya-runs}/run-DRYRUN"
  run_ssh -- "$HOST" "bash -lc $(printf '%q' "$create_run_dir_cmd")"
else
  remote_run_dir="$(
    run_ssh -- "$HOST" "bash -lc $(printf '%q' "$create_run_dir_cmd")"
  )"
fi

if [[ -z "$remote_run_dir" || "$remote_run_dir" == "/" || "$remote_run_dir" == *$'\n'* ]]; then
  echo "Error: invalid remote run directory returned by remote host." >&2
  exit 1
fi
remote_binary="${remote_run_dir}/${safe_binary_name}"
echo "      remote run dir: ${remote_run_dir}"

echo "[2/5] Resolving remote Zorya directory"
q_zorya_dir_in="$(printf '%q' "$REMOTE_ZORYA_DIR")"
resolve_zorya_cmd="
set -euo pipefail
dir=${q_zorya_dir_in}
case \"\$dir\" in
  '~') dir=\"\$HOME\" ;;
  '~/'*) dir=\"\$HOME/\${dir#~/}\" ;;
esac
cd -- \"\$dir\" && pwd
"
if [[ "$DRY_RUN" == "true" ]]; then
  remote_zorya_dir_resolved="$REMOTE_ZORYA_DIR"
  run_ssh -- "$HOST" "bash -lc $(printf '%q' "$resolve_zorya_cmd")"
else
  remote_zorya_dir_resolved="$(
    run_ssh -- "$HOST" "bash -lc $(printf '%q' "$resolve_zorya_cmd")"
  )"
fi

if [[ -z "$remote_zorya_dir_resolved" || "$remote_zorya_dir_resolved" == *$'\n'* ]]; then
  echo "Error: unable to resolve remote Zorya directory: $REMOTE_ZORYA_DIR" >&2
  exit 1
fi

echo "      remote Zorya dir: ${remote_zorya_dir_resolved}"

echo "[3/5] Uploading binary to remote host"
run_scp -- "$BINARY" "${HOST}:${remote_binary}"

echo "[4/5] Running Zorya remotely"
escaped_args=""
for arg in "${ZORYA_ARGS[@]}"; do
  escaped_args+=" $(printf '%q' "$arg")"
done

q_zorya_dir="$(printf '%q' "$remote_zorya_dir_resolved")"
q_zorya_bin="$(printf '%q' "${remote_zorya_dir_resolved}/zorya")"
q_remote_binary="$(printf '%q' "$remote_binary")"

remote_cmd="
set -euo pipefail
if [[ ! -x ${q_zorya_bin} ]]; then
  echo 'Error: remote zorya wrapper not found or not executable' >&2
  exit 1
fi
chmod 0700 -- ${q_remote_binary}
cd -- ${q_zorya_dir}
${q_zorya_bin} ${q_remote_binary}${escaped_args}
"

run_ssh -- "$HOST" "bash -lc $(printf '%q' "$remote_cmd")"

echo "[5/5] Downloading remote results into: ${local_result_dir}"
run_scp -r -- "${HOST}:${remote_zorya_dir_resolved}/results" "${local_result_dir}/"

if [[ "$KEEP_REMOTE" == "true" ]]; then
  echo "[6/6] Keeping remote run directory: ${remote_run_dir}"
else
  echo "[6/6] Cleaning remote run directory"
  q_remote_run_dir="$(printf '%q' "$remote_run_dir")"
  run_ssh -- "$HOST" "rm -rf -- ${q_remote_run_dir}"
fi

echo ""
echo "Done."
echo "Local results: ${local_result_dir}/results"
echo "Key files:"
echo "  - ${local_result_dir}/results/plugin_findings.txt"
echo "  - ${local_result_dir}/results/vulnerability_log.txt"
echo "  - ${local_result_dir}/results/execution_trace.txt"
