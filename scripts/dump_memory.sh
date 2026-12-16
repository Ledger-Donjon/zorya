#!/bin/bash

# SPDX-FileCopyrightText: 2025 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
#
# SPDX-License-Identifier: Apache-2.0

# Get the absolute path of the Zorya project directory
ZORYA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPTS_DUMP="$ZORYA_DIR/scripts/scripts_dump_registers_memory"
RESULTS_DIR="$ZORYA_DIR/results"
DUMPS_DIR="$RESULTS_DIR/initialization_data/dumps"
MEMORY_MAP_PATH="$RESULTS_DIR/initialization_data/memory_mapping.txt"
CPU_MAP_PATH="$RESULTS_DIR/initialization_data/cpu_mapping.txt"
DUMP_COMMANDS_PATH="$RESULTS_DIR/initialization_data/dump_commands.txt"

# Ensure the files exist and are empty
mkdir -p "$(dirname "$CPU_MAP_PATH")"
mkdir -p "$(dirname "$MEMORY_MAP_PATH")"
: > "$CPU_MAP_PATH"
: > "$MEMORY_MAP_PATH"

BIN_PATH="$1"
START_POINT="$2" 
ENTRY_POINT="$3"
# Each remaining parameter is one argv entry of the target, kept verbatim:
# empty and whitespace-only arguments are valid inputs (e.g. a seed of "   ").
TARGET_ARGS=("${@:4}")
# gdb runs the inferior through /bin/sh, so `set args` needs every argument
# single-quoted for a POSIX shell.
ARGS=""
for _a in "${TARGET_ARGS[@]}"; do
    if [[ "$_a" == *$'\n'* ]]; then
        echo "WARNING: argument contains a newline, which gdb's 'set args' cannot carry; it will be truncated."
    fi
    ARGS+=" '${_a//"'"/"'\\''"}'"
done
ARGS="${ARGS# }"

if [ -z "$BIN_PATH" ] || [ -z "$START_POINT" ]; then
    echo "Usage: ./scripts/dump_memory.sh /path/to/bin <start_point> <arguments>"
    exit 1
fi

# Fail early and clearly if the target binary does not exist on THIS machine.
# Without this, realpath returns empty and the capture launches with no binary,
# which later surfaces as a confusing "gdbstub did not start listening" error.
if [ ! -e "$BIN_PATH" ]; then
    echo "ERROR: target binary not found: $BIN_PATH"
    echo "       Pass a path that exists on this machine. Paths like"
    echo "       /testbin/testbin-linux from the issue thread are the reporter's"
    echo "       container paths, not yours."
    exit 1
fi

# Ensure BIN_PATH is an absolute path
BIN_PATH="$(realpath "$BIN_PATH")"
BIN_NAME="$(basename "$BIN_PATH")"

# Clean up and prepare the dumps directory
if [ -d "$DUMPS_DIR" ]; then
    echo "Cleaning up existing contents in the dumps directory..."
    rm -rf "$DUMPS_DIR"/*
else
    echo "Creating the dumps directory..."
    mkdir -p "$DUMPS_DIR"
fi

# Clean up and prepare the threads directory
THREADS_DIR="$RESULTS_DIR/initialization_data/threads"
if [ -d "$THREADS_DIR" ]; then
    echo "Cleaning up existing thread dumps from previous runs..."
    rm -rf "$THREADS_DIR"/*
else
    echo "Creating the threads directory..."
    mkdir -p "$THREADS_DIR"
fi

# Locate helper scripts
PARSE_SCRIPT="$SCRIPTS_DUMP/parse_and_generate.py"
EXECUTE_SCRIPT="$SCRIPTS_DUMP/execute_commands.py"

# Check if helper scripts exist
if [ ! -f "$PARSE_SCRIPT" ] || [ ! -f "$EXECUTE_SCRIPT" ]; then
    echo "Error: Helper scripts not found in $SCRIPTS_DUMP"
    exit 1
fi

echo "Running GDB locally to generate CPU and memory mappings..."
cd "$SCRIPTS_DUMP"

# Redirect GDB output to log files
GDB_LOG="$RESULTS_DIR/initialization_data/gdb_log.txt"

##############################################################################
# Helper: run_gdb – wraps GDB in a PTY via `script` when FORCE_PTY is set.
# This makes the child process believe stdout/stdin are a real terminal, which
# is required when the target binary (e.g. kubectl) checks isatty().
#
# Usage: run_gdb <redirect_mode> <gdb_args...>
#   redirect_mode: "overwrite" (&>)  or "append" (&>>)
##############################################################################
run_gdb() {
    local redirect_mode="$1"; shift

    if [[ "${FORCE_PTY:-false}" == "true" ]]; then
        # Build the full GDB command as a single string so `script -c` can run it
        local gdb_cmd="gdb"
        for arg in "$@"; do
            gdb_cmd+=" $(printf '%q' "$arg")"
        done

        if [[ "$redirect_mode" == "overwrite" ]]; then
            script -qefc "$gdb_cmd" /dev/null &> "$GDB_LOG"
        else
            script -qefc "$gdb_cmd" /dev/null &>> "$GDB_LOG"
        fi
    else
        if [[ "$redirect_mode" == "overwrite" ]]; then
            gdb "$@" &> "$GDB_LOG"
        else
            gdb "$@" &>> "$GDB_LOG"
        fi
    fi
}

# ---------------------------------------------------------------------------
# Capture backends. Both produce the same artifacts under
# results/initialization_data: cpu_mapping.txt (info all-registers),
# memory_mapping.txt (GDB info-proc-mappings format), dumps/*.bin and
# threads/*.json.
# ---------------------------------------------------------------------------

# Native ptrace-based capture (default on real x86-64 Linux hosts). A single
# GDB -batch session drives mapping, registers, memory dumps and thread state
# from the same live process.
capture_native() {
    # Single unified GDB session: mapping + registers + memory dumps + threads.
    # All data comes from the SAME process so that dynamically-allocated Go
    # runtime regions (goroutine stacks, heap arenas) are captured correctly.
    echo "Executing mapping, registers, memory dumps, and thread state capture in a single GDB session..."
    run_gdb overwrite -batch \
        -ex "set auto-load safe-path /" \
        -ex "set pagination off" \
        -ex "set style enabled off" \
        -ex "set confirm off" \
        -ex "file $BIN_PATH" \
        -ex "set args ${ARGS}" \
        -ex "show args" \
        -ex "break *$START_POINT" \
        -ex "run" \
        -ex "set logging file $MEMORY_MAP_PATH" \
        -ex "set logging enabled on" \
        -ex "info proc mappings" \
        -ex "set logging enabled off" \
        -ex "shell python3 $PARSE_SCRIPT" \
        -ex "set logging file $CPU_MAP_PATH" \
        -ex "set logging enabled on" \
        -ex "info all-registers" \
        -ex "set logging enabled off" \
        -ex "source execute_commands.py" \
        -ex "exec $DUMP_COMMANDS_PATH" \
        -ex "source $SCRIPTS_DUMP/dump_threads.py" \
        -ex "dump-threads" \
        -ex "quit"

    local gdb_exit=$?
    if [ $gdb_exit -ne 0 ]; then
        echo ""
        echo "ERROR: GDB exited with code $gdb_exit. Check $GDB_LOG for details."
        exit 1
    fi

    # Detect if the program exited without hitting the breakpoint
    if grep -q "exited normally\|exited with code\|No current process" "$GDB_LOG" 2>/dev/null; then
        if ! grep -q "hit Breakpoint\|Breakpoint [0-9].*main\." "$GDB_LOG" 2>/dev/null; then
            echo ""
            echo "==============================================================================="
            echo "ERROR: The program exited before reaching the breakpoint at $START_POINT."
            echo "==============================================================================="
            echo ""
            echo "  The binary ran to completion without stopping at your target address."
            echo "  This typically happens when:"
            echo ""
            echo "  1. The address is not on the execution path for the given arguments."
            echo "     The program may take a different branch (e.g., argument validation"
            echo "     fails and the program exits with a usage message before reaching"
            echo "     your target address)."
            echo ""
            echo "  2. The address falls in the middle of a multi-byte instruction."
            echo "     GDB's breakpoint corrupts the instruction, causing the program to"
            echo "     behave incorrectly. Verify your address with:"
            echo "       objdump -d --start-address=$START_POINT <binary> | head -5"
            echo ""
            echo "  3. The program crashes or calls os.Exit() before reaching the address."
            echo ""
            # Show what the program printed (if anything) to help diagnose
            PROG_OUTPUT=$(grep -v "^warning:\|^Breakpoint\|^$\|^\[New\|^\[LWP\|^This GDB\|^Enable debug\|^Debuginfod\|^To make\|^Loaded\|^Cleaned\|^Error:\|^The program\|^No current\|^Argument list\|^Use \`info\|set auto-load\|set pagination\|set style\|set confirm\|^$" "$GDB_LOG" 2>/dev/null | head -5)
            if [[ -n "$PROG_OUTPUT" ]]; then
                echo "  The program printed the following before exiting:"
                echo "$PROG_OUTPUT" | while IFS= read -r line; do echo "    > $line"; done
                echo ""
            fi
            echo "  Full GDB log: $GDB_LOG"
            echo ""
            exit 1
        fi
    fi
}

# qemu-user gdbstub capture (for emulated hosts, e.g. an AMD64 image on Apple
# Silicon / ARM). qemu-user cannot serve ptrace register reads or
# `info proc mappings`, but its built-in gdbstub serves registers, memory and
# the guest's emulated /proc/self/maps (via vFile). We convert that maps file
# into the GDB info-proc-mappings format so the rest of the pipeline is
# unchanged (parse_and_generate.py, execute_commands.py, dump_threads.py).
capture_qemu_user() {
    if [ -n "${ZORYA_GDBSTUB_PORT:-}" ]; then
        echo "ERROR: ZORYA_GDBSTUB_PORT (TCP gdbstub) is disabled because qemu-user binds"
        echo "       TCP ports on all interfaces without authentication. Leave unset to use"
        echo "       a private Unix-domain socket, or set ZORYA_GDBSTUB_SOCKET to a path"
        echo "       inside an owner-only (0700) directory."
        exit 1
    fi

    local sock_dir=""
    local sock=""
    if [ -n "${ZORYA_GDBSTUB_SOCKET:-}" ]; then
        sock="$ZORYA_GDBSTUB_SOCKET"
        if [ -e "$sock" ] || [ -L "$sock" ]; then
            echo "ERROR: ZORYA_GDBSTUB_SOCKET already exists: $sock (refusing to connect to pre-existing endpoint)."
            exit 1
        fi
        local sock_parent
        sock_parent="$(dirname "$sock")"
        if [ ! -d "$sock_parent" ] || [ -L "$sock_parent" ] || [ ! -O "$sock_parent" ]; then
            echo "ERROR: parent directory of ZORYA_GDBSTUB_SOCKET must exist, not be a symlink, and be owned by the current user: $sock_parent"
            exit 1
        fi
        local parent_perm
        parent_perm="$(stat -c '%a' "$sock_parent" 2>/dev/null || echo 777)"
        if [ $(( 8#$parent_perm & 8#077 )) -ne 0 ]; then
            echo "ERROR: parent directory of ZORYA_GDBSTUB_SOCKET must not be accessible by group/others (got mode $parent_perm): $sock_parent"
            exit 1
        fi
    else
        sock_dir="$(mktemp -d "${TMPDIR:-/tmp}/zorya-gdbstub.XXXXXX")" || {
            echo "ERROR: failed to create private directory for qemu-user gdbstub socket."
            exit 1
        }
        chmod 700 "$sock_dir" || {
            rm -rf "$sock_dir"
            exit 1
        }
        sock="$sock_dir/gdb.sock"
    fi

    local guest_maps="$RESULTS_DIR/initialization_data/guest_self_maps.txt"
    local convert="$SCRIPTS_DUMP/procmaps_to_mapping.py"
    # Keep the target's own stdout/stderr and GDB's session log in SEPARATE
    # files. That separation is what lets the self-diagnosis below tell apart
    # "the target ran (produced output) but the gdbstub never halted it" from
    # "the gdbstub halted fine, the breakpoint was just never hit".
    local qemu_log="$RESULTS_DIR/initialization_data/qemu_target.txt"
    local qgdb_log="$RESULTS_DIR/initialization_data/gdb_qemu_log.txt"
    : > "$qemu_log"
    : > "$qgdb_log"
    local qemu_pid=""
    cleanup_qemu_stub() {
        if [ -n "$qemu_pid" ]; then
            kill "$qemu_pid" 2>/dev/null || true
            kill -9 "$qemu_pid" 2>/dev/null || true
            wait "$qemu_pid" 2>/dev/null || true
            qemu_pid=""
        fi
        if [ -n "$sock_dir" ]; then
            rm -rf "$sock_dir"
            sock_dir=""
        elif [ -n "$sock" ]; then
            rm -f "$sock"
        fi
    }
    trap cleanup_qemu_stub EXIT INT TERM

    local qemu_bin
    qemu_bin="$(command -v qemu-x86_64-static || command -v qemu-x86_64)"
    if [ -z "$qemu_bin" ]; then
        echo "ERROR: qemu-user not found (looked for qemu-x86_64-static / qemu-x86_64)."
        echo "       Install qemu-user-static to use the qemu-user capture path."
        exit 1
    fi

    # Pick a GDB that can actually decode the x86-64 target. On a non-x86 host
    # (e.g. a native arm64 container on Apple Silicon) the default `gdb` is
    # arm64-only: it speaks arm64 registers, so the x86-64 register packet from
    # the stub is rejected and rip/rsp are unreadable at entry. gdb-multiarch is
    # required there, so prefer it whenever it is available.
    local gdb_bin
    gdb_bin="$(command -v gdb-multiarch || command -v gdb)"
    if [ -z "$gdb_bin" ]; then
        echo "ERROR: no gdb found (looked for gdb-multiarch / gdb)."
        echo "       Install gdb (and gdb-multiarch on non-x86 hosts)."
        exit 1
    fi
    local host_arch
    host_arch="$(uname -m)"
    if [ "$host_arch" != "x86_64" ] && [ "$host_arch" != "amd64" ] \
       && ! command -v gdb-multiarch >/dev/null 2>&1; then
        echo "ERROR: on a $host_arch host, GDB must be able to debug x86-64 targets"
        echo "       over the qemu-user stub, but only a native $host_arch gdb was found."
        echo "       Install gdb-multiarch and re-run:"
        echo "           apt-get install -y gdb-multiarch"
        exit 1
    fi

    # Final pre-launch check: fail closed if the socket path appeared before qemu started.
    if [ -e "$sock" ] || [ -L "$sock" ]; then
        echo "ERROR: gdbstub socket path already exists before launch: $sock"
        exit 1
    fi

    echo "Launching target under qemu-user gdbstub: $qemu_bin -g $sock"
    "$qemu_bin" -g "$sock" "$BIN_PATH" "${TARGET_ARGS[@]}" > "$qemu_log" 2>&1 &
    qemu_pid=$!

    # Wait for the launched qemu process to create and bind our private Unix
    # socket. Do not open a client connection to probe it (qemu-user accepts
    # only one debugger connection), and abort immediately if qemu exits.
    local waited=0
    local ready=false
    while [ $waited -lt 100 ]; do
        if ! kill -0 "$qemu_pid" 2>/dev/null; then
            echo "ERROR: qemu-user exited before creating gdbstub socket $sock. See $qemu_log."
            exit 1
        fi
        if [ -S "$sock" ] && [ ! -L "$sock" ] && [ -O "$sock" ]; then
            if command -v ss >/dev/null 2>&1; then
                if ss -lxH 2>/dev/null | grep -Fq "$sock"; then
                    ready=true
                    break
                fi
            else
                sleep 0.1
                ready=true
                break
            fi
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    if [ "$ready" != true ]; then
        echo "ERROR: qemu-user gdbstub did not start listening on $sock within ~10s. See $qemu_log."
        exit 1
    fi

    echo "Connecting GDB to the gdbstub and capturing registers, maps, memory and threads..."
    # An ENTRY-register probe (bracketed by ZORYA_ENTRY_* markers) runs BEFORE
    # `continue`. On success it is harmless; on failure it is the key signal:
    # if GDB can read rip/rsp here, the gdbstub genuinely works and any later
    # failure is a breakpoint-address problem, not an emulation/ptrace one.
    "$gdb_bin" -q -batch \
        -ex "set auto-load safe-path /" \
        -ex "set pagination off" \
        -ex "set style enabled off" \
        -ex "set confirm off" \
        -ex "set sysroot /" \
        -ex "file $BIN_PATH" \
        -ex "set architecture i386:x86-64" \
        -ex "target remote $sock" \
        -ex "echo \nZORYA_ENTRY_BEGIN\n" \
        -ex "info registers rip rsp" \
        -ex "echo ZORYA_ENTRY_END\n" \
        -ex "break *$START_POINT" \
        -ex "continue" \
        -ex "set logging file $CPU_MAP_PATH" \
        -ex "set logging enabled on" \
        -ex "info all-registers" \
        -ex "set logging enabled off" \
        -ex "remote get /proc/self/maps $guest_maps" \
        -ex "shell python3 $convert $guest_maps $MEMORY_MAP_PATH" \
        -ex "shell python3 $PARSE_SCRIPT" \
        -ex "source execute_commands.py" \
        -ex "exec $DUMP_COMMANDS_PATH" \
        -ex "source $SCRIPTS_DUMP/dump_threads.py" \
        -ex "dump-threads" \
        -ex "quit" > "$qgdb_log" 2>&1
    local gdb_exit=$?

    cleanup_qemu_stub
    trap - EXIT INT TERM

    # Fold the qemu-user session logs into the shared GDB_LOG so the rest of
    # the script (and the user) still has a single place to look.
    {
        echo "=== qemu-user target output (qemu_target.txt) ==="
        cat "$qemu_log" 2>/dev/null
        echo "=== qemu-user GDB session (gdb_qemu_log.txt) ==="
        cat "$qgdb_log" 2>/dev/null
    } >> "$GDB_LOG" 2>/dev/null

    # ---- Self-diagnosis ---------------------------------------------------
    # entry_ok : did the gdbstub let us read rip at entry (before continue)?
    local entry_ok=false
    if awk '/ZORYA_ENTRY_BEGIN/{f=1;next} /ZORYA_ENTRY_END/{f=0} f' "$qgdb_log" 2>/dev/null \
        | grep -Eq '^rip[[:space:]]+0x[0-9a-fA-F]+'; then
        entry_ok=true
    fi
    # ran_to_exit : did the target run to completion instead of stopping?
    local ran_to_exit=false
    if grep -Eq "exited (normally|with code)|has no registers now|not being run|No current process" "$qgdb_log" 2>/dev/null; then
        ran_to_exit=true
    fi
    # target_ran : did the target actually emit any output of its own?
    local target_ran=false
    if [ -s "$qemu_log" ]; then
        target_ran=true
    fi
    # arch_mismatch : did GDB reject the x86-64 target description? This is the
    # signature of a non-multiarch (arm64-only) gdb talking to the x86-64 stub.
    local arch_mismatch=false
    if grep -Eq "packet reply is too long|Invalid register|Architecture rejected target-supplied description|architecture .* is not compatible|Truncated register" "$qgdb_log" 2>/dev/null; then
        arch_mismatch=true
    fi
    # gdb_is_multiarch : are we already using a multiarch-capable gdb?
    local gdb_is_multiarch=false
    case "$(basename "$gdb_bin")" in gdb-multiarch) gdb_is_multiarch=true;; esac
    local host_is_x86=false
    case "$host_arch" in x86_64|amd64) host_is_x86=true;; esac

    if [ $gdb_exit -ne 0 ] || ! cpu_dump_has_registers; then
        echo ""
        echo "==============================================================================="
        echo "ERROR: qemu-user gdbstub capture produced no usable register data."
        echo "==============================================================================="
        echo ""
        if [ "$arch_mismatch" = true ] || { [ "$entry_ok" = false ] && [ "$host_is_x86" = false ] && [ "$gdb_is_multiarch" = false ]; }; then
            # GDB could not decode the x86-64 target on a non-x86 host: the gdb
            # in use only understands the host (arm64) architecture.
            echo "  Diagnosis: GDB cannot decode the x86-64 target on this $host_arch host."
            echo "  It attached to the stub but rejected the x86-64 register set, so"
            echo "  rip/rsp were unreadable at entry. A plain $host_arch gdb only speaks"
            echo "  $host_arch registers."
            echo ""
            echo "  Fix: install gdb-multiarch and re-run the same command (this script"
            echo "  prefers gdb-multiarch automatically once it is present):"
            echo "      apt-get install -y gdb-multiarch"
            echo ""
            echo "  This is the good case: a native arm64 container with gdb-multiarch +"
            echo "  qemu-user is a single emulation layer and should complete the capture."
        elif [ "$entry_ok" = false ] && [ "$host_is_x86" = true ]; then
            # x86_64-reporting container that still can't halt at entry: the
            # classic linux/amd64-on-Apple-Silicon nested-emulation case.
            echo "  Diagnosis: qemu's gdbstub did not halt the target at entry."
            echo "  GDB attached but could not read even rip/rsp before 'continue'"
            if [ "$target_ran" = true ]; then
                echo "  and the target still produced output (it ran on its own)."
            else
                echo "  (the target may have exited immediately)."
            fi
            echo ""
            echo "  The container reports $host_arch under qemu-user. If this is a"
            echo "  --platform linux/amd64 container on Apple Silicon, GDB and the"
            echo "  qemu-x86_64 we launch are themselves emulated, so 'qemu-x86_64 -g'"
            echo "  runs emulated-inside-emulated and its halt-at-entry is unreliable."
            echo ""
            echo "  Fix: use a single emulation layer, e.g.:"
            echo "    - a native arm64 Linux container with gdb-multiarch + qemu-user, or"
            echo "    - a full-system x86-64 VM (qemu-system-x86_64 / UTM / Colima x86-64),"
            echo "      or a native/remote x86-64 Linux runner."
        elif [ "$ran_to_exit" = true ]; then
            # Stub works (we read rip at entry); the breakpoint was never hit.
            # Most common reason: the requested address IS the entry point, where
            # the stub already halts, so `continue` steps over it and never hits
            # it again. Detect that explicitly by comparing to the probed rip.
            local entry_rip same_addr=false
            entry_rip=$(awk '/ZORYA_ENTRY_BEGIN/{f=1;next} /ZORYA_ENTRY_END/{f=0} f && $1=="rip"{print $2; exit}' "$qgdb_log" 2>/dev/null)
            if [ -n "$entry_rip" ] && [ "$(( entry_rip ))" -eq "$(( START_POINT ))" ]; then
                same_addr=true
            fi
            echo "  Diagnosis: the gdbstub works, GDB read rip/rsp at entry, but the"
            echo "  target ran to exit without hitting the breakpoint at $START_POINT."
            echo ""
            if [ "$same_addr" = true ]; then
                echo "  Cause: your breakpoint $START_POINT is the program entry point"
                echo "  ($entry_rip), where the stub already halts. 'continue' steps over"
                echo "  the current instruction, so a breakpoint on the entry is never hit"
                echo "  again. Breakpoint insertion itself is fine."
                echo ""
                echo "  Fix: pass a downstream address, not the ELF entry. For a Go binary,"
                echo "  main.main is a good choice:"
                echo "      nm $BIN_PATH | awk '/ T main\\.main\$/{print \"0x\"\$1}'"
                echo "      # or:  objdump -d $BIN_PATH | grep '<main.main>:'"
                echo "  then use that value as the start point."
            else
                echo "  The emulation is fine; the breakpoint address is the problem:"
                echo "    1. PIE/ASLR: for a position-independent executable the file address"
                echo "       is not the runtime address. Rebuild the target with -no-pie, or"
                echo "       pass the runtime address (load base + offset)."
                echo "    2. The address is off the execution path for these arguments, or"
                echo "       falls mid-instruction. Verify it with:"
                echo "         objdump -d --start-address=$START_POINT $BIN_PATH | head -5"
            fi
        else
            echo "  The target did not stop at the breakpoint and no registers were"
            echo "  captured. Inspect the logs below to see how far execution got."
        fi
        echo ""
        echo "  qemu target output: $qemu_log"
        echo "  GDB session log:    $qgdb_log"
        echo "  Combined log:       $GDB_LOG"
        echo ""
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# Capture-mode selection. Keep the native path as the default on real x86-64
# Linux; use qemu-user on emulated hosts. NOTE: `uname -m` is NOT reliable here
# because a linux/amd64 container on Apple Silicon still reports x86_64, so we
# probe binfmt_misc and, as a safety net, retry via qemu-user if a native
# capture yields a register-less dump.
#   ZORYA_CAPTURE=auto (default) | native | qemu-user
# ---------------------------------------------------------------------------
ZORYA_CAPTURE="${ZORYA_CAPTURE:-auto}"

cpu_dump_has_registers() {
    grep -Eq '^[[:space:]]*(rax|rip|rsp|rbp)[[:space:]]+0x[0-9a-fA-F]+' "$CPU_MAP_PATH" 2>/dev/null
}

running_under_qemu_user() {
    # A present binfmt_misc entry means x86-64 ELFs are executed via qemu-user.
    [ -e /proc/sys/fs/binfmt_misc/qemu-x86_64 ]
}

case "$ZORYA_CAPTURE" in
    native)
        capture_native
        ;;
    qemu-user)
        capture_qemu_user
        ;;
    auto)
        if running_under_qemu_user; then
            echo "Detected qemu-user emulation (binfmt_misc/qemu-x86_64); using gdbstub capture."
            capture_qemu_user
        else
            capture_native
            if ! cpu_dump_has_registers; then
                echo "Native capture produced no usable registers; retrying via qemu-user gdbstub..."
                capture_qemu_user
            fi
        fi
        ;;
    *)
        echo "ERROR: unknown ZORYA_CAPTURE='$ZORYA_CAPTURE' (expected auto|native|qemu-user)."
        exit 1
        ;;
esac

if [ ! -s "$MEMORY_MAP_PATH" ]; then
    echo ""
    echo "ERROR: Failed to generate memory_mapping.txt."
    echo "  The memory mapping dump is empty. Check $GDB_LOG for details."
    exit 1
fi

if [ ! -s "$CPU_MAP_PATH" ]; then
    echo ""
    echo "ERROR: Failed to generate cpu_mapping.txt."
    echo "  The CPU register dump is empty, GDB likely did not stop at the breakpoint."
    echo "  Check $GDB_LOG for details."
    exit 1
fi

# Some GDB / container combinations leak diagnostic lines into the logfiles
# via the console stream. On Apple Silicon Docker AMD64 (QEMU-user), GDB's
# ptrace probes can intermittently fail between commands and emit
# "Couldn't get registers: Input/output error" straight into the currently
# active logfile. Strip these lines defensively so downstream parsers get
# clean input.
for dump_file in "$MEMORY_MAP_PATH" "$CPU_MAP_PATH"; do
    if [ -s "$dump_file" ]; then
        sed -i \
            -e "/^Couldn't get registers:/d" \
            -e "/^warning:/d" \
            "$dump_file"
    fi
done

# The register dump must contain at least one canonical x86-64 register row
# ("rax", "rip", …). If it doesn't, the entire ptrace-based capture was
# degenerate: proceeding would run Zorya with rip = rsp = every flag = 0,
# producing meaningless traces. Detect that here and abort with a clear
# message pointing at the likely root cause.
if ! grep -Eq '^[[:space:]]*(rax|rip|rsp|rbp)[[:space:]]+0x[0-9a-fA-F]+' "$CPU_MAP_PATH"; then
    echo ""
    echo "==============================================================================="
    echo "ERROR: GDB produced no usable register data in $CPU_MAP_PATH."
    echo "==============================================================================="
    echo ""
    echo "  Symptom: the file has bytes but no 'rax/rip/rsp/rbp <hex>' rows,"
    echo "           which means \`info all-registers\` produced only diagnostics."
    echo ""
    echo "  Most common cause: GDB cannot ptrace the inferior in this environment."
    echo "  Look for lines like 'Couldn't get registers: Input/output error' in:"
    echo "    $GDB_LOG"
    echo ""
    echo "  This is a known limitation of running an AMD64 image on a non-x86"
    echo "  host (e.g. Apple Silicon / ARM) via QEMU user-mode emulation:"
    echo "  qemu-user emulates the CPU but does not implement PTRACE_GETREGS,"
    echo "  so GDB can attach and hit the breakpoint yet never read registers."
    echo ""
    echo "  You need an environment where ptrace returns real x86-64 registers:"
    echo "    1. Re-run on a native AMD64 host (real Intel/AMD Linux box or an"
    echo "       x86-64 cloud VM)."
    echo "    2. Use a full-system x86-64 VM (qemu-system-x86_64, UTM, or Colima"
    echo "       in x86-64 VM mode), the guest has a real x86-64 kernel, so"
    echo "       ptrace works end-to-end. See the commented QEMU section at the"
    echo "       end of this script."
    echo ""
    echo "  Note: --cap-add=SYS_PTRACE / --security-opt seccomp=unconfined only"
    echo "  help when a security policy blocks ptrace. They will not help here,"
    echo "  because ptrace attach already works, it is qemu-user's register"
    echo "  emulation that is missing."
    echo ""
    exit 1
fi

if [ ! -s "$DUMP_COMMANDS_PATH" ]; then
    echo ""
    echo "ERROR: Failed to generate dump_commands.txt."
    echo "  The memory dump command file is empty. Check $GDB_LOG for details."
    exit 1
fi

echo "Generating dump_commands.txt using parse_and_generate.py..."
DUMP_CMD_COUNT=$(wc -l < "$DUMP_COMMANDS_PATH")
echo "Command file generated successfully with $DUMP_CMD_COUNT commands."
echo "Dump commands executed successfully in GDB."
echo "Dumping thread states (registers + TLS bases)..."

# Check if thread dumps were created
if [ -d "$THREADS_DIR" ] && [ "$(ls -A $THREADS_DIR 2>/dev/null)" ]; then
    THREAD_COUNT=$(find "$THREADS_DIR" -name "thread_*.json" | wc -l)
    echo "Successfully dumped $THREAD_COUNT thread(s) to $THREADS_DIR"
else
    echo "Warning: No thread dumps found. Single-threaded execution will be assumed."
fi

echo "All dumps completed. Logs available in $GDB_LOG."
echo "Outputs available in $RESULTS_DIR/initialization_data."


# SCRIPT IF YOU WANT TO USE QEMU WITGH ANOTHER CPU MODEL 

#!/bin/bash

# BIN_PATH="$1"
# START_POINT="${2:-main}"  # Default to 'main' if not provided

# if [ -z "$BIN_PATH" ]; then
#     echo "Usage: ./scripts/dump_memory.sh /path/to/bin [start_point]"
#     exit 1
# fi

# # Ensure BIN_PATH is an absolute path
# BIN_PATH="$(realpath "$BIN_PATH")"
# BIN_NAME="$(basename "$BIN_PATH")"

# # Get the absolute paths
# ZORYA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# SCRIPTS_DIR="$ZORYA_DIR/scripts"
# QEMU_CLOUDIMG_DIR="$ZORYA_DIR/external/qemu-cloudimg"
# QEMU_MOUNT_DIR="$ZORYA_DIR/external/qemu-mount"

# # Reset cpu_mapping.txt and memory_mapping.txt if they already exist
# echo "Resetting cpu_mapping.txt and memory_mapping.txt if they exist..."
# > "$QEMU_MOUNT_DIR/cpu_mapping.txt" 2>/dev/null || true
# > "$QEMU_MOUNT_DIR/memory_mapping.txt" 2>/dev/null || true

# # Check and clear /dumps directory if it exists
# DUMPS_DIR="$QEMU_MOUNT_DIR/dumps"
# if [ -d "$DUMPS_DIR" ]; then
#     echo -e "\rClearing existing contents of /dumps directory..."
#     rm -rf "$DUMPS_DIR"/* > /dev/null 2>&1
# else
#     echo -e "\rCreating /dumps directory..."
#     mkdir "$DUMPS_DIR"
# fi

# # Function to clean up QEMU process
# cleanup() {
#     echo -e "\rShutting down the virtual machine...\r"
#     if ps -p "$QEMU_PID" > /dev/null; then
#         sudo kill "$QEMU_PID" > /dev/null 2>&1
#     fi
# }
# trap cleanup EXIT

# echo "Terminating any existing QEMU instances..."
# sudo killall qemu-system-x86_64 > /dev/null 2>&1 || true

# echo -e "\rPreparing QEMU environment..."
# mkdir -p "$QEMU_CLOUDIMG_DIR" "$QEMU_MOUNT_DIR"

# # Download cloud image if not already downloaded
# if [ ! -f "$QEMU_CLOUDIMG_DIR/jammy-server-cloudimg-amd64.img" ]; then
#     echo -e "\rDownloading Ubuntu cloud image..."
#     cd "$QEMU_CLOUDIMG_DIR"
#     wget -q https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img
#     qemu-img resize jammy-server-cloudimg-amd64.img +10G > /dev/null
# fi

# echo -e "\rCopying binary and helper scripts to shared folder..."
# BIN_DEST="$QEMU_MOUNT_DIR/$BIN_NAME"
# if [ "$(realpath "$BIN_PATH")" != "$(realpath "$BIN_DEST")" ]; then
#     cp -u "$BIN_PATH" "$BIN_DEST" > /dev/null 2>&1
# fi

# for file in "execute_commands.py" "parse_and_generate.py"; do
#     SRC_FILE="$ZORYA_DIR/external/qemu-mount/$file"
#     DEST_FILE="$QEMU_MOUNT_DIR/$file"
#     if [ "$(realpath "$SRC_FILE")" != "$(realpath "$DEST_FILE")" ]; then
#         cp -u "$SRC_FILE" "$DEST_FILE" > /dev/null 2>&1
#     fi
# done

# echo "Starting QEMU virtual machine..."
# sudo qemu-system-x86_64 \
#     -cpu Opteron_G1 \
#     -m 2048 \
#     -drive file="$QEMU_CLOUDIMG_DIR/jammy-server-cloudimg-amd64.img",format=qcow2 \
#     -seed 12345 \
#     -net nic \
#     -net user,hostfwd=tcp::2222-:22 \
#     -fsdev local,id=fsdev0,path="$QEMU_MOUNT_DIR",security_model=mapped \
#     -device virtio-9p-pci,fsdev=fsdev0,mount_tag=hostshare \
#     -virtfs local,path="$QEMU_MOUNT_DIR",security_model=mapped,mount_tag=hostshare \
#     -nographic \
#     > "$ZORYA_DIR/qemu_log.txt" 2>&1 &

# QEMU_PID=$!

# # Function to display an adaptive progress bar
# progress_bar() {
#     local duration=$1
#     local elapsed=0
#     local cols=$(tput cols)
#     local max_bar_width=$((cols - 30))
#     local bar_width=50

#     if [ "$max_bar_width" -lt 20 ]; then
#         bar_width=10
#     elif [ "$max_bar_width" -lt "$bar_width" ]; then
#         bar_width=$max_bar_width
#     fi

#     while [ $elapsed -le $duration ]; do
#         local percent=$(( 100 * elapsed / duration ))
#         local filled=$(( bar_width * elapsed / duration ))
#         local bar=$(printf "%-${bar_width}s" "$(printf "#%.0s" $(seq 1 $filled))")
#         printf "\rStabilizing SSH connection: [%s] %3d%%" "$bar" "$percent"
#         sleep 1
#         elapsed=$((elapsed + 1))
#     done
# }

# echo -e "\rWaiting for SSH to become available..."
# timeout=500
# elapsed=0
# while ! nc -z localhost 2222; do
#     sleep 5
#     elapsed=$((elapsed + 5))
#     if [ "$elapsed" -ge "$timeout" ]; then
#         echo -e "\rTimed out waiting for SSH to become available."
#         exit 1
#     fi
# done
# echo -e "\rSSH is now available."

# progress_bar 70

# echo
# echo -e "\rPreparing to run GDB commands inside the VM..."

# if ! command -v sshpass > /dev/null; then
#     echo "sshpass could not be found. Please install it (e.g., sudo apt install sshpass)."
#     exit 1
# fi

# SSH_PASSWORD="ubuntu"
# SSH_COMMAND="sshpass -p $SSH_PASSWORD ssh -t -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ubuntu@localhost -p 2222"

# echo -e "\rMounting shared folder inside the VM..."
# $SSH_COMMAND << EOF > /dev/null 2>>"$ZORYA_DIR/qemu_log.txt"
# sudo mkdir -p /mnt/host
# sudo mount -t 9p -o trans=virtio hostshare /mnt/host
# EOF

# echo -e "\rRunning GDB to generate cpu_mapping.txt and memory_mapping.txt..."
# $SSH_COMMAND << EOF > /dev/null 2>>"$ZORYA_DIR/qemu_log.txt"
# cd /mnt/host
# sudo gdb ./$BIN_NAME -batch \
#     -ex "break *$START_POINT" \
#     -ex "run < /dev/null" \
#     -ex "set logging file /mnt/host/cpu_mapping.txt" \
#     -ex "set logging on" \
#     -ex "info all-registers" \
#     -ex "set logging off" \
#     -ex "set logging file /mnt/host/memory_mapping.txt" \
#     -ex "set logging on" \
#     -ex "info proc mappings" \
#     -ex "set logging off" \
#     -ex "quit"
# EOF

# if [ ! -s "$QEMU_MOUNT_DIR/cpu_mapping.txt" ] || [ ! -s "$QEMU_MOUNT_DIR/memory_mapping.txt" ]; then
#     echo "Error: Failed to generate cpu_mapping.txt or memory_mapping.txt."
#     exit 1
# fi
# echo -e "\rMemory and CPU register dumps generated successfully."

# echo -e "\rGenerating dump_commands.txt using parse_and_generate.py..."
# cd "$QEMU_MOUNT_DIR"
# python3 parse_and_generate.py > /dev/null 2>&1
# echo -e "\rdump_commands.txt generated successfully."

# echo -e "\rExecuting dump commands in GDB inside the VM..."
# $SSH_COMMAND << EOF > /dev/null 2>>"$ZORYA_DIR/qemu_log.txt"
# cd /mnt/host
# sudo gdb ./$BIN_NAME -batch \
#     -ex "source execute_commands.py" \
#     -ex "exec dump_commands.txt" \
#     -ex "quit"
# EOF

# echo -e "\rDump commands executed successfully in GDB."