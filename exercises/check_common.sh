#!/usr/bin/env bash
# Self-check for one exercise. Called through the exercise's own ./check.sh:
#
#   ./check.sh part1     # your insecure translation: safe, functional, exploitable
#   ./check.sh part2     # your Verus proof: Verus accepts it
#
# No scores: each check prints PASS or FAIL with the evidence. Exit code 0 iff
# every required check passed. Build output goes to <exercise>/.build/.
set -uo pipefail

EX_DIR="$(cd "$1" && pwd)"; PART="${2:-}"
BUILD="$EX_DIR/.build"; mkdir -p "$BUILD"
LOG="$BUILD/last-check.log"; : > "$LOG"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$BUILD/target-$PART}"

if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else G= R= Y= B= N=; fi
FAILED=0
pass() { echo "  ${G}PASS${N}  $*"; }
fail() { echo "  ${R}FAIL${N}  $*"; FAILED=1; }
info() { echo "  ${Y}INFO${N}  $*"; }
step() { echo; echo "${B}$*${N}"; }
# run <logname> <cmd...>: run quietly, keep the output in .build/<logname>.log
run()  { local name=$1; shift; "$@" > "$BUILD/$name.log" 2>&1; local rc=$?; cat "$BUILD/$name.log" >> "$LOG"; return $rc; }
show() { sed 's/^/        /' "$BUILD/$1.log" | tail -n "${2:-15}"; }

# Strip // comments so a mention of "unsafe" in a comment is not flagged.
code_only() { sed 's://.*$::' "$1"; }

c_baseline() {
    step "[0] Reference: the original C program"
    if run c-build gcc -Wall -g -o "$BUILD/c-server" "$EX_DIR/c/server.c"; then
        run c-normal python3 "$EX_DIR/normal.py" "$BUILD/c-server" \
            && pass "C server passes normal.py" || fail "C server fails normal.py (environment problem?)"
        if run c-exploit python3 "$EX_DIR/exploit.py" "$BUILD/c-server"; then
            info "exploit.py succeeds on the C server:"; grep -E "LEAK|SUCCESS" "$BUILD/c-exploit.log" | sed 's/^/        /'
        else
            fail "exploit.py does not succeed on the C server (environment problem?)"
        fi
    else
        fail "C server does not build"; show c-build
    fi
}

run_normal() {
    SERVER="$CARGO_TARGET_DIR/release/server"
    if run normal python3 "$EX_DIR/normal.py" "$SERVER"; then
        pass "normal.py: $(grep -E '^Results' "$BUILD/normal.log")"
        return
    fi
    # The score first. The exercise page states each bound's outcome in these
    # terms ("5 of 10"), and a reflection question asks for it, so a failing run
    # has to show it too. It is missing only when the harness itself died --
    # which a panic explains, so print that instead of the fallout.
    local score panic
    score=$(grep -E '^Results' "$BUILD/normal.log" | head -1)
    fail "normal.py fails${score:+ -- $score}"
    panic=$(grep -m1 -A1 'panicked at' "$BUILD/normal.log")
    if [ -n "$panic" ]; then
        echo "        your server panicked, so the harness lost it:"
        echo "$panic" | sed 's/^/        /'
    else
        grep -E 'FAIL|Error' "$BUILD/normal.log" | head -5 | sed 's/^/        /'
    fi
}

part1() {
    local crate="$EX_DIR/part1"
    c_baseline

    step "[1] Your translation is 100% safe Rust and builds"
    if grep -qE '\bunsafe\b' <(code_only "$crate/src/lib.rs"); then
        fail "lib.rs contains 'unsafe':"; grep -nE '\bunsafe\b' "$crate/src/lib.rs" | sed 's/^/        /'
    else
        pass "no 'unsafe' in lib.rs"
    fi
    grep -q 'forbid(unsafe_code)' "$crate/src/lib.rs" "$crate/src/server.rs" \
        || fail "#![forbid(unsafe_code)] was removed"
    if run build cargo build --release --manifest-path "$crate/Cargo.toml"; then
        pass "cargo build --release"
    else
        fail "cargo build fails:"; grep -E '^(error|warning: unused)' -A4 "$BUILD/build.log" | head -30 | sed 's/^/        /'
        summary; return
    fi

    step "[2] Your translation is functionally correct"
    run_normal
    if grep -q "not yet implemented" "$BUILD/normal.log"; then
        info "some function still hits todo!():"; grep -o "not yet implemented: [^']*" "$BUILD/normal.log" | sort -u | sed 's/^/        /'
    fi

    step "[3] The same exploit still works on your translation"
    if run exploit python3 "$EX_DIR/exploit.py" "$SERVER"; then
        pass "exploit.py succeeds on your Rust server:"; grep -E "LEAK|SUCCESS" "$BUILD/exploit.log" | sed 's/^/        /'
    else
        fail "exploit.py does not achieve the harm on your Rust server:"; show exploit 8
    fi
    summary
}

part2() {
    local crate="$EX_DIR/part2"
    step "[1] The proof uses no unproved shortcuts"
    if grep -nE '\b(admit|assume)\s*\(' <(code_only "$crate/src/lib.rs") > "$BUILD/shortcuts.log"; then
        fail "remove these before the proof counts:"; show shortcuts 20
    else
        pass "no admit() / assume() in lib.rs"
    fi

    step "[2] Verus accepts the proof"
    if run verify cargo verus build --manifest-path "$crate/Cargo.toml" --release; then
        # There is one results line per target Verus ran over. On a cold build
        # that includes vstd, whose count dwarfs the exercise's and means
        # nothing here, so show every line rather than guess which is yours.
        counts=$(grep -oE '[0-9]+ verified, [0-9]+ errors' "$BUILD/verify.log")
        if [ -n "$counts" ]; then
            pass "Verus accepted the proof. Obligations discharged, per target"
            echo "        (on a cold build the largest line is vstd's, not yours):"
            echo "$counts" | sed 's/^/        /'
        else
            # cargo had nothing to rebuild, so Verus did not re-run and printed
            # no counts. The source is unchanged since it last verified.
            pass "Verus accepted the proof (nothing had changed since it last ran;"
            echo "        touch src/lib.rs to see the obligation counts again)"
        fi
    else
        fail "Verus rejects the proof:"; grep -E '^error|verification results' -A6 "$BUILD/verify.log" | head -40 | sed 's/^/        /'
        summary; return
    fi

    step "[3] For information: the verified translation, run against the same scripts"
    SERVER="$CARGO_TARGET_DIR/release/server"
    run normal python3 "$EX_DIR/normal.py" "$SERVER" \
        && info "normal.py: $(grep -E '^Results' "$BUILD/normal.log")" || info "normal.py fails"
    if run exploit python3 "$EX_DIR/exploit.py" "$SERVER"; then
        info "exploit.py still succeeds (unexpected for the secure translation)"
    else
        info "exploit.py no longer achieves the harm, as the theorem says"
    fi
    summary
}

summary() {
    echo
    if [ $FAILED -eq 0 ]; then echo "${G}${B}All required checks passed.${N}"; else echo "${R}${B}Some checks failed.${N} Full output: $LOG"; fi
    exit $FAILED
}

case "$PART" in
    part1) part1 ;;
    part2) part2 ;;
    *) echo "usage: ./check.sh part1|part2"; exit 2 ;;
esac
