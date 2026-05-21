#!/usr/bin/env bash
# run_diff.sh — bit-equal correctness oracle for mojo-yara.
#
# Runs every .yar file in corpora/rules/ against a list of target files
# through both the C `yara` reference and our `build/mojo-yara`. Diffs
# their sorted outputs. Exits 0 iff every (rule_file, target) produces
# the same set of match lines.
#
# Optional env var:
#   MOJO_YARA_BACKEND=scalar|gpu  (default: scalar)
# Use this as the gate before any optimization PR: if it diffs, the
# optimization broke something.

set -u
cd "$(dirname "$0")/../.."

RULES_DIR="corpora/rules"
COMBINED_RULES="/tmp/mojo-yara-oracle-rules.yar"
BIN="./build/mojo-yara"
BACKEND="${MOJO_YARA_BACKEND:-scalar}"

# Default target list — system binaries of varying sizes. Override by
# passing target paths as arguments to the script.
if [[ $# -gt 0 ]]; then
    TARGETS=("$@")
else
    TARGETS=(/bin/ls /bin/cat /bin/grep /bin/bash /usr/bin/python3.13)
fi

# Sanity
if ! command -v yara > /dev/null; then
    echo "[ERROR] C yara not installed. apt install yara" >&2
    exit 2
fi
if [[ ! -x "$BIN" ]]; then
    echo "[ERROR] $BIN not found. Run: pixi run mojo build -I src src/cli/main.mojo -o $BIN" >&2
    exit 2
fi

cat "$RULES_DIR"/*.yar > "$COMBINED_RULES"
RULE_COUNT=$(grep -c "^rule " "$COMBINED_RULES")
echo "Oracle: $RULE_COUNT rules × ${#TARGETS[@]} targets  (backend=$BACKEND)"

FAIL=0
for tgt in "${TARGETS[@]}"; do
    if [[ ! -f "$tgt" ]]; then
        echo "  $tgt — MISSING, skipping"
        continue
    fi
    yara_out=$(yara "$COMBINED_RULES" "$tgt" 2>/dev/null | sort)
    mojo_out=$("$BIN" --backend="$BACKEND" "$COMBINED_RULES" "$tgt" 2>/dev/null | sort)
    if [[ "$yara_out" == "$mojo_out" ]]; then
        sz=$(stat -c %s "$tgt")
        printf "  %-40s OK (%d bytes)\n" "$tgt" "$sz"
    else
        printf "  %-40s DIFF\n" "$tgt"
        echo "  --- yara"
        echo "$yara_out" | sed 's/^/    /'
        echo "  --- mojo-yara"
        echo "$mojo_out" | sed 's/^/    /'
        FAIL=1
    fi
done

if [[ $FAIL -eq 0 ]]; then
    echo "ORACLE: PASS  (backend=$BACKEND)"
    exit 0
else
    echo "ORACLE: FAIL  (backend=$BACKEND)"
    exit 1
fi
