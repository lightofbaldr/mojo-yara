#!/usr/bin/env bash
# run_side_by_side.sh — visual side-by-side demo of mojo-yara vs C yara.
#
# Builds the synthetic decoy corpus, runs both engines against each file,
# prints output in a two-column-ish layout, then confirms bit-equal output
# overall.
#
# Run from anywhere — it cd's to the repo root.

set -eu
cd "$(dirname "$0")/.."

YARA_BIN="$(command -v yara || true)"
MOJO_BIN="./build/mojo-yara"
RULES_DIR="corpora/rules"
COMBINED="/tmp/mojo-yara-demo-rules.yar"

# Pre-flight.
if [[ -z "$YARA_BIN" ]]; then
    echo "[ERROR] C yara not installed. Run: sudo apt install yara" >&2
    exit 2
fi
if [[ ! -x "$MOJO_BIN" ]]; then
    echo "[INFO] Building mojo-yara binary..."
    ~/.pixi/bin/pixi run mojo build -I src src/cli/main.mojo -o "$MOJO_BIN" 2>&1 | tail -3
fi

# Synthesize the decoy corpus.
bash ./demo/build_demo_corpus.sh > /dev/null

# Combine the rule files we want to demo with (just the four whose decoys we built).
{
    cat "$RULES_DIR/MALW_Pyinstaller_OSX.yar"
    cat "$RULES_DIR/MALW_TreasureHunt.yar"
    cat "$RULES_DIR/MALW_XMRIG_Miner.yar"
    cat "$RULES_DIR/GEN_PowerShell.yar"
} > "$COMBINED"

RULE_COUNT=$(grep -c "^rule " "$COMBINED")

# ── Pretty header ────────────────────────────────────────────────────────
echo ""
echo "================================================================="
echo "  mojo-yara × yara — side by side demo"
echo "================================================================="
echo ""
echo "Rules:  $RULE_COUNT  (from corpora/rules/, no module imports, no regex)"
echo "Files:  $(ls demo/files/*.txt | wc -l)  (synthetic decoys in demo/files/)"
echo ""
echo "----- the rule fixtures we're firing ----------------------------"
grep "^rule " "$COMBINED" | sed 's/^/  /'
echo ""

# ── Run each file through both engines side-by-side ──────────────────────
TOTAL_DIFF=0
for f in demo/files/*.txt; do
    name=$(basename "$f" .txt)
    bytes=$(stat -c %s "$f")
    echo "================================================================="
    echo "  TARGET: $f   ($bytes bytes)"
    echo "================================================================="
    yara_out=$("$YARA_BIN" "$COMBINED" "$f" 2>/dev/null | sort)
    mojo_out=$("$MOJO_BIN" "$COMBINED" "$f" 2>/dev/null | sort)

    # Print side by side using the `paste` trick. Pad with placeholders if either side is empty.
    if [[ -z "$yara_out" ]]; then yara_show="<no matches>"; else yara_show="$yara_out"; fi
    if [[ -z "$mojo_out" ]]; then mojo_show="<no matches>"; else mojo_show="$mojo_out"; fi

    printf "  %-40s  |  %-40s\n" "yara (C reference)" "mojo-yara (ours)"
    printf "  %-40s  +  %-40s\n" "----------------------------------------" "----------------------------------------"
    paste <(echo "$yara_show") <(echo "$mojo_show") | while IFS=$'\t' read -r a b; do
        printf "  %-40s  |  %-40s\n" "$a" "$b"
    done

    if [[ "$yara_out" == "$mojo_out" ]]; then
        echo "  → MATCH"
    else
        echo "  → DIFF"
        TOTAL_DIFF=$((TOTAL_DIFF + 1))
    fi
    echo ""
done

# ── Summary ─────────────────────────────────────────────────────────────
echo "================================================================="
if [[ $TOTAL_DIFF -eq 0 ]]; then
    echo "  RESULT: bit-equal output on every demo file"
else
    echo "  RESULT: $TOTAL_DIFF target(s) diverged"
fi
echo "================================================================="
echo ""

# ── Timing ──────────────────────────────────────────────────────────────
echo "----- timing (best of 3 runs against /usr/bin/python3.13) -------"
best_yara=999
best_mojo=999
for _ in 1 2 3; do
    t0=$(date +%s.%N); "$YARA_BIN" "$COMBINED" /usr/bin/python3.13 > /dev/null 2>&1 || true; t1=$(date +%s.%N)
    e=$(echo "$t1 - $t0" | bc)
    if (( $(echo "$e < $best_yara" | bc -l) )); then best_yara=$e; fi

    t0=$(date +%s.%N); "$MOJO_BIN" "$COMBINED" /usr/bin/python3.13 > /dev/null 2>&1 || true; t1=$(date +%s.%N)
    e=$(echo "$t1 - $t0" | bc)
    if (( $(echo "$e < $best_mojo" | bc -l) )); then best_mojo=$e; fi
done
printf "  yara:      %.3f s\n" "$best_yara"
printf "  mojo-yara: %.3f s\n" "$best_mojo"
ratio=$(echo "scale=2; $best_mojo / $best_yara" | bc)
printf "  ratio:     %sx (lower = faster; 1.0 = parity)\n" "$ratio"
echo ""
echo "(Phase 2c SIMD pass will narrow this. The optimization headroom is documented in docs/PERF.md.)"

exit $TOTAL_DIFF
