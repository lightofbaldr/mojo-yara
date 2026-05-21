#!/usr/bin/env bash
# build_demo_corpus.sh — synthesize decoy files that trigger specific YARA rules
# WITHOUT containing actual malware.
#
# Each file is plain text with marker strings drawn from the rule's `strings:`
# section. Useful for side-by-side scanner comparisons that won't trip an
# IDS/IPS or get the host flagged by any AV.
#
# Output: ./demo/files/

set -eu

OUT="$(dirname "$0")/files"
mkdir -p "$OUT"

# ── 1. Pyinstaller MachO marker ──────────────────────────────────────────
# Rule: any of ($a, $b) where $a="pyi-runtime-tmpdir", $b="pyi-bootloader-ignore-signals"
cat > "$OUT/pyinstaller_decoy.txt" <<'EOF'
This is a synthetic test file used as a decoy for YARA scanner verification.
It contains the string pyi-runtime-tmpdir to trigger the MachO_File_pyinstaller rule.
No actual malware code is present. Safe to commit, safe to scan.
EOF

# ── 2. TreasureHunt POS marker ────────────────────────────────────────────
# Rule: all of ($a, $b, $c) — need ALL three strings to fire
cat > "$OUT/treasurehunt_decoy.txt" <<'EOF'
Synthetic TreasureHunt decoy for scanner verification.
Markers (NOT executable code, just literal ASCII strings):
  treasureHunter.pdb
  jucheck
  cmdLineDecrypted
Purpose: exercise YARA's "all of them" boolean combinator.
EOF

# ── 3. XMRig crypto miner marker ─────────────────────────────────────────
# Rule: just $a1 = "stratum+tcp" needed.
cat > "$OUT/xmrig_decoy.txt" <<'EOF'
Synthetic XMRig decoy for scanner verification.
Trigger string: stratum+tcp
(This is just plaintext — it's the mining-pool protocol identifier YARA looks for.)
EOF

# ── 4. PowerShell command-line marker ────────────────────────────────────
# Rule: $s1 and (($s2 or $s3 or $s10) and ($s4 or $s5 or $s11) and ($s8 or $s9))
# Needs: "powershell" + one of {-ep bypass | -nop | -executionpolicy bypass}
#                     + one of {-win hidden | -windowstyle hidden | -w hidden}
#                     + one of {-enc | -encodedcommand}
cat > "$OUT/powershell_decoy.txt" <<'EOF'
Synthetic PowerShell command-line decoy for scanner verification.
Sample invocation (NOT executed, just literal text in this file):
  powershell -ep bypass -win hidden -enc SGVsbG8=
Demonstrates YARA's nested boolean combinators (s1 AND (group1 OR-group AND group2 OR-group AND group3 OR-group)).
EOF

# ── 5. Clean control file ─────────────────────────────────────────────────
# Should match NOTHING. Establishes the "no false positives" half of the demo.
cat > "$OUT/clean_decoy.txt" <<'EOF'
This is a control file containing ordinary English prose.
It exists so the demo can show that both scanners correctly emit zero matches
on inputs that don't contain any of the rule indicators.
The quick brown fox jumps over the lazy dog. Lorem ipsum dolor sit amet,
consectetur adipiscing elit. Pack my box with five dozen liquor jugs.
EOF

echo "wrote demo files to: $OUT"
ls -la "$OUT"
