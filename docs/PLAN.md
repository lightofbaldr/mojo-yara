# mojo-yara — build plan

This is the live plan. Updated as phases complete; commit messages reference the phase numbers.

## v0.1 phases (target: ~10 working days)

### Phase 1 — repo skeleton + parser (days 1-2)
- [x] Repo created, private, license + README + pixi.toml + layout
- [x] `src/parser/tokens.mojo` — token type enum + lexer (5/5 tests pass on Mojo 1.0.0b2)
- [x] `src/parser/ast.mojo` — Rule, StringDef (literal/hex/regex), Condition AST nodes (compiles green, used by parser)
- [x] `src/parser/parser.mojo` — recursive-descent, handles `rule X { strings: ... condition: ... }`
- [x] `tests/parser/test_*.mojo` — 17 tests pass (5 lexer + 12 AST round-trip across all v0.1 grammar features)
- **Exit criterion:** `pixi run test` parses all fixture rules without error and re-emits text that round-trips through the parser identically (modulo whitespace).

### Phase 2 — matching engine (days 3-5)
- [x] `src/matcher/aho_corasick.mojo` — multi-pattern literal matcher (8/8 tests; overlapping patterns, binary bytes, fail-link compression all verified)
- [x] `src/matcher/hex.mojo` — hex-pattern matcher with `??` / nibble wildcards (8/8 tests; full + high-nibble + low-nibble wildcards, MZ/PE header, jump rejection in v0.1)
- [ ] `src/matcher/simd.mojo` — SIMD-vectorized inner loop for the AC scanner (start with 32-byte lanes via Mojo's `SIMD[DType.uint8, 32]`)
- [x] `tests/matcher/test_*.mojo` — 16 tests pass (8 Aho-Corasick + 8 hex)
- **Exit criterion:** matcher produces correct match offsets on a corpus of 50 hand-built test cases.

### Phase 3 — condition evaluator + CLI (days 6-7)
- [x] `src/matcher/condition.mojo` — evaluate the parsed `Condition` AST against a match-set (16/16 tests)
- [x] `src/cli/main.mojo` — `mojo-yara <rules.yar> <target>` entrypoint (build/mojo-yara works end-to-end)
- [x] Plain-text output matching `yara`'s default format: `<rule_name> <target_path>` (bit-equal on test input)
- [ ] `--json` flag for machine-readable output
- **Exit criterion:** running the binary on a known rule + sample pair produces the same match line as `yara`.

### Phase 4 — correctness oracle (day 8)
- [x] `tests/oracle/run_diff.sh` — harness that diffs `mojo-yara` vs C `yara` over the rule corpus and a target list
- [x] Seed corpus: 30 rules from `Yara-Rules/rules` filtered to v0.1-compatible features. Targets are 5 system binaries (target samples deferred until v0.2 grammar lands).
- **Exit criterion:** zero diff across the seed corpus.

### Phase 5 — SIMD pass + benchmarks (days 9-10)
- [ ] Profile hot loop on the seed corpus (baseline numbers in docs/PERF.md: 20-25× slower than C yara — see exec criteria)
- [ ] Tune SIMD lane width based on profile data
- [ ] Benchmark vs `yara` C reference on (1) a few-rules / many-samples scenario, (2) a many-rules / few-large-files scenario
- [x] `docs/PERF.md` — baseline numbers + methodology + repro recipe
- **Exit criterion:** measurable speedup in at least one of the two scenarios, with reproducible methodology documented.

## v0.2+ queue (not in scope for v0.1)

- PCRE-equivalent regex strings (likely via a Mojo-native NFA/DFA, not by binding a C regex lib)
- Process-memory scanning (`/proc/<pid>/maps` walker + scan)
- Module imports — `pe`, `elf`, `hash`, `math`, `cuckoo` (one per minor release)
- GPU backend for large-corpus sweeps (MAX heterogeneous-compute path)
- YARA-X compatibility mode (separate output format)
- Performance / scaling work (distributed scan, mmap-only mode for huge files)

## Open architectural questions

- **Rule-compilation caching format.** YARA has `.yarc`; do we mirror it or define a Mojo-native serialized AST? Defer to v0.2.
- **Process-memory scanning safety.** YARA's process-scan needs ptrace; we need to think about scope (own process? sibling? arbitrary PID with sudo?). Defer to v0.2.
- **Module sandboxing.** YARA modules can execute logic over the scanned object (e.g., parse PE headers). Each module is its own surface area + correctness oracle. Pick by user demand, not by feature parity for its own sake.

## Reference

- libyara source: <https://github.com/VirusTotal/yara>
- YARA language docs: <https://yara.readthedocs.io>
- YARA-X (Rust rewrite, separate project; we are not blocked on its API choices): <https://github.com/VirusTotal/yara-x>
- Public rule corpora: `Yara-Rules/rules`, Florian Roth's `signature-base`
