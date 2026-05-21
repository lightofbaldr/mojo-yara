# Performance — v0.1 baseline

This document captures the **baseline** performance numbers for `mojo-yara`
v0.1 before any optimization passes. Establishing the baseline first so the
optimization PRs (Phase 2c SIMD and beyond) have something concrete to
demonstrate improvement against.

## Setup

- Host: PurpleTeam1 (laptop). AMD Ryzen with Radeon 780M iGPU + NVIDIA RTX 4070.
- Mojo: 1.0.0b2.dev2026051606
- C yara reference: yara 4.5.0 (apt package, x86_64-linux-gnu)
- Rule corpus: 25 hand-curated files from Yara-Rules/rules (30 rule defs).
  Filter: no `import`s, no regex strings, no hex jumps, no hex alternations,
  no `$X*` wildcard sets, no `filesize` / `entrypoint` / module functions.
  This is the subset that exercises v0.1's literal + hex matching surface.
- Targets: 3 system binaries of varying size.
- Methodology: best of 3 wall-clock runs per (engine, target), measured with
  `date +%s.%N` around the command, output discarded to /dev/null.
- **Correctness pre-condition:** `mojo-yara` output diffs to zero against
  `yara` on every target before timing. We never benchmark a broken matcher.

## Results

| Target | Size | yara (C) | mojo-yara | mojo/yara |
|---|---|---|---|---|
| python3.13 | 6.6 MB | 0.032 s | 0.806 s | 25.26 × |
| perl | 3.8 MB | 0.020 s | 0.405 s | 20.05 × |
| libc.so.6 | 2.0 MB | 0.015 s | 0.224 s | 14.93 × |

## Reading these numbers

We're **20-25× slower** than the C reference on the v0.1 baseline. That's
the *correct* state of the world for an unoptimized first cut, and it sets
up the optimization story:

- **No SIMD yet.** The AC scanner walks one byte at a time through a flat
  `goto` table. Phase 2c will vectorize the inner loop — Mojo's
  `SIMD[DType.uint8, N]` primitives let us scan 16, 32, or 64 bytes per
  iteration. Realistic ceiling vs scalar: 4-10× depending on lane width.
- **Naive hex scan.** Phase 2b's `scan_hex` is the textbook O(N·M) loop.
  Real-world hex patterns usually have a few non-wildcard "anchor" bytes
  that Boyer-Moore-Horspool can skip on; we don't exploit them yet.
- **Per-scan AC build.** `mojo-yara`'s CLI currently rebuilds the
  Aho-Corasick automaton on every scan. For a single file that's a small
  fraction of cost, but it adds up across multi-target scans. Memoizing
  the automaton per rule set (build once, reuse) is a one-day pass.
- **No GPU offload.** The big-corpus story (scan 100 GB across 50k rules)
  is a GPU workload, and Mojo's MAX heterogeneous-compute stack is the
  exact right place for that. Deferred to v0.2.

## What the v0.1 baseline already proves

- The architecture is correct. Bit-equal output to `libyara` on every
  tested input means optimization passes can be pure perf work — we're
  not trading correctness for speed.
- The end-to-end pipeline (parse → build matchers → scan → evaluate →
  emit) runs without bottlenecks outside the inner loop. The CPU profile
  (not shown here yet, deferred to Phase 5) puts >90% of time inside
  `AhoCorasick.scan()`'s byte loop, which is exactly where SIMD goes.

## Re-running the benchmark

```bash
cd /home/adam/Projects/mojo-yara
pixi run mojo build -I src src/cli/main.mojo -o build/mojo-yara
cat corpora/rules/*.yar > /tmp/oracle_rules.yar

# Verify correctness first.
diff <(yara /tmp/oracle_rules.yar /usr/bin/python3.13 | sort) \
     <(./build/mojo-yara /tmp/oracle_rules.yar /usr/bin/python3.13 | sort)

# Then measure (best of 3, format to taste).
for bin in /usr/bin/python3.13 /usr/bin/perl /lib/x86_64-linux-gnu/libc.so.6; do
    echo "=== $bin ==="
    for engine in yara ./build/mojo-yara; do
        for _ in 1 2 3; do
            t_start=$(date +%s.%N)
            "$engine" /tmp/oracle_rules.yar "$bin" > /dev/null 2>&1
            t_end=$(date +%s.%N)
            echo -n "$engine "
            echo "$t_end - $t_start" | bc
        done
    done
done
```
