"""scalar.mojo — reference scan loop. The correctness floor.

Single-byte-at-a-time walk through the compressed AC `goto` table. Every
other backend in this repo (`simd_cpu`, `gpu`) must produce *bit-identical*
match output to this one on identical inputs — that's the cross-backend
invariant.

This is intentionally the simplest possible scan loop. No SIMD, no parallel
chunks, no overlap. ~10 lines of real code. Read this when you need to
remember what the algorithm actually does.
"""

from gpu_match.automaton import Automaton, Match, ALPHABET


def scan(automaton: Automaton, data: List[UInt8]) -> List[Match]:
    """Walk `data` through `automaton`, emit every match.

    Match order: by *end position*. For multiple patterns terminating at the
    same byte, order is the order pattern ids were added to that state's
    output list during compile (insertion order).
    """
    var matches = List[Match]()
    var state: Int = 0
    var n = len(data)
    for i in range(n):
        var b = Int(data[i])
        state = automaton.goto[state * ALPHABET + b]
        var nout = len(automaton.output[state])
        if nout > 0:
            for k in range(nout):
                var pid = automaton.output[state][k]
                var start = i - automaton.pat_len[pid] + 1
                matches.append(Match(pid, start))
    return matches^


def scan_bytes_from_string(automaton: Automaton, data: String) -> List[Match]:
    """Convenience: scan a Mojo String's bytes. Caller-side cost is the
    String → List[UInt8] copy; for hot paths, build the byte list once
    and call `scan` directly."""
    var b = data.as_bytes()
    var bb = List[UInt8]()
    for i in range(len(b)):
        bb.append(b[i])
    return scan(automaton, bb)
