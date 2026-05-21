"""automaton.mojo — Aho-Corasick automaton builder.

Compiles a set of byte-string patterns into an automaton that all backends
(scalar / simd-cpu / gpu) execute identically. The build step is pure CPU
code; the differences live in the scan loop.

State layout (cache-friendly, GPU-upload-friendly):
- States are 0..N-1. State 0 is the root.
- `goto` is a flat `List[Int]` of length N*256: `goto[state*256 + b]` is the
  next state when at `state` and reading byte `b`. After build, every entry
  is a valid state (no NO_EDGE sentinels in the final automaton — they've
  been compressed along fail links so the scan loop is one lookup per byte).
- `fail` is `List[Int]` of length N: failure link for each state.
  Kept for diagnostics; the compressed `goto` makes it unnecessary at scan time.
- `output` is `List[List[Int]]` of length N: pattern ids ending at or
  suffix-reachable from each state. Pre-merged at build time.
- `pat_len` is `List[Int]` of length M (pattern count): length of each pattern,
  so backends can convert "match ends at offset X" → "match starts at
  X - pat_len + 1".

This is the same builder mojo-yara uses today (`src/matcher/aho_corasick.mojo`)
ported here so multiple backends can sit on top of it. mojo-yara's CLI will
import this once mojo-multimatch has its v0.1.
"""


comptime ALPHABET: Int = 256
comptime _NO_EDGE: Int = -1   # build-time sentinel only; not present after compression


struct Match(Copyable, Movable):
    """One match: which pattern fired and where it started in the scanned input.

    Backends all emit `Match` lists in identical (pattern_id, offset) order
    for identical inputs — that's the cross-backend correctness contract.
    """
    var pattern_id: Int
    var offset: Int

    def __init__(out self, pattern_id: Int, offset: Int):
        self.pattern_id = pattern_id
        self.offset = offset


struct Automaton(Copyable, Movable):
    """A compiled, ready-to-scan AC automaton. Immutable after construction;
    a single Automaton is safe to share across many concurrent scans, which
    matters for the GPU backend (upload once, scan many)."""
    var goto: List[Int]            # flat, length N*ALPHABET
    var fail: List[Int]            # length N (diagnostics)
    var output: List[List[Int]]    # length N
    var pat_len: List[Int]         # length M
    var num_states: Int
    var max_pat_len: Int            # for GPU boundary-overlap calculation

    def __init__(out self,
                 var goto: List[Int],
                 var fail: List[Int],
                 var output: List[List[Int]],
                 var pat_len: List[Int],
                 num_states: Int,
                 max_pat_len: Int):
        self.goto = goto^
        self.fail = fail^
        self.output = output^
        self.pat_len = pat_len^
        self.num_states = num_states
        self.max_pat_len = max_pat_len


def compile_automaton(var patterns: List[List[UInt8]]) raises -> Automaton:
    """Build an Aho-Corasick automaton from `patterns`.

    `patterns[i]` is the byte string of pattern id `i`. Empty patterns are
    rejected — they'd match at every position, which is never what the
    caller wants. Duplicate patterns are allowed; both ids end up on the
    same terminal state's output list.

    Returns an `Automaton` whose `goto`/`fail`/`output` are sized to the
    number of distinct states the trie ended up with, and whose `goto` has
    been compressed along fail links so backend `scan()` loops can do
    `state = goto[state*256 + b]` without ever checking for missing edges.
    """
    # Validate + snapshot pattern lengths.
    var pat_len = List[Int]()
    var max_pat_len: Int = 0
    for i in range(len(patterns)):
        var plen = len(patterns[i])
        if plen == 0:
            raise Error(String("empty pattern at id ") + String(i))
        pat_len.append(plen)
        if plen > max_pat_len:
            max_pat_len = plen

    # Trie build.
    var goto = List[Int]()
    var output = List[List[Int]]()
    _ensure_state(goto, output, 0)

    for pid in range(len(patterns)):
        var state: Int = 0
        for j in range(len(patterns[pid])):
            var b = Int(patterns[pid][j])
            var idx = state * ALPHABET + b
            var nxt = goto[idx]
            if nxt == _NO_EDGE:
                var new_state = len(output)
                _ensure_state(goto, output, new_state)
                goto[idx] = new_state
                state = new_state
            else:
                state = nxt
        output[state].append(pid)

    # BFS for failure links + goto compression.
    var num_states = len(output)
    var fail = List[Int]()
    for _ in range(num_states):
        fail.append(0)

    var queue = List[Int]()
    var qhead: Int = 0
    for b in range(ALPHABET):
        var idx = 0 * ALPHABET + b
        var nxt = goto[idx]
        if nxt == _NO_EDGE:
            goto[idx] = 0
        else:
            fail[nxt] = 0
            queue.append(nxt)

    while qhead < len(queue):
        var s = queue[qhead]
        qhead += 1
        for b in range(ALPHABET):
            var idx = s * ALPHABET + b
            var u = goto[idx]
            if u == _NO_EDGE:
                # Compress: inherit fail-state's goto for this byte.
                # Single-lookup scan loop relies on this.
                goto[idx] = goto[fail[s] * ALPHABET + b]
            else:
                fail[u] = goto[fail[s] * ALPHABET + b]
                # Merge fail-state's output into ours so any suffix match
                # is visible without walking fail links at scan time.
                for i in range(len(output[fail[u]])):
                    output[u].append(output[fail[u]][i])
                queue.append(u)

    return Automaton(goto^, fail^, output^, pat_len^, num_states, max_pat_len)


def _ensure_state(mut goto: List[Int], mut output: List[List[Int]], state_id: Int):
    """Grow `goto` and `output` to include `state_id`. Adds ALPHABET fresh
    NO_EDGE slots to `goto` and an empty pattern-id list to `output` for
    each new state."""
    var current_states = len(output)
    while current_states <= state_id:
        for _ in range(ALPHABET):
            goto.append(_NO_EDGE)
        output.append(List[Int]())
        current_states += 1


def build_from_strings(var patterns: List[String]) raises -> Automaton:
    """Convenience wrapper for ASCII / decoded-literal patterns (the YARA
    `$x = "..."` case). Converts each String to its byte representation
    and calls `compile_automaton`."""
    var byte_pats = List[List[UInt8]]()
    for i in range(len(patterns)):
        var b = patterns[i].as_bytes()
        var bb = List[UInt8]()
        for j in range(len(b)):
            bb.append(b[j])
        byte_pats.append(bb^)
    return compile_automaton(byte_pats^)


# ── CSR-style output flattening (for GPU / SIMD-CPU upload) ────────

struct FlatOutput(Copyable, Movable):
    """CSR-style flattening of `Automaton.output` for GPU upload.

    `pids` is every pattern id from every state's output list, concatenated.
    `offsets` has length `num_states + 1`; state `s`'s pattern ids are
    `pids[offsets[s] : offsets[s + 1]]`. Empty states have
    `offsets[s] == offsets[s + 1]`.

    Built once on the host, uploaded to the device as two Int32 buffers.
    Scalar backend ignores this and uses the nested `Automaton.output`
    directly; the form here exists for backends that need a flat layout.
    """
    var pids: List[Int32]
    var offsets: List[Int32]

    def __init__(out self, var pids: List[Int32], var offsets: List[Int32]):
        self.pids = pids^
        self.offsets = offsets^

    def total_outputs(self) -> Int:
        return len(self.pids)


def flatten_output(automaton: Automaton) -> FlatOutput:
    """Produce a CSR-style flattened view of `automaton.output`.

    Linear-time in total pattern-id count. Round-trip equivalent:
    `automaton.output[s] == [pids[i] for i in offsets[s]..offsets[s+1]]`
    for every state `s`.
    """
    var pids = List[Int32]()
    var offsets = List[Int32]()
    var cursor: Int32 = 0
    for s in range(automaton.num_states):
        offsets.append(cursor)
        var row_len = len(automaton.output[s])
        for k in range(row_len):
            pids.append(Int32(automaton.output[s][k]))
            cursor += 1
    offsets.append(cursor)
    return FlatOutput(pids^, offsets^)
