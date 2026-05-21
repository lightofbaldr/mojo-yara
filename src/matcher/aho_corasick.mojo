"""aho_corasick.mojo — multi-pattern literal-string matcher.

Standard Aho-Corasick automaton. Build once from a set of patterns, then
scan(bytes) returns every (pattern_id, offset) match in the input. Used as
the literal-string backbone for YARA rules — every literal `$x = "..."` in
the v0.1 grammar gets fed in as a pattern.

State layout:
- States are indexed 0..N-1. State 0 is the root.
- `goto` is a flat List[Int] of length N*256: goto[state*256 + b] is the next
  state when at `state` and reading byte `b`, or -1 if no edge in the trie.
  We use a flat array for cache locality (helps the future SIMD inner loop).
- `fail` is a List[Int] of length N: the failure link for each state.
- `output` is a List[List[Int]] of length N: every pattern id that ends at or
  is suffix-reachable from this state. Pre-merged at build time so scan() is
  O(1) per state visit excluding output emission.
- `pat_len` is a List[Int] of length M (number of patterns): length of each
  pattern, so we can convert "match ends at offset X" back to "match starts
  at offset X - pat_len + 1".

This is the no-SIMD reference implementation. simd.mojo will add a vectorized
inner loop on top of the same automaton in phase 2c.
"""



comptime ALPHABET: Int = 256
comptime NO_EDGE: Int = -1


# A single match: which pattern matched and at what start offset in the input.
struct Match(Copyable, Movable):
    var pattern_id: Int
    var offset: Int           # start offset in the scanned input (0-based)

    def __init__(out self, pattern_id: Int, offset: Int):
        self.pattern_id = pattern_id
        self.offset = offset


struct AhoCorasick:
    var goto: List[Int]           # flat: state*256 + byte → next_state or NO_EDGE
    var fail: List[Int]           # fail[state] → state
    var output: List[List[Int]]   # output[state] → list of pattern_ids (with suffix-reach merged)
    var pat_len: List[Int]        # pat_len[pattern_id] → byte length

    # ── Construction ─────────────────────────────────────────────

    def __init__(out self, var patterns: List[List[UInt8]]) raises:
        """Build an automaton from `patterns`. patterns[i] is the byte string
        of pattern id `i`. Empty patterns are rejected — they'd cause a match
        at every byte, which is never what the caller wants.
        """
        # First, snapshot pattern lengths and validate.
        var pat_len = List[Int]()
        for i in range(len(patterns)):
            if len(patterns[i]) == 0:
                raise Error(String("empty pattern at id ") + String(i))
            pat_len.append(len(patterns[i]))
        self.pat_len = pat_len^

        # Trie build. Start with state 0 (root). Allocate goto row for it.
        var goto = List[Int]()
        var output = List[List[Int]]()
        _ensure_state(goto, output, 0)

        for pid in range(len(patterns)):
            var state: Int = 0
            for j in range(len(patterns[pid])):
                var b = Int(patterns[pid][j])
                var idx = state * ALPHABET + b
                var nxt = goto[idx]
                if nxt == NO_EDGE:
                    # Create a new state for this character.
                    var new_state = len(output)
                    _ensure_state(goto, output, new_state)
                    goto[idx] = new_state
                    state = new_state
                else:
                    state = nxt
            output[state].append(pid)

        # BFS for failure links.
        var fail = List[Int]()
        for _ in range(len(output)):
            fail.append(0)

        # Queue (simple list used as FIFO via head index for clarity).
        var queue = List[Int]()
        var qhead: Int = 0
        # Initialize: every depth-1 state has fail = 0; enqueue them.
        # Also: for any byte at the root that has no edge, point it to 0
        # (so the scan loop never has to check "is state == 0" in its hot path
        # for missing-edge handling — root self-loops on unknown bytes).
        for b in range(ALPHABET):
            var idx = 0 * ALPHABET + b
            var nxt = goto[idx]
            if nxt == NO_EDGE:
                goto[idx] = 0  # root self-loop on unknown bytes
            else:
                fail[nxt] = 0
                queue.append(nxt)

        while qhead < len(queue):
            var s = queue[qhead]
            qhead += 1
            for b in range(ALPHABET):
                var idx = s * ALPHABET + b
                var u = goto[idx]
                if u == NO_EDGE:
                    # Inherit the goto from our fail state. This is the classic
                    # "compress goto along fail links" trick: it turns the scan
                    # loop into a single goto step per byte (no inner fail-walk).
                    goto[idx] = goto[fail[s] * ALPHABET + b]
                else:
                    fail[u] = goto[fail[s] * ALPHABET + b]
                    # Merge output[fail[u]] into output[u] so a match at any
                    # suffix-state is visible from u without walking fail at scan time.
                    for i in range(len(output[fail[u]])):
                        output[u].append(output[fail[u]][i])
                    queue.append(u)

        self.goto = goto^
        self.fail = fail^
        self.output = output^

    # ── Scanning ─────────────────────────────────────────────────

    def scan(self, data: List[UInt8]) -> List[Match]:
        """Walk `data` and emit every match. Order is by end position; for
        multiple patterns ending at the same byte, order matches the trie
        insertion order at that node."""
        var matches = List[Match]()
        var state: Int = 0
        for i in range(len(data)):
            var b = Int(data[i])
            state = self.goto[state * ALPHABET + b]
            if len(self.output[state]) > 0:
                for k in range(len(self.output[state])):
                    var pid = self.output[state][k]
                    var start = i - self.pat_len[pid] + 1
                    matches.append(Match(pid, start))
        return matches^


def _ensure_state(mut goto: List[Int], mut output: List[List[Int]], state_id: Int):
    """Append a fresh state slot (256-wide goto row + empty output list)."""
    # Extend goto by ALPHABET slots, all NO_EDGE initially.
    var current_states = len(output)
    while current_states <= state_id:
        for _ in range(ALPHABET):
            goto.append(NO_EDGE)
        output.append(List[Int]())
        current_states += 1


# ── Public helper: build from String patterns ───────────────────

def build_from_strings(var patterns: List[String]) raises -> AhoCorasick:
    """Convenience wrapper. Converts each String into its byte representation
    and builds the automaton. Useful from the YARA parser side where literal
    patterns are decoded String values."""
    var byte_pats = List[List[UInt8]]()
    for i in range(len(patterns)):
        var b = patterns[i].as_bytes()
        var copy = List[UInt8]()
        for j in range(len(b)):
            copy.append(b[j])
        byte_pats.append(copy^)
    return AhoCorasick(byte_pats^)
