"""hex.mojo — hex-pattern matcher with `??` / nibble wildcards.

YARA hex patterns look like `{ 4D 5A ?? ?A 03 }`. Each token is:
  - exact byte (two hex digits, e.g. `4D`)
  - full-byte wildcard `??`
  - high-nibble wildcard `?X` (e.g. `?A` matches 0x0A, 0x1A, ..., 0xFA)
  - low-nibble wildcard `X?`  (e.g. `4?` matches 0x40..0x4F)

v0.1 explicitly does NOT support:
  - Jumps `[N-M]` — variable-length skips. Deferred to v0.2.
  - Alternations `( A1 B1 | A2 B2 )` — alternative byte sequences. Deferred to v0.2.

Compiled representation: two parallel byte arrays of the same length —
`target` (the expected byte after masking) and `mask` (which bits matter).
A byte b at offset i matches if `(b & mask[i]) == target[i]`.

This is intentionally a separate matcher from Aho-Corasick. AC is great for
*many* literal patterns; hex matching is one pattern at a time with wildcards.
We use both side-by-side and merge their match streams at the condition layer.
"""


# A compiled hex pattern. Both arrays are the same length.
struct HexPattern(Copyable, Movable):
    var target: List[UInt8]   # expected byte after masking
    var mask: List[UInt8]     # which bits of each input byte must equal target

    def __init__(out self, var target: List[UInt8], var mask: List[UInt8]) raises:
        if len(target) != len(mask):
            raise Error(String("hex pattern: target and mask length mismatch"))
        if len(target) == 0:
            raise Error(String("hex pattern: empty"))
        self.target = target^
        self.mask = mask^

    def length(self) -> Int:
        return len(self.target)


# ── Compilation: hex-string literal text → HexPattern ───────────

def compile_hex(literal: String) raises -> HexPattern:
    """Compile a hex string of the form `{ 4D 5A ?? ?A 03 }` into a HexPattern.

    Whitespace between tokens is ignored. The leading `{` and trailing `}`
    are required (this matches what the lexer emits as TK_HEX_STR text).
    Comments inside hex strings (YARA allows `//` inside `{...}`) are NOT
    supported in v0.1 — caller should strip them upstream if it ever matters.
    """
    var bytes = literal.as_bytes()
    var n = len(bytes)
    if n < 2 or bytes[0] != UInt8(123) or bytes[n - 1] != UInt8(125):
        raise Error(String("hex literal must be wrapped in { ... }"))

    var target = List[UInt8]()
    var mask = List[UInt8]()
    var i: Int = 1
    while i < n - 1:
        var b = bytes[i]
        # Skip whitespace.
        if b == UInt8(32) or b == UInt8(9) or b == UInt8(10) or b == UInt8(13):
            i += 1
            continue
        # Forbid jumps/alts for v0.1.
        if b == UInt8(91):  # [
            raise Error(String("hex jumps `[N-M]` are not supported in v0.1"))
        if b == UInt8(40):  # (
            raise Error(String("hex alternations `( | )` are not supported in v0.1"))
        # Read two nibbles (one byte slot).
        if i + 1 >= n - 1:
            raise Error(String("hex literal ended mid-byte"))
        var hi = bytes[i]
        var lo = bytes[i + 1]
        i += 2
        var hi_wild = hi == UInt8(63)   # '?'
        var lo_wild = lo == UInt8(63)
        var hi_val = 0 if hi_wild else _nibble_value(hi)
        var lo_val = 0 if lo_wild else _nibble_value(lo)

        var slot_target: UInt8 = UInt8((hi_val << 4) | lo_val)
        var slot_mask: UInt8 = UInt8(0)
        if not hi_wild:
            slot_mask |= UInt8(0xF0)
        if not lo_wild:
            slot_mask |= UInt8(0x0F)
        # After masking the target, only bits that are kept remain meaningful.
        target.append(slot_target & slot_mask)
        mask.append(slot_mask)

    if len(target) == 0:
        raise Error(String("hex literal has no byte tokens"))
    return HexPattern(target^, mask^)


def _nibble_value(b: UInt8) raises -> Int:
    var v = Int(b)
    if v >= 48 and v <= 57:  return v - 48           # 0-9
    if v >= 65 and v <= 70:  return 10 + v - 65      # A-F
    if v >= 97 and v <= 102: return 10 + v - 97      # a-f
    raise Error(String("invalid nibble in hex literal"))


# ── Scanning ────────────────────────────────────────────────────

# A hex match. Same shape as the AC Match struct so the condition evaluator
# can consume both streams identically.
struct HexMatch(Copyable, Movable):
    var offset: Int

    def __init__(out self, offset: Int):
        self.offset = offset


def scan_hex(pat: HexPattern, data: List[UInt8]) -> List[HexMatch]:
    """Find every start offset in `data` where `pat` matches.

    Naive O(N*M) scan — fine for v0.1 (typical hex patterns are short,
    typical scan targets are small for unit testing). A future v0.2+ pass
    will add Boyer-Moore-style skips for long patterns with non-wildcard
    anchor bytes.
    """
    var matches = List[HexMatch]()
    var n = len(data)
    var m = pat.length()
    if m == 0 or n < m:
        return matches^

    var i: Int = 0
    var end = n - m + 1
    while i < end:
        var j: Int = 0
        while j < m:
            var got = data[i + j] & pat.mask[j]
            if got != pat.target[j]:
                break
            j += 1
        if j == m:
            matches.append(HexMatch(i))
        i += 1
    return matches^
