"""test_aho_corasick.mojo — targeted match tests for the Aho-Corasick scanner.

Each test builds an automaton from a small set of patterns, runs scan() on
a known input, and asserts the resulting (pattern_id, offset) list matches
expectation. Failures print a side-by-side diff for fast triage.
"""

from matcher.aho_corasick import AhoCorasick, Match, build_from_strings


def _str_to_bytes(s: String) -> List[UInt8]:
    """Convert a Mojo String into a heap-owned List[UInt8] suitable for the matcher."""
    var b = s.as_bytes()
    var out = List[UInt8]()
    for i in range(len(b)):
        out.append(b[i])
    return out^


def _show(matches: List[Match]) -> String:
    """Render matches as `[id@offset, id@offset, ...]` for failure output."""
    var out = String("[")
    for i in range(len(matches)):
        if i > 0:
            out += String(", ")
        out += String(matches[i].pattern_id) + String("@") + String(matches[i].offset)
    out += String("]")
    return out^


def assert_matches(label: String, mut ac: AhoCorasick, input: String, expected: List[Match]) raises:
    var data = _str_to_bytes(input)
    var got = ac.scan(data)
    var ok = len(got) == len(expected)
    if ok:
        for i in range(len(got)):
            if got[i].pattern_id != expected[i].pattern_id or got[i].offset != expected[i].offset:
                ok = False
                break
    if not ok:
        print("[FAIL]", label)
        print("  got:     ", _show(got))
        print("  expected:", _show(expected))
        raise Error(String("scan mismatch in ") + label)
    print("[PASS]", label)


def test_single_pattern_one_hit() raises:
    var pats = List[String]()
    pats.append(String("hello"))
    var ac = build_from_strings(pats^)
    var expected = List[Match]()
    expected.append(Match(0, 4))  # "say hello world" — 'h' is at offset 4
    assert_matches("single_pattern_one_hit", ac, String("say hello world"), expected^)


def test_single_pattern_no_hit() raises:
    var pats = List[String]()
    pats.append(String("foo"))
    var ac = build_from_strings(pats^)
    var expected = List[Match]()
    assert_matches("single_pattern_no_hit", ac, String("bar baz qux"), expected^)


def test_single_pattern_multiple_hits() raises:
    var pats = List[String]()
    pats.append(String("ab"))
    var ac = build_from_strings(pats^)
    var expected = List[Match]()
    expected.append(Match(0, 0))
    expected.append(Match(0, 3))
    expected.append(Match(0, 6))
    assert_matches("single_pattern_multiple_hits", ac, String("ab ab ab"), expected^)


def test_overlapping_patterns() raises:
    # Classic AC overlap case: "she" and "he" both match in "ushers".
    var pats = List[String]()
    pats.append(String("she"))
    pats.append(String("he"))
    var ac = build_from_strings(pats^)
    var expected = List[Match]()
    expected.append(Match(0, 1))    # "she" at offset 1
    expected.append(Match(1, 2))    # "he"  at offset 2 (via fail-link / suffix output)
    assert_matches("overlapping_patterns", ac, String("ushers"), expected^)


def test_pattern_is_prefix_of_another() raises:
    var pats = List[String]()
    pats.append(String("his"))
    pats.append(String("history"))
    var ac = build_from_strings(pats^)
    var expected = List[Match]()
    expected.append(Match(0, 0))    # "his" at offset 0
    expected.append(Match(1, 0))    # "history" at offset 0 (output merge)
    assert_matches("prefix_pattern", ac, String("history book"), expected^)


def test_binary_patterns() raises:
    # Patterns with non-ASCII bytes (matters because YARA scans binaries).
    var pat0 = List[UInt8]()
    pat0.append(UInt8(0x4D))
    pat0.append(UInt8(0x5A))
    pat0.append(UInt8(0x90))
    var pats = List[List[UInt8]]()
    pats.append(pat0^)

    var ac = AhoCorasick(pats^)

    var data = List[UInt8]()
    data.append(UInt8(0x00))
    data.append(UInt8(0x4D))    # start of MZ
    data.append(UInt8(0x5A))
    data.append(UInt8(0x90))
    data.append(UInt8(0xFF))
    var matches = ac.scan(data)

    if len(matches) != 1 or matches[0].pattern_id != 0 or matches[0].offset != 1:
        print("[FAIL] binary_patterns — got len=", len(matches))
        for i in range(len(matches)):
            print("  match", i, "id=", matches[i].pattern_id, "offset=", matches[i].offset)
        raise Error(String("binary_patterns mismatch"))
    print("[PASS] binary_patterns")


def test_many_patterns() raises:
    # Sanity: 10 patterns, all distinct, find them all in one pass.
    var pats = List[String]()
    pats.append(String("alpha"))
    pats.append(String("bravo"))
    pats.append(String("charlie"))
    pats.append(String("delta"))
    pats.append(String("echo"))
    pats.append(String("foxtrot"))
    pats.append(String("golf"))
    pats.append(String("hotel"))
    pats.append(String("india"))
    pats.append(String("juliet"))
    var ac = build_from_strings(pats^)
    var input = String("alpha bravo charlie delta echo foxtrot golf hotel india juliet")
    var matches = ac.scan(_str_to_bytes(input))
    if len(matches) != 10:
        print("[FAIL] many_patterns — got", len(matches), "expected 10")
        raise Error(String("many_patterns count mismatch"))
    print("[PASS] many_patterns")


def test_root_self_loop() raises:
    # If a pattern starts with a byte that appears earlier with no progress,
    # scan must not get stuck or skip. "abc" against "aabc" → match at 1.
    var pats = List[String]()
    pats.append(String("abc"))
    var ac = build_from_strings(pats^)
    var expected = List[Match]()
    expected.append(Match(0, 1))
    assert_matches("root_self_loop", ac, String("aabc"), expected^)


def main() raises:
    print("running aho-corasick tests...")
    test_single_pattern_one_hit()
    test_single_pattern_no_hit()
    test_single_pattern_multiple_hits()
    test_overlapping_patterns()
    test_pattern_is_prefix_of_another()
    test_binary_patterns()
    test_many_patterns()
    test_root_self_loop()
    print("OK — 8/8 matcher tests pass")
