"""test_hex.mojo — hex pattern compilation + scan tests."""

from matcher.hex import HexPattern, HexMatch, compile_hex, scan_hex


def _bytes(values: List[Int]) -> List[UInt8]:
    var out = List[UInt8]()
    for i in range(len(values)):
        out.append(UInt8(values[i]))
    return out^


def assert_matches(label: String, pat: HexPattern, data: List[UInt8], expected_offsets: List[Int]) raises:
    var got = scan_hex(pat, data)
    var ok = len(got) == len(expected_offsets)
    if ok:
        for i in range(len(got)):
            if got[i].offset != expected_offsets[i]:
                ok = False
                break
    if not ok:
        print("[FAIL]", label)
        print("  expected offsets:", _render_ints(expected_offsets))
        print("  got offsets:     ", _render_matches(got))
        raise Error(String("hex scan mismatch in ") + label)
    print("[PASS]", label)


def _render_ints(xs: List[Int]) -> String:
    var s = String("[")
    for i in range(len(xs)):
        if i > 0: s += String(", ")
        s += String(xs[i])
    s += String("]")
    return s^


def _render_matches(ms: List[HexMatch]) -> String:
    var s = String("[")
    for i in range(len(ms)):
        if i > 0: s += String(", ")
        s += String(ms[i].offset)
    s += String("]")
    return s^


def test_exact_pattern() raises:
    var pat = compile_hex(String("{ 4D 5A 90 }"))
    var ints = List[Int]()
    ints.append(0x00); ints.append(0x4D); ints.append(0x5A); ints.append(0x90); ints.append(0xFF)
    var exp = List[Int]()
    exp.append(1)
    assert_matches("exact_pattern", pat, _bytes(ints^), exp^)


def test_full_wildcard() raises:
    # `4D ?? 90` matches 4D <anything> 90.
    var pat = compile_hex(String("{ 4D ?? 90 }"))
    var ints = List[Int]()
    ints.append(0x4D); ints.append(0x5A); ints.append(0x90); ints.append(0x4D); ints.append(0xAA); ints.append(0x90)
    var exp = List[Int]()
    exp.append(0)
    exp.append(3)
    assert_matches("full_wildcard", pat, _bytes(ints^), exp^)


def test_high_nibble_wildcard() raises:
    # `?A` matches 0x0A, 0x1A, 0x2A, ..., 0xFA.
    var pat = compile_hex(String("{ ?A }"))
    var ints = List[Int]()
    ints.append(0x0A); ints.append(0x1B); ints.append(0x3A); ints.append(0x40); ints.append(0xFA)
    var exp = List[Int]()
    exp.append(0)
    exp.append(2)
    exp.append(4)
    assert_matches("high_nibble_wildcard", pat, _bytes(ints^), exp^)


def test_low_nibble_wildcard() raises:
    # `4?` matches 0x40, 0x41, ..., 0x4F.
    var pat = compile_hex(String("{ 4? }"))
    var ints = List[Int]()
    ints.append(0x3F); ints.append(0x40); ints.append(0x4F); ints.append(0x50); ints.append(0x42)
    var exp = List[Int]()
    exp.append(1); exp.append(2); exp.append(4)
    assert_matches("low_nibble_wildcard", pat, _bytes(ints^), exp^)


def test_mz_dos_header() raises:
    # Classic PE header signature: 'MZ' (4D 5A) followed by some metadata.
    var pat = compile_hex(String("{ 4D 5A ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 50 45 }"))
    # Build a synthetic PE header with 'MZ' at 0 and 'PE' at offset 60.
    var ints = List[Int]()
    ints.append(0x4D); ints.append(0x5A)
    for _ in range(58):
        ints.append(0xCC)
    ints.append(0x50); ints.append(0x45)  # 'PE' at offset 60
    var exp = List[Int]()
    exp.append(0)
    assert_matches("mz_dos_header", pat, _bytes(ints^), exp^)


def test_no_match() raises:
    var pat = compile_hex(String("{ DE AD BE EF }"))
    var ints = List[Int]()
    for v in range(20):
        ints.append(v)
    var exp = List[Int]()
    assert_matches("no_match", pat, _bytes(ints^), exp^)


def test_overlap() raises:
    # Pattern AA AA — in input AA AA AA, should match at 0 and 1.
    var pat = compile_hex(String("{ AA AA }"))
    var ints = List[Int]()
    ints.append(0xAA); ints.append(0xAA); ints.append(0xAA)
    var exp = List[Int]()
    exp.append(0); exp.append(1)
    assert_matches("overlap", pat, _bytes(ints^), exp^)


def test_jumps_rejected_in_v0_1() raises:
    var threw = False
    try:
        _ = compile_hex(String("{ 4D 5A [2-4] 90 }"))
    except:
        threw = True
    if not threw:
        raise Error(String("[FAIL] jumps should error in v0.1"))
    print("[PASS] jumps_rejected_in_v0_1")


def main() raises:
    print("running hex matcher tests...")
    test_exact_pattern()
    test_full_wildcard()
    test_high_nibble_wildcard()
    test_low_nibble_wildcard()
    test_mz_dos_header()
    test_no_match()
    test_overlap()
    test_jumps_rejected_in_v0_1()
    print("OK — 8/8 hex tests pass")
