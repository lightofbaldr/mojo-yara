"""test_condition.mojo — evaluate Condition ASTs against synthetic match-sets."""

from parser.parser import parse_source
from matcher.condition import StringMatches, MatchSet, evaluate


def _ms(strings: List[String], matched: List[Bool]) -> MatchSet:
    """Build a MatchSet from parallel lists: strings[i] matched at offset 0
    if matched[i] is True, else didn't match. Sufficient for the boolean
    tests; the `at <offset>` test builds its own MatchSet with explicit offsets."""
    var entries = List[StringMatches]()
    for i in range(len(strings)):
        var offsets = List[Int]()
        if matched[i]:
            offsets.append(0)
        entries.append(StringMatches(strings[i], offsets^))
    return MatchSet(entries^)


def run_case(label: String, source: String, ms: MatchSet, expected: Bool) raises:
    var rules = parse_source(source)
    if len(rules) != 1:
        raise Error(String("[FAIL] ") + label + String(" — expected 1 rule, got ") + String(len(rules)))
    var got = evaluate(rules[0].condition, ms)
    if got != expected:
        print("[FAIL]", label, "— expected", expected, "got", got)
        raise Error(String("condition eval mismatch in ") + label)
    print("[PASS]", label)


def test_true_literal() raises:
    var strs = List[String]()
    var mat = List[Bool]()
    run_case("true_literal",
             String("rule r { condition: true }"),
             _ms(strs^, mat^),
             True)


def test_false_literal() raises:
    var strs = List[String]()
    var mat = List[Bool]()
    run_case("false_literal",
             String("rule r { condition: false }"),
             _ms(strs^, mat^),
             False)


def test_string_ref_match() raises:
    var strs = List[String]()
    strs.append(String("a"))
    var mat = List[Bool]()
    mat.append(True)
    run_case("string_ref_match",
             String("rule r { strings: $a = \"alpha\" condition: $a }"),
             _ms(strs^, mat^),
             True)


def test_string_ref_nomatch() raises:
    var strs = List[String]()
    strs.append(String("a"))
    var mat = List[Bool]()
    mat.append(False)
    run_case("string_ref_nomatch",
             String("rule r { strings: $a = \"alpha\" condition: $a }"),
             _ms(strs^, mat^),
             False)


def test_and_true() raises:
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    var mat = List[Bool]()
    mat.append(True)
    mat.append(True)
    run_case("and_true",
             String("rule r { strings: $a = \"x\" $b = \"y\" condition: $a and $b }"),
             _ms(strs^, mat^),
             True)


def test_and_one_false() raises:
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    var mat = List[Bool]()
    mat.append(True)
    mat.append(False)
    run_case("and_one_false",
             String("rule r { strings: $a = \"x\" $b = \"y\" condition: $a and $b }"),
             _ms(strs^, mat^),
             False)


def test_or_one_true() raises:
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    var mat = List[Bool]()
    mat.append(False)
    mat.append(True)
    run_case("or_one_true",
             String("rule r { strings: $a = \"x\" $b = \"y\" condition: $a or $b }"),
             _ms(strs^, mat^),
             True)


def test_not_inverts() raises:
    var strs = List[String]()
    strs.append(String("a"))
    var mat = List[Bool]()
    mat.append(False)
    run_case("not_inverts",
             String("rule r { strings: $a = \"x\" condition: not $a }"),
             _ms(strs^, mat^),
             True)


def test_any_of_them() raises:
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    var mat = List[Bool]()
    mat.append(False)
    mat.append(True)
    run_case("any_of_them",
             String("rule r { strings: $a = \"x\" $b = \"y\" condition: any of them }"),
             _ms(strs^, mat^),
             True)


def test_all_of_them_partial_fail() raises:
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    var mat = List[Bool]()
    mat.append(True)
    mat.append(False)
    run_case("all_of_them_partial_fail",
             String("rule r { strings: $a = \"x\" $b = \"y\" condition: all of them }"),
             _ms(strs^, mat^),
             False)


def test_n_of_them() raises:
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    strs.append(String("c"))
    var mat = List[Bool]()
    mat.append(True)
    mat.append(True)
    mat.append(False)
    run_case("two_of_them",
             String("rule r { strings: $a = \"x\" $b = \"y\" $c = \"z\" condition: 2 of them }"),
             _ms(strs^, mat^),
             True)


def test_n_of_them_short() raises:
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    strs.append(String("c"))
    var mat = List[Bool]()
    mat.append(True)
    mat.append(False)
    mat.append(False)
    run_case("three_of_them_short",
             String("rule r { strings: $a = \"x\" $b = \"y\" $c = \"z\" condition: 3 of them }"),
             _ms(strs^, mat^),
             False)


def test_any_of_set() raises:
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    strs.append(String("c"))
    var mat = List[Bool]()
    mat.append(False)
    mat.append(True)
    mat.append(False)
    run_case("any_of_set",
             String("rule r { strings: $a = \"x\" $b = \"y\" $c = \"z\" condition: any of ($a, $b) }"),
             _ms(strs^, mat^),
             True)


def test_string_at_exact() raises:
    var entries = List[StringMatches]()
    var offs = List[Int]()
    offs.append(0)
    entries.append(StringMatches(String("a"), offs^))
    var ms = MatchSet(entries^)
    run_case("string_at_exact",
             String("rule r { strings: $a = \"MZ\" condition: $a at 0 }"),
             ms,
             True)


def test_string_at_wrong_offset() raises:
    var entries = List[StringMatches]()
    var offs = List[Int]()
    offs.append(5)
    entries.append(StringMatches(String("a"), offs^))
    var ms = MatchSet(entries^)
    run_case("string_at_wrong_offset",
             String("rule r { strings: $a = \"MZ\" condition: $a at 0 }"),
             ms,
             False)


def test_precedence_and_or() raises:
    # `$a and $b or $c` parses as `($a and $b) or $c`. With $a=F, $b=F, $c=T it should fire.
    var strs = List[String]()
    strs.append(String("a"))
    strs.append(String("b"))
    strs.append(String("c"))
    var mat = List[Bool]()
    mat.append(False)
    mat.append(False)
    mat.append(True)
    run_case("precedence_and_or",
             String("rule r { strings: $a = \"x\" $b = \"y\" $c = \"z\" condition: $a and $b or $c }"),
             _ms(strs^, mat^),
             True)


def main() raises:
    print("running condition evaluator tests...")
    test_true_literal()
    test_false_literal()
    test_string_ref_match()
    test_string_ref_nomatch()
    test_and_true()
    test_and_one_false()
    test_or_one_true()
    test_not_inverts()
    test_any_of_them()
    test_all_of_them_partial_fail()
    test_n_of_them()
    test_n_of_them_short()
    test_any_of_set()
    test_string_at_exact()
    test_string_at_wrong_offset()
    test_precedence_and_or()
    print("OK — 16/16 condition tests pass")
