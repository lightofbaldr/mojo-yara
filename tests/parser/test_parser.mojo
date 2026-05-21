"""test_parser.mojo — AST round-trip tests for the v0.1 YARA parser.

Strategy: feed the parser a known-good rule, dump the resulting AST, parse
the dump, dump again, and assert the two dumps are byte-identical. This
catches both parse errors and information loss in the AST.

We don't compare against the input source — the AST normalizes whitespace,
comments, ordering, etc. The signal is "two passes through the parser
converge on a fixed point."

Run: `pixi run mojo run -I src tests/parser/test_parser.mojo`
"""

from parser.parser import parse_source


def round_trip(label: String, src: String) raises:
    """Parse, dump, parse, dump, compare. Fail on diff."""
    var rules_a = parse_source(src)
    if len(rules_a) == 0:
        raise Error(String("[FAIL] ") + label + String(" — parsed 0 rules"))

    # Dump first pass.
    var dump_a = String("")
    for i in range(len(rules_a)):
        dump_a += rules_a[i].dump()

    # Parse the dump.
    var rules_b = parse_source(dump_a)
    var dump_b = String("")
    for i in range(len(rules_b)):
        dump_b += rules_b[i].dump()

    if dump_a != dump_b:
        print("[FAIL]", label, "— dump fixed point not reached")
        print("---- dump_a ----")
        print(dump_a)
        print("---- dump_b ----")
        print(dump_b)
        raise Error(String("round-trip diverged: ") + label)
    print("[PASS]", label)


def test_minimal() raises:
    round_trip("minimal", String("rule r { condition: true }"))

def test_false_literal() raises:
    round_trip("false_literal", String("rule r { condition: false }"))

def test_one_string() raises:
    round_trip("one_string", String("""
rule one_str {
    strings:
        $a = "hello"
    condition:
        $a
}
"""))

def test_string_modifiers() raises:
    round_trip("string_modifiers", String("""
rule mod_test {
    strings:
        $a = "hello" nocase wide
    condition:
        $a
}
"""))

def test_hex_pattern() raises:
    round_trip("hex_pattern", String("""
rule mz_header {
    strings:
        $mz = { 4D 5A 90 ?? }
    condition:
        $mz at 0
}
"""))

def test_meta_section() raises:
    round_trip("meta_section", String("""
rule with_meta {
    meta:
        author = "alice"
        version = 1
        is_evil = true
    condition:
        true
}
"""))

def test_tags() raises:
    round_trip("tags", String("rule r : malware win32 { condition: true }"))

def test_and_or_precedence() raises:
    # `not` binds tighter than `and` which binds tighter than `or`.
    # AST dump parenthesizes binary ops, so the fixed-point property holds.
    round_trip("precedence", String("""
rule prec {
    strings:
        $a = "alpha"
        $b = "bravo"
        $c = "charlie"
    condition:
        $a and not $b or $c
}
"""))

def test_quantifier_them() raises:
    round_trip("any_of_them", String("""
rule q {
    strings:
        $a = "x"
        $b = "y"
    condition:
        any of them
}
"""))

def test_quantifier_set() raises:
    round_trip("two_of_set", String("""
rule q {
    strings:
        $a = "x"
        $b = "y"
        $c = "z"
    condition:
        2 of ($a, $b, $c)
}
"""))

def test_multi_rule_file() raises:
    round_trip("multi_rule", String("""
rule one { condition: true }
rule two {
    strings:
        $a = "alpha"
    condition:
        $a
}
rule three : tagged {
    condition:
        false
}
"""))

def test_parens_in_expr() raises:
    round_trip("parens", String("""
rule p {
    strings:
        $a = "a"
        $b = "b"
        $c = "c"
    condition:
        ($a or $b) and $c
}
"""))


def main() raises:
    print("running parser round-trip tests...")
    test_minimal()
    test_false_literal()
    test_one_string()
    test_string_modifiers()
    test_hex_pattern()
    test_meta_section()
    test_tags()
    test_and_or_precedence()
    test_quantifier_them()
    test_quantifier_set()
    test_multi_rule_file()
    test_parens_in_expr()
    print("OK — 12/12 round-trip tests pass")
