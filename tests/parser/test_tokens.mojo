"""test_tokens.mojo — exercise the lexer on a curated YARA fixture set.

Runs as: `pixi run mojo run tests/parser/test_tokens.mojo` (the test target).

Assertion strategy: tokenize each fixture, compare the resulting (kind, text)
sequence against a hand-rolled expected list. Any mismatch is a test failure
with a precise diff line.

This is a smoke test for v0.1 phase 1 (parser kickoff). Full AST round-trip
tests come in a later phase when ast.mojo + parser.mojo land.
"""

from parser.tokens import (
    Lexer, Token, tokenize_all, kind_name,
    TK_EOF, TK_LBRACE, TK_RBRACE, TK_LPAREN, TK_RPAREN, TK_COLON, TK_COMMA, TK_EQ,
    TK_AND, TK_OR, TK_NOT, TK_STAR,
    TK_IDENT, TK_STR_IDENT, TK_INT, TK_STRING, TK_HEX_STR,
    TK_KW_RULE, TK_KW_META, TK_KW_STRINGS, TK_KW_CONDITION,
    TK_KW_ALL, TK_KW_ANY, TK_KW_OF, TK_KW_THEM, TK_KW_NOCASE, TK_KW_TRUE,
)


def expect_kinds(label: String, src: String, expected: List[Int]) raises:
    """Tokenize `src` and assert the kind sequence equals `expected`.

    `expected` does NOT include the trailing TK_EOF — we add it implicitly.
    On failure, prints a side-by-side diff and raises.
    """
    var tokens = tokenize_all(src)
    var n_got = len(tokens) - 1  # drop trailing EOF for comparison
    var n_exp = len(expected)

    var failed = False
    if n_got != n_exp:
        print("[FAIL]", label, "— token count mismatch: got", n_got, "expected", n_exp)
        failed = True

    var n_min = n_got if n_got < n_exp else n_exp
    for i in range(n_min):
        var got_kind = tokens[i].kind
        var exp_kind = expected[i]
        if got_kind != exp_kind:
            print("[FAIL]", label, "— index", i, ": got", kind_name(got_kind), "expected", kind_name(exp_kind), "(text=", tokens[i].text, ")")
            failed = True

    if failed:
        raise Error(String("token sequence mismatch in ") + label)
    print("[PASS]", label)


def test_minimal_rule() raises:
    """The smallest valid YARA rule we accept."""
    var src = String("""
rule empty_rule {
    condition:
        true
}
""")
    var expected = List[Int]()
    expected.append(TK_KW_RULE)
    expected.append(TK_IDENT)         # empty_rule
    expected.append(TK_LBRACE)
    expected.append(TK_KW_CONDITION)
    expected.append(TK_COLON)
    expected.append(64)               # TK_KW_TRUE = 64
    expected.append(TK_RBRACE)
    expect_kinds("minimal_rule", src, expected)


def test_string_def_with_modifiers() raises:
    """A strings: block with one literal + a modifier."""
    var src = String("""
rule has_strings {
    strings:
        $hello = "hello world" nocase
    condition:
        $hello
}
""")
    var expected = List[Int]()
    expected.append(TK_KW_RULE)
    expected.append(TK_IDENT)         # has_strings
    expected.append(TK_LBRACE)
    expected.append(TK_KW_STRINGS)
    expected.append(TK_COLON)
    expected.append(TK_STR_IDENT)     # $hello
    expected.append(TK_EQ)
    expected.append(TK_STRING)        # "hello world"
    expected.append(TK_KW_NOCASE)
    expected.append(TK_KW_CONDITION)
    expected.append(TK_COLON)
    expected.append(TK_STR_IDENT)     # $hello in condition
    expected.append(TK_RBRACE)
    expect_kinds("string_def_with_modifiers", src, expected)


def test_hex_pattern() raises:
    """Hex strings tokenize as a single TK_HEX_STR including the braces."""
    var src = String("""
rule mz_header {
    strings:
        $mz = { 4D 5A 90 ?? ?? 03 }
    condition:
        $mz at 0
}
""")
    var tokens = tokenize_all(src)
    # find the TK_HEX_STR token; assert text round-trips the literal including braces.
    var hex_text = String("")
    for i in range(len(tokens)):
        if tokens[i].kind == TK_HEX_STR:
            hex_text = tokens[i].text
            break
    var expected = String("{ 4D 5A 90 ?? ?? 03 }")
    if hex_text != expected:
        print("[FAIL] hex_pattern — got:", hex_text, "expected:", expected)
        raise Error(String("hex_pattern text mismatch"))
    print("[PASS] hex_pattern")


def test_boolean_condition() raises:
    """Boolean operators and string-set quantifiers."""
    var src = String("""
rule any_of_set {
    strings:
        $a = "alpha"
        $b = "bravo"
        $c = "charlie"
    condition:
        any of ($a, $b, $c) and not $a
}
""")
    var tokens = tokenize_all(src)
    # Sanity check: every kind we emitted should be > 0 (TK_EOF is the only kind 0).
    for i in range(len(tokens) - 1):
        if tokens[i].kind <= 0:
            print("[FAIL] boolean_condition — non-EOF kind <= 0 at index", i)
            raise Error(String("invalid kind in token stream"))
    # Spot-check key tokens.
    var saw_any = False
    var saw_not = False
    var saw_and = False
    var saw_of = False
    for i in range(len(tokens)):
        if tokens[i].kind == TK_KW_ANY: saw_any = True
        if tokens[i].kind == TK_NOT: saw_not = True
        if tokens[i].kind == TK_AND: saw_and = True
        if tokens[i].kind == TK_KW_OF: saw_of = True
    if not (saw_any and saw_not and saw_and and saw_of):
        print("[FAIL] boolean_condition — missing one of: any/not/and/of",
              "got: any=", saw_any, " not=", saw_not, " and=", saw_and, " of=", saw_of)
        raise Error(String("missing expected keywords"))
    print("[PASS] boolean_condition")


def test_comment_handling() raises:
    """Line and block comments are skipped without affecting tokens."""
    var src = String("""
// header comment
rule with_comments {
    /* block comment
       spanning multiple lines */
    condition:
        true  // trailing
}
""")
    var tokens = tokenize_all(src)
    # Expect: rule IDENT { condition : true } EOF — 7 + EOF = 8 tokens.
    if len(tokens) != 8:
        print("[FAIL] comment_handling — got", len(tokens), "tokens, expected 8")
        for i in range(len(tokens)):
            print("  [", i, "]", kind_name(tokens[i].kind), tokens[i].text)
        raise Error(String("comment_handling token count off"))
    print("[PASS] comment_handling")


def main() raises:
    print("running tokens.mojo smoke tests...")
    test_minimal_rule()
    test_string_def_with_modifiers()
    test_hex_pattern()
    test_boolean_condition()
    test_comment_handling()
    print("OK")
