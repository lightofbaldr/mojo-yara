"""tokens.mojo — token kinds + lexer for the YARA rule grammar subset (v0.1).

Reference: https://yara.readthedocs.io/en/stable/writingrules.html

v0.1 grammar subset (what tokens cover):
    rule IDENT [ : IDENT (IDENT)* ]? {
        [ meta : ( IDENT = (STRING | INT | "true" | "false") )+ ]?
        [ strings : ( $IDENT = (STRING_LIT | HEX_STR) STR_MODS* )+ ]?
        condition : <expr>
    }

Out of v0.1: regex strings (/.../), module imports (import "..."), `for`
quantifiers, `xor` modifier, integer functions. The lexer tokenizes regex
literals so the parser can issue a clean "not in v0.1" error rather than
a confusing syntax error.

Bytes, not String: YARA is fundamentally a byte-oriented language (hex
patterns, escape sequences in string literals, etc.). The lexer takes a
String at the boundary, immediately converts to a UInt8 byte buffer, and
operates on bytes from there. This matches the v1 Mojo idiom of explicit
byte-vs-codepoint handling.
"""




# ── Token kinds ─────────────────────────────────────────────────────
# Stored as Int for cheap comparison and SIMD-friendly dispatch later.
# Numbers are stable so test fixtures can refer to them. Add new kinds at
# the end of each group rather than renumbering.

# Sentinels + punctuation
comptime TK_EOF: Int = 0
comptime TK_LBRACE: Int = 1
comptime TK_RBRACE: Int = 2
comptime TK_LPAREN: Int = 3
comptime TK_RPAREN: Int = 4
comptime TK_LBRACK: Int = 5
comptime TK_RBRACK: Int = 6
comptime TK_COLON: Int = 7
comptime TK_COMMA: Int = 8
comptime TK_EQ: Int = 9
comptime TK_DOLLAR: Int = 10
comptime TK_QMARK: Int = 11
comptime TK_DASH: Int = 12

# Operators
comptime TK_AND: Int = 20
comptime TK_OR: Int = 21
comptime TK_NOT: Int = 22
comptime TK_LT: Int = 23
comptime TK_GT: Int = 24
comptime TK_LE: Int = 25
comptime TK_GE: Int = 26
comptime TK_EQEQ: Int = 27
comptime TK_NEQ: Int = 28
comptime TK_STAR: Int = 29

# Literals + identifiers
comptime TK_IDENT: Int = 40
comptime TK_STR_IDENT: Int = 41    # $a, $name
comptime TK_INT: Int = 42
comptime TK_STRING: Int = 43       # "..."
comptime TK_HEX_STR: Int = 44      # { 4d 5a 90 ?? }
comptime TK_REGEX: Int = 45        # /.../

# Keywords
comptime TK_KW_RULE: Int = 60
comptime TK_KW_META: Int = 61
comptime TK_KW_STRINGS: Int = 62
comptime TK_KW_CONDITION: Int = 63
comptime TK_KW_TRUE: Int = 64
comptime TK_KW_FALSE: Int = 65
comptime TK_KW_ALL: Int = 66
comptime TK_KW_ANY: Int = 67
comptime TK_KW_OF: Int = 68
comptime TK_KW_THEM: Int = 69
comptime TK_KW_AT: Int = 70
comptime TK_KW_IN: Int = 71

# String modifiers
comptime TK_KW_NOCASE: Int = 80
comptime TK_KW_WIDE: Int = 81
comptime TK_KW_ASCII: Int = 82
comptime TK_KW_FULLWORD: Int = 83


# ── ASCII byte constants ───────────────────────────────────────────
# Named so the lexer reads as intent, not magic numbers.
comptime B_SPACE: UInt8 = 32
comptime B_TAB: UInt8 = 9
comptime B_LF: UInt8 = 10
comptime B_CR: UInt8 = 13
comptime B_LBRACE: UInt8 = 123
comptime B_RBRACE: UInt8 = 125
comptime B_LPAREN: UInt8 = 40
comptime B_RPAREN: UInt8 = 41
comptime B_LBRACK: UInt8 = 91
comptime B_RBRACK: UInt8 = 93
comptime B_COLON: UInt8 = 58
comptime B_COMMA: UInt8 = 44
comptime B_EQ: UInt8 = 61
comptime B_BANG: UInt8 = 33
comptime B_LT: UInt8 = 60
comptime B_GT: UInt8 = 62
comptime B_DOLLAR: UInt8 = 36
comptime B_QMARK: UInt8 = 63
comptime B_DASH: UInt8 = 45
comptime B_STAR: UInt8 = 42
comptime B_SLASH: UInt8 = 47
comptime B_BACKSLASH: UInt8 = 92
comptime B_QUOTE: UInt8 = 34
comptime B_0: UInt8 = 48
comptime B_9: UInt8 = 57
comptime B_A_UPPER: UInt8 = 65
comptime B_F_UPPER: UInt8 = 70
comptime B_Z_UPPER: UInt8 = 90
comptime B_A_LOWER: UInt8 = 97
comptime B_F_LOWER: UInt8 = 102
comptime B_X_LOWER: UInt8 = 120
comptime B_Z_LOWER: UInt8 = 122
comptime B_UNDERSCORE: UInt8 = 95
comptime B_N: UInt8 = 110
comptime B_T: UInt8 = 116
comptime B_R: UInt8 = 114
comptime B_I: UInt8 = 105
comptime B_S: UInt8 = 115


def kind_name(k: Int) -> String:
    """Human-readable token kind, for error messages and test snapshots."""
    if k == TK_EOF: return String("EOF")
    if k == TK_LBRACE: return String("{")
    if k == TK_RBRACE: return String("}")
    if k == TK_LPAREN: return String("(")
    if k == TK_RPAREN: return String(")")
    if k == TK_LBRACK: return String("[")
    if k == TK_RBRACK: return String("]")
    if k == TK_COLON: return String(":")
    if k == TK_COMMA: return String(",")
    if k == TK_EQ: return String("=")
    if k == TK_DOLLAR: return String("$")
    if k == TK_QMARK: return String("?")
    if k == TK_DASH: return String("-")
    if k == TK_AND: return String("and")
    if k == TK_OR: return String("or")
    if k == TK_NOT: return String("not")
    if k == TK_LT: return String("<")
    if k == TK_GT: return String(">")
    if k == TK_LE: return String("<=")
    if k == TK_GE: return String(">=")
    if k == TK_EQEQ: return String("==")
    if k == TK_NEQ: return String("!=")
    if k == TK_STAR: return String("*")
    if k == TK_IDENT: return String("IDENT")
    if k == TK_STR_IDENT: return String("STR_IDENT")
    if k == TK_INT: return String("INT")
    if k == TK_STRING: return String("STRING")
    if k == TK_HEX_STR: return String("HEX_STR")
    if k == TK_REGEX: return String("REGEX")
    if k == TK_KW_RULE: return String("rule")
    if k == TK_KW_META: return String("meta")
    if k == TK_KW_STRINGS: return String("strings")
    if k == TK_KW_CONDITION: return String("condition")
    if k == TK_KW_TRUE: return String("true")
    if k == TK_KW_FALSE: return String("false")
    if k == TK_KW_ALL: return String("all")
    if k == TK_KW_ANY: return String("any")
    if k == TK_KW_OF: return String("of")
    if k == TK_KW_THEM: return String("them")
    if k == TK_KW_AT: return String("at")
    if k == TK_KW_IN: return String("in")
    if k == TK_KW_NOCASE: return String("nocase")
    if k == TK_KW_WIDE: return String("wide")
    if k == TK_KW_ASCII: return String("ascii")
    if k == TK_KW_FULLWORD: return String("fullword")
    return String("UNKNOWN")


# ── Token record ───────────────────────────────────────────────────
# kind tells the parser what to expect; text holds the literal source
# slice for IDENT/INT/STRING/HEX_STR/REGEX. For punctuation/keywords
# text is the canonical form (cheap to keep, makes error messages
# self-documenting). line/col are 1-based for error reporting.

struct Token(Copyable, Movable):
    var kind: Int
    var text: String
    var line: Int
    var col: Int

    def __init__(out self, kind: Int, text: String, line: Int, col: Int):
        self.kind = kind
        self.text = text
        self.line = line
        self.col = col


# ── Byte classifiers ──────────────────────────────────────────────

def _is_ws(b: UInt8) -> Bool:
    return b == B_SPACE or b == B_TAB or b == B_LF or b == B_CR

def _is_digit(b: UInt8) -> Bool:
    return b >= B_0 and b <= B_9

def _is_hex_digit(b: UInt8) -> Bool:
    return _is_digit(b) \
        or (b >= B_A_UPPER and b <= B_F_UPPER) \
        or (b >= B_A_LOWER and b <= B_F_LOWER)

def _is_alpha(b: UInt8) -> Bool:
    return (b >= B_A_UPPER and b <= B_Z_UPPER) \
        or (b >= B_A_LOWER and b <= B_Z_LOWER) \
        or b == B_UNDERSCORE

def _is_ident_cont(b: UInt8) -> Bool:
    return _is_alpha(b) or _is_digit(b)


# ── Source-buffer + position-tracking lexer ────────────────────────

struct Lexer:
    var src: List[UInt8]
    var pos: Int
    var line: Int
    var col: Int

    def __init__(out self, source: String):
        # Convert input once at construction. Lexer is byte-oriented from here on.
        var bytes = source.as_bytes()
        var buf = List[UInt8](capacity=len(bytes))
        for i in range(len(bytes)):
            buf.append(bytes[i])
        self.src = buf^
        self.pos = 0
        self.line = 1
        self.col = 1

    def _peek(self) -> Int:
        # Returns -1 at EOF, else the byte as an Int. Returning Int (not UInt8)
        # because -1 is a clean EOF sentinel that we'd otherwise need a separate bool for.
        if self.pos >= len(self.src):
            return -1
        return Int(self.src[self.pos])

    def _peek_at(self, offset: Int) -> Int:
        if self.pos + offset >= len(self.src):
            return -1
        return Int(self.src[self.pos + offset])

    def _advance(mut self) -> Int:
        if self.pos >= len(self.src):
            return -1
        var b = Int(self.src[self.pos])
        self.pos += 1
        if b == Int(B_LF):
            self.line += 1
            self.col = 1
        else:
            self.col += 1
        return b

    def _slice_text(self, start: Int, end: Int) -> String:
        # Build a String from a byte range. ASCII-safe by construction in our grammar
        # surface; string literal *contents* (between quotes) go through _read_string
        # which handles escapes.
        var s = String()
        for i in range(start, end):
            s += chr(Int(self.src[i]))
        return s

    def _skip_ws_and_comments(mut self):
        while self.pos < len(self.src):
            var b = self._peek()
            if _is_ws(UInt8(b)):
                _ = self._advance()
            elif b == Int(B_SLASH) and self._peek_at(1) == Int(B_SLASH):
                # // line comment
                while self.pos < len(self.src) and self._peek() != Int(B_LF):
                    _ = self._advance()
            elif b == Int(B_SLASH) and self._peek_at(1) == Int(B_STAR):
                # /* block comment */
                _ = self._advance()
                _ = self._advance()
                while self.pos < len(self.src):
                    if self._peek() == Int(B_STAR) and self._peek_at(1) == Int(B_SLASH):
                        _ = self._advance()
                        _ = self._advance()
                        break
                    _ = self._advance()
            else:
                return

    def _keyword_kind(self, ident: String) -> Int:
        if ident == String("rule"): return TK_KW_RULE
        if ident == String("meta"): return TK_KW_META
        if ident == String("strings"): return TK_KW_STRINGS
        if ident == String("condition"): return TK_KW_CONDITION
        if ident == String("true"): return TK_KW_TRUE
        if ident == String("false"): return TK_KW_FALSE
        if ident == String("all"): return TK_KW_ALL
        if ident == String("any"): return TK_KW_ANY
        if ident == String("of"): return TK_KW_OF
        if ident == String("them"): return TK_KW_THEM
        if ident == String("at"): return TK_KW_AT
        if ident == String("in"): return TK_KW_IN
        if ident == String("and"): return TK_AND
        if ident == String("or"): return TK_OR
        if ident == String("not"): return TK_NOT
        if ident == String("nocase"): return TK_KW_NOCASE
        if ident == String("wide"): return TK_KW_WIDE
        if ident == String("ascii"): return TK_KW_ASCII
        if ident == String("fullword"): return TK_KW_FULLWORD
        return TK_IDENT

    def _read_ident(mut self, start: Int) -> String:
        while self.pos < len(self.src) and _is_ident_cont(self.src[self.pos]):
            _ = self._advance()
        return self._slice_text(start, self.pos)

    def _read_int(mut self, start: Int) -> String:
        # Hex (0x...) or decimal. Suffix multipliers (KB/MB) come back as part of the
        # text slice; the parser interprets them.
        if self.pos < len(self.src) and self._peek() == Int(B_X_LOWER):
            _ = self._advance()
            while self.pos < len(self.src) and _is_hex_digit(self.src[self.pos]):
                _ = self._advance()
        else:
            while self.pos < len(self.src) and _is_digit(self.src[self.pos]):
                _ = self._advance()
        return self._slice_text(start, self.pos)

    def _read_string(mut self) raises -> String:
        # The opening " has already been consumed. Returns the decoded contents
        # (without surrounding quotes). Handles \n \t \r \\ \" and \xHH escapes.
        var out = String()
        while self.pos < len(self.src):
            var b = self._advance()
            if b == Int(B_QUOTE):
                return out
            if b == Int(B_BACKSLASH):
                var esc = self._advance()
                if esc == Int(B_N): out += "\n"
                elif esc == Int(B_T): out += "\t"
                elif esc == Int(B_R): out += "\r"
                elif esc == Int(B_BACKSLASH): out += "\\"
                elif esc == Int(B_QUOTE): out += "\""
                elif esc == Int(B_X_LOWER):
                    var h1 = self._advance()
                    var h2 = self._advance()
                    out += chr(_hex2(h1, h2))
                else:
                    raise Error(String("unknown escape in string literal at line ") + String(self.line))
            else:
                out += chr(b)
        raise Error(String("unterminated string literal starting at line ") + String(self.line))

    def _read_hex_str(mut self, start: Int) raises -> String:
        # The opening { has already been consumed. Returns the full literal
        # *including* { and }. Pattern validation (nibble pairs, wildcards) is
        # deferred to the hex matcher in src/matcher/.
        var depth: Int = 1
        while self.pos < len(self.src) and depth > 0:
            var b = self._advance()
            if b == Int(B_LBRACE):
                depth += 1
            elif b == Int(B_RBRACE):
                depth -= 1
        if depth != 0:
            raise Error(String("unterminated hex string starting at line ") + String(self.line))
        return self._slice_text(start, self.pos)

    def _read_regex(mut self, start: Int) raises -> String:
        # The opening / has already been consumed. Read until matching /, honoring
        # \\/. Modifier letters (i, s) after the closing / are kept in the slice.
        while self.pos < len(self.src):
            var b = self._advance()
            if b == Int(B_SLASH):
                while self.pos < len(self.src):
                    var m = self._peek()
                    if m == Int(B_I) or m == Int(B_S):
                        _ = self._advance()
                    else:
                        break
                return self._slice_text(start, self.pos)
            if b == Int(B_BACKSLASH) and self.pos < len(self.src):
                _ = self._advance()
        raise Error(String("unterminated regex starting at line ") + String(self.line))

    def _looks_like_hex_open(self, brace_pos: Int) -> Bool:
        # Walk backward from the `{` through whitespace; the prior non-space byte
        # must be `=` for this to be a hex string literal (rather than a rule body
        # or a parenthesized condition's grouping brace).
        var i = brace_pos - 1
        while i >= 0:
            var b = self.src[i]
            if _is_ws(b):
                i -= 1
                continue
            return b == B_EQ
        return False

    def next(mut self) raises -> Token:
        self._skip_ws_and_comments()
        if self.pos >= len(self.src):
            return Token(TK_EOF, String(""), self.line, self.col)

        var start_line = self.line
        var start_col = self.col
        var start = self.pos
        var b = self._advance()

        if b == Int(B_LBRACE):
            if self._looks_like_hex_open(start):
                var lit = self._read_hex_str(start)
                return Token(TK_HEX_STR, lit, start_line, start_col)
            return Token(TK_LBRACE, String("{"), start_line, start_col)
        if b == Int(B_RBRACE): return Token(TK_RBRACE, String("}"), start_line, start_col)
        if b == Int(B_LPAREN): return Token(TK_LPAREN, String("("), start_line, start_col)
        if b == Int(B_RPAREN): return Token(TK_RPAREN, String(")"), start_line, start_col)
        if b == Int(B_LBRACK): return Token(TK_LBRACK, String("["), start_line, start_col)
        if b == Int(B_RBRACK): return Token(TK_RBRACK, String("]"), start_line, start_col)
        if b == Int(B_COLON): return Token(TK_COLON, String(":"), start_line, start_col)
        if b == Int(B_COMMA): return Token(TK_COMMA, String(","), start_line, start_col)
        if b == Int(B_QMARK): return Token(TK_QMARK, String("?"), start_line, start_col)
        if b == Int(B_DASH): return Token(TK_DASH, String("-"), start_line, start_col)
        if b == Int(B_STAR): return Token(TK_STAR, String("*"), start_line, start_col)

        if b == Int(B_DOLLAR):
            # $ alone or $ident
            if self.pos < len(self.src) and _is_alpha(self.src[self.pos]):
                var id_start = self.pos
                _ = self._advance()
                while self.pos < len(self.src) and _is_ident_cont(self.src[self.pos]):
                    _ = self._advance()
                return Token(TK_STR_IDENT, self._slice_text(id_start, self.pos), start_line, start_col)
            return Token(TK_DOLLAR, String("$"), start_line, start_col)

        if b == Int(B_EQ):
            if self._peek() == Int(B_EQ):
                _ = self._advance()
                return Token(TK_EQEQ, String("=="), start_line, start_col)
            return Token(TK_EQ, String("="), start_line, start_col)
        if b == Int(B_BANG) and self._peek() == Int(B_EQ):
            _ = self._advance()
            return Token(TK_NEQ, String("!="), start_line, start_col)
        if b == Int(B_LT):
            if self._peek() == Int(B_EQ):
                _ = self._advance()
                return Token(TK_LE, String("<="), start_line, start_col)
            return Token(TK_LT, String("<"), start_line, start_col)
        if b == Int(B_GT):
            if self._peek() == Int(B_EQ):
                _ = self._advance()
                return Token(TK_GE, String(">="), start_line, start_col)
            return Token(TK_GT, String(">"), start_line, start_col)

        if b == Int(B_QUOTE):
            var s = self._read_string()
            return Token(TK_STRING, s, start_line, start_col)
        if b == Int(B_SLASH):
            var r = self._read_regex(start)
            return Token(TK_REGEX, r, start_line, start_col)

        var ub = UInt8(b)
        if _is_alpha(ub):
            var name = self._read_ident(start)
            return Token(self._keyword_kind(name), name, start_line, start_col)
        if _is_digit(ub):
            var n = self._read_int(start)
            return Token(TK_INT, n, start_line, start_col)

        raise Error(String("unexpected character at line ") + String(start_line) + String(" col ") + String(start_col))


def _hex2(h1: Int, h2: Int) raises -> Int:
    return _hex1(h1) * 16 + _hex1(h2)

def _hex1(c: Int) raises -> Int:
    if c >= Int(B_0) and c <= Int(B_9): return c - Int(B_0)
    if c >= Int(B_A_LOWER) and c <= Int(B_F_LOWER): return 10 + c - Int(B_A_LOWER)
    if c >= Int(B_A_UPPER) and c <= Int(B_F_UPPER): return 10 + c - Int(B_A_UPPER)
    raise Error(String("not a hex digit"))


def tokenize_all(src: String) raises -> List[Token]:
    """Test helper: pull every token from `src` until EOF (inclusive)."""
    var lx = Lexer(src)
    var out = List[Token]()
    while True:
        var t = lx.next()
        var done = t.kind == TK_EOF
        out.append(t^)
        if done:
            return out^
