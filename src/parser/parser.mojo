"""parser.mojo — recursive-descent parser for the v0.1 YARA grammar subset.

Grammar handled (BNF-ish):

    file          := rule*
    rule          := 'rule' IDENT (':' IDENT+)? '{' meta_block? strings_block? condition_block '}'
    meta_block    := 'meta' ':' meta_entry+
    meta_entry    := IDENT '=' (STRING | INT | 'true' | 'false')
    strings_block := 'strings' ':' string_def+
    string_def    := STR_IDENT '=' (STRING | HEX_STR | REGEX) modifier*
    modifier      := 'nocase' | 'wide' | 'ascii' | 'fullword'
    condition_block := 'condition' ':' expr

    expr      := or_expr
    or_expr   := and_expr ('or' and_expr)*
    and_expr  := not_expr ('and' not_expr)*
    not_expr  := 'not' not_expr | primary
    primary   := 'true' | 'false' | quantifier | str_ref | '(' expr ')'
    quantifier := ('all' | 'any' | INT) 'of' ('them' | '(' str_ref_list ')')
    str_ref   := STR_IDENT ('at' INT)?
    str_ref_list := STR_IDENT (',' STR_IDENT)*

Precedence: not > and > or (standard). v0.1 rejects REGEX strings with a
clean error; v0.2 will add a real regex matcher.

Error reporting: the parser carries the token stream's line/col into raised
Error messages. We don't do fancy multi-error recovery in v0.1 — one error,
clear context, fail fast.
"""

from parser.tokens import (
    Lexer, Token, tokenize_all, kind_name,
    TK_EOF, TK_LBRACE, TK_RBRACE, TK_LPAREN, TK_RPAREN, TK_LBRACK, TK_RBRACK,
    TK_COLON, TK_COMMA, TK_EQ, TK_DOLLAR, TK_STAR,
    TK_AND, TK_OR, TK_NOT,
    TK_IDENT, TK_STR_IDENT, TK_INT, TK_STRING, TK_HEX_STR, TK_REGEX,
    TK_KW_RULE, TK_KW_META, TK_KW_STRINGS, TK_KW_CONDITION,
    TK_KW_TRUE, TK_KW_FALSE,
    TK_KW_ALL, TK_KW_ANY, TK_KW_OF, TK_KW_THEM, TK_KW_AT,
    TK_KW_NOCASE, TK_KW_WIDE, TK_KW_ASCII, TK_KW_FULLWORD,
)
from parser.ast import (
    Rule, MetaEntry, StringDef, Condition,
    META_STRING, META_INT, META_BOOL,
    STR_LITERAL, STR_HEX, STR_REGEX,
    MOD_NOCASE, MOD_WIDE, MOD_ASCII, MOD_FULLWORD,
    cond_true, cond_false, cond_str_ref, cond_str_at,
    cond_not, cond_and, cond_or,
    cond_all_them, cond_any_them, cond_n_of_them,
    cond_all_of_set, cond_any_of_set, cond_n_of_set,
)


struct Parser:
    var tokens: List[Token]
    var pos: Int

    def __init__(out self, var tokens: List[Token]):
        self.tokens = tokens^
        self.pos = 0

    # ── basic cursor helpers ─────────────────────────────────────

    def _peek(self) -> Int:
        # kind of the current token; safe at EOF (returns TK_EOF).
        return self.tokens[self.pos].kind

    def _peek_at(self, offset: Int) -> Int:
        if self.pos + offset >= len(self.tokens):
            return TK_EOF
        return self.tokens[self.pos + offset].kind

    def _cur_text(self) -> String:
        return self.tokens[self.pos].text

    def _cur_line(self) -> Int:
        return self.tokens[self.pos].line

    def _cur_col(self) -> Int:
        return self.tokens[self.pos].col

    def _advance(mut self) -> Token:
        var t = self.tokens[self.pos].copy()
        if t.kind != TK_EOF:
            self.pos += 1
        return t^

    def _expect(mut self, kind: Int) raises -> Token:
        if self._peek() != kind:
            raise Error(self._error_at(String("expected ") + kind_name(kind) + String(", got ") + kind_name(self._peek())))
        return self._advance()

    def _error_at(self, msg: String) -> String:
        return msg + String(" at line ") + String(self._cur_line()) + String(" col ") + String(self._cur_col())

    def _match(mut self, kind: Int) -> Bool:
        if self._peek() == kind:
            _ = self._advance()
            return True
        return False

    # ── file: top-level entry ───────────────────────────────────

    def parse_file(mut self) raises -> List[Rule]:
        var rules = List[Rule]()
        while self._peek() != TK_EOF:
            var r = self._parse_rule()
            rules.append(r^)
        return rules^

    # ── rule ────────────────────────────────────────────────────

    def _parse_rule(mut self) raises -> Rule:
        _ = self._expect(TK_KW_RULE)
        var name_tok = self._expect(TK_IDENT)
        var tags = List[String]()
        if self._match(TK_COLON):
            # one or more tag identifiers before the {
            while self._peek() == TK_IDENT:
                tags.append(self._advance().text)
            if len(tags) == 0:
                raise Error(self._error_at(String("expected at least one tag after ':'")))
        _ = self._expect(TK_LBRACE)

        var meta = List[MetaEntry]()
        var strings = List[StringDef]()
        # body sections, each optional except condition, in any order
        # (the YARA spec recommends meta → strings → condition; we accept
        # any order for forgiveness, but condition must appear).
        var have_condition = False
        var condition = cond_true()

        while self._peek() != TK_RBRACE and self._peek() != TK_EOF:
            var k = self._peek()
            if k == TK_KW_META:
                _ = self._advance()
                _ = self._expect(TK_COLON)
                self._parse_meta_entries(meta)
            elif k == TK_KW_STRINGS:
                _ = self._advance()
                _ = self._expect(TK_COLON)
                self._parse_string_defs(strings)
            elif k == TK_KW_CONDITION:
                _ = self._advance()
                _ = self._expect(TK_COLON)
                condition = self._parse_expr()
                have_condition = True
            else:
                raise Error(self._error_at(String("unexpected token ") + kind_name(k) + String(" in rule body")))

        _ = self._expect(TK_RBRACE)
        if not have_condition:
            raise Error(String("rule '") + name_tok.text + String("' has no condition: section"))

        return Rule(name_tok.text, tags^, meta^, strings^, condition^)

    # ── meta ────────────────────────────────────────────────────

    def _parse_meta_entries(mut self, mut entries: List[MetaEntry]) raises:
        # meta entries continue as long as we see IDENT '='. Stops when we
        # see the next section keyword or }.
        while self._peek() == TK_IDENT:
            var key_tok = self._advance()
            _ = self._expect(TK_EQ)
            var v_kind = self._peek()
            if v_kind == TK_STRING:
                var v = self._advance()
                entries.append(MetaEntry(key_tok.text, v.text, META_STRING))
            elif v_kind == TK_INT:
                var v = self._advance()
                entries.append(MetaEntry(key_tok.text, v.text, META_INT))
            elif v_kind == TK_KW_TRUE:
                _ = self._advance()
                entries.append(MetaEntry(key_tok.text, String("true"), META_BOOL))
            elif v_kind == TK_KW_FALSE:
                _ = self._advance()
                entries.append(MetaEntry(key_tok.text, String("false"), META_BOOL))
            else:
                raise Error(self._error_at(String("expected string/int/bool value for meta entry")))

    # ── strings ─────────────────────────────────────────────────

    def _parse_string_defs(mut self, mut defs: List[StringDef]) raises:
        while self._peek() == TK_STR_IDENT:
            var id_tok = self._advance()
            _ = self._expect(TK_EQ)
            var v_kind = self._peek()
            var sd_kind: Int = 0
            var sd_value = String("")
            if v_kind == TK_STRING:
                sd_kind = STR_LITERAL
                sd_value = self._advance().text
            elif v_kind == TK_HEX_STR:
                sd_kind = STR_HEX
                sd_value = self._advance().text
            elif v_kind == TK_REGEX:
                # tokenized for forward compat, but rejected here in v0.1.
                raise Error(self._error_at(String("regex strings are not supported in v0.1; use a literal or hex pattern")))
            else:
                raise Error(self._error_at(String("expected string literal, hex pattern, or regex after '='")))

            var mods: Int = 0
            while True:
                var mk = self._peek()
                if mk == TK_KW_NOCASE:   mods |= MOD_NOCASE;   _ = self._advance()
                elif mk == TK_KW_WIDE:   mods |= MOD_WIDE;     _ = self._advance()
                elif mk == TK_KW_ASCII:  mods |= MOD_ASCII;    _ = self._advance()
                elif mk == TK_KW_FULLWORD: mods |= MOD_FULLWORD; _ = self._advance()
                else: break
            defs.append(StringDef(id_tok.text, sd_kind, sd_value, mods))

    # ── condition: expr ────────────────────────────────────────

    def _parse_expr(mut self) raises -> Condition:
        return self._parse_or()

    def _parse_or(mut self) raises -> Condition:
        var left = self._parse_and()
        while self._peek() == TK_OR:
            _ = self._advance()
            var right = self._parse_and()
            left = cond_or(left^, right^)
        return left^

    def _parse_and(mut self) raises -> Condition:
        var left = self._parse_not()
        while self._peek() == TK_AND:
            _ = self._advance()
            var right = self._parse_not()
            left = cond_and(left^, right^)
        return left^

    def _parse_not(mut self) raises -> Condition:
        if self._match(TK_NOT):
            var inner = self._parse_not()
            return cond_not(inner^)
        return self._parse_primary()

    def _parse_primary(mut self) raises -> Condition:
        var k = self._peek()
        if k == TK_KW_TRUE:
            _ = self._advance()
            return cond_true()
        if k == TK_KW_FALSE:
            _ = self._advance()
            return cond_false()
        if k == TK_LPAREN:
            _ = self._advance()
            var inner = self._parse_expr()
            _ = self._expect(TK_RPAREN)
            return inner^
        if k == TK_STR_IDENT:
            return self._parse_str_ref()
        if k == TK_KW_ALL or k == TK_KW_ANY or k == TK_INT:
            return self._parse_quantifier()
        raise Error(self._error_at(String("expected expression, got ") + kind_name(k)))

    def _parse_str_ref(mut self) raises -> Condition:
        var id_tok = self._expect(TK_STR_IDENT)
        if self._match(TK_KW_AT):
            var off_tok = self._expect(TK_INT)
            return cond_str_at(id_tok.text, _parse_int(off_tok.text))
        return cond_str_ref(id_tok.text)

    def _parse_quantifier(mut self) raises -> Condition:
        # already at one of: 'all', 'any', INT
        var head_kind = self._peek()
        var head_text = self._cur_text()
        _ = self._advance()
        _ = self._expect(TK_KW_OF)
        var set_is_them = False
        var ids = List[String]()
        if self._match(TK_KW_THEM):
            set_is_them = True
        elif self._match(TK_LPAREN):
            # ($a, $b, ...). Star (TK_STAR) for wildcard set isn't in v0.1.
            while self._peek() == TK_STR_IDENT:
                ids.append(self._advance().text)
                if self._peek() == TK_COMMA:
                    _ = self._advance()
                else:
                    break
            if len(ids) == 0:
                raise Error(self._error_at(String("expected at least one $ref in 'of (...)' set")))
            _ = self._expect(TK_RPAREN)
        else:
            raise Error(self._error_at(String("expected 'them' or '(...)' after 'of'")))

        if head_kind == TK_KW_ALL:
            if set_is_them:
                return cond_all_them()
            return cond_all_of_set(ids^)
        if head_kind == TK_KW_ANY:
            if set_is_them:
                return cond_any_them()
            return cond_any_of_set(ids^)
        # INT count
        var count = _parse_int(head_text)
        if set_is_them:
            return cond_n_of_them(count)
        return cond_n_of_set(count, ids^)


# ── helpers ─────────────────────────────────────────────────────

def _parse_int(text: String) raises -> Int:
    # Hex (0x...) or decimal. No size suffix support in v0.1 for condition ints;
    # meta-int values keep their raw text so this fn isn't called on them.
    var bytes = text.as_bytes()
    var n = len(bytes)
    if n >= 2 and bytes[0] == UInt8(48) and (bytes[1] == UInt8(120) or bytes[1] == UInt8(88)):
        # 0x...
        var v: Int = 0
        for i in range(2, n):
            v = v * 16 + _hex_nibble(Int(bytes[i]))
        return v
    var v: Int = 0
    for i in range(n):
        v = v * 10 + (Int(bytes[i]) - 48)
    return v

def _hex_nibble(c: Int) raises -> Int:
    if c >= 48 and c <= 57: return c - 48
    if c >= 97 and c <= 102: return 10 + c - 97
    if c >= 65 and c <= 70: return 10 + c - 65
    raise Error(String("not a hex digit"))


# ── public entry ────────────────────────────────────────────────

def parse_source(src: String) raises -> List[Rule]:
    """Tokenize + parse a YARA source string into a list of Rule ASTs."""
    var toks = tokenize_all(src)
    var p = Parser(toks^)
    return p.parse_file()
