"""ast.mojo — AST node types for the v0.1 YARA grammar subset.

Every node type is a plain struct (Copyable, Movable) with explicit __init__
and a `dump()` method that emits a stable textual representation. Tests use
`dump()` for round-trip checks; production code reads the typed fields directly.

Mojo 1.0 doesn't have algebraic sum types yet, so the Condition node uses a
discriminated-union style: a `kind` Int picks which subset of fields is live.
This keeps the AST in a single struct (cheaper to pass + match in v0.1) at
the cost of some empty fields per node. We can replace this with a real
sum type when Mojo lands one.
"""



# ── Condition node kinds ──────────────────────────────────────────
# The Condition struct is a discriminated union; this tells consumers
# which fields are populated.

comptime COND_TRUE: Int = 1                   # literal `true`
comptime COND_FALSE: Int = 2                  # literal `false`
comptime COND_STR_REF: Int = 3                # $name — single-string reference
comptime COND_STR_AT: Int = 4                 # $name at <int>
comptime COND_AND: Int = 10                   # left and right
comptime COND_OR: Int = 11                    # left or right
comptime COND_NOT: Int = 12                   # not operand
comptime COND_ALL_THEM: Int = 20              # all of them
comptime COND_ANY_THEM: Int = 21              # any of them
comptime COND_ALL_OF_SET: Int = 22            # all of ($a, $b, ...)
comptime COND_ANY_OF_SET: Int = 23            # any of ($a, $b, ...)
comptime COND_N_OF_THEM: Int = 24             # <int> of them
comptime COND_N_OF_SET: Int = 25              # <int> of ($a, $b, ...)


# ── String-def kinds ──────────────────────────────────────────────
comptime STR_LITERAL: Int = 1                 # "..."
comptime STR_HEX: Int = 2                     # { 4D 5A ... }
comptime STR_REGEX: Int = 3                   # /.../  — tokenized, parser rejects in v0.1


# ── String-def modifier bitflags ──────────────────────────────────
# Stored as a single Int on StringDef; OR them together.
comptime MOD_NOCASE: Int = 1
comptime MOD_WIDE: Int = 2
comptime MOD_ASCII: Int = 4
comptime MOD_FULLWORD: Int = 8


def mod_names(flags: Int) -> String:
    """Human-readable space-separated modifier list, for dump() output."""
    var out = String("")
    if (flags & MOD_NOCASE) != 0:
        if len(out) > 0: out += " "
        out += "nocase"
    if (flags & MOD_WIDE) != 0:
        if len(out) > 0: out += " "
        out += "wide"
    if (flags & MOD_ASCII) != 0:
        if len(out) > 0: out += " "
        out += "ascii"
    if (flags & MOD_FULLWORD) != 0:
        if len(out) > 0: out += " "
        out += "fullword"
    return out^


# ── Meta entry ───────────────────────────────────────────────────
# Meta values can be string / int / bool. The parser stores everything as
# a String for v0.1 (the matcher doesn't read meta), with a kind tag so
# consumers can re-interpret.

comptime META_STRING: Int = 1
comptime META_INT: Int = 2
comptime META_BOOL: Int = 3


struct MetaEntry(Copyable, Movable):
    var key: String
    var value: String
    var value_kind: Int

    def __init__(out self, key: String, value: String, value_kind: Int):
        self.key = key
        self.value = value
        self.value_kind = value_kind

    def dump(self) -> String:
        var out = self.key + String(" = ")
        if self.value_kind == META_STRING:
            out += String("\"") + self.value + String("\"")
        else:
            out += self.value
        return out^


# ── String def ───────────────────────────────────────────────────

struct StringDef(Copyable, Movable):
    var id: String              # the identifier *without* the leading $ (e.g., "hello")
    var kind: Int               # STR_LITERAL | STR_HEX | STR_REGEX
    var value: String           # decoded contents for literal; raw {...} for hex; raw /.../ for regex
    var modifiers: Int          # OR of MOD_* flags

    def __init__(out self, id: String, kind: Int, value: String, modifiers: Int):
        self.id = id
        self.kind = kind
        self.value = value
        self.modifiers = modifiers

    def dump(self) -> String:
        var out = String("$") + self.id + String(" = ")
        if self.kind == STR_LITERAL:
            out += String("\"") + self.value + String("\"")
        elif self.kind == STR_HEX:
            out += self.value          # already includes { }
        elif self.kind == STR_REGEX:
            out += self.value          # already includes / / and modifiers
        if self.modifiers != 0:
            out += String(" ") + mod_names(self.modifiers)
        return out^


# ── Condition (discriminated union) ──────────────────────────────
# We flatten the recursive tree by holding child Conditions in a List —
# Mojo 1.0 structs can't directly embed `Self` by value, so children are
# heap-allocated via List[Condition] for a 0- or 1- or 2-element vector.

struct Condition(Copyable, Movable):
    var kind: Int               # COND_*
    var int_value: Int          # for COND_STR_AT (offset), COND_N_OF_* (count)
    var str_value: String       # for COND_STR_REF / COND_STR_AT ($id without $)
    var str_set: List[String]   # for COND_*_OF_SET ($a, $b, ... — ids without $)
    var children: List[Self]    # left/right operands for AND/OR; single operand for NOT

    def __init__(out self,
                 kind: Int,
                 int_value: Int = 0,
                 str_value: String = String(""),
                 var str_set: List[String] = List[String](),
                 var children: List[Self] = List[Self]()):
        self.kind = kind
        self.int_value = int_value
        self.str_value = str_value
        self.str_set = str_set^
        self.children = children^

    def dump(self) -> String:
        if self.kind == COND_TRUE:
            return String("true")
        if self.kind == COND_FALSE:
            return String("false")
        if self.kind == COND_STR_REF:
            return String("$") + self.str_value
        if self.kind == COND_STR_AT:
            return String("$") + self.str_value + String(" at ") + String(self.int_value)
        if self.kind == COND_NOT:
            return String("not ") + self.children[0].dump()
        if self.kind == COND_AND:
            return String("(") + self.children[0].dump() + String(" and ") + self.children[1].dump() + String(")")
        if self.kind == COND_OR:
            return String("(") + self.children[0].dump() + String(" or ") + self.children[1].dump() + String(")")
        if self.kind == COND_ALL_THEM:
            return String("all of them")
        if self.kind == COND_ANY_THEM:
            return String("any of them")
        if self.kind == COND_N_OF_THEM:
            return String(self.int_value) + String(" of them")
        if self.kind == COND_ALL_OF_SET:
            return String("all of ") + self._dump_set()
        if self.kind == COND_ANY_OF_SET:
            return String("any of ") + self._dump_set()
        if self.kind == COND_N_OF_SET:
            return String(self.int_value) + String(" of ") + self._dump_set()
        return String("<?cond:") + String(self.kind) + String("?>")

    def _dump_set(self) -> String:
        var out = String("(")
        for i in range(len(self.str_set)):
            if i > 0:
                out += String(", ")
            out += String("$") + self.str_set[i]
        out += String(")")
        return out^


# Static constructors — Mojo 1.0 doesn't have multiple __init__ overloads
# the way Python does, so we offer named factory functions instead. These
# also keep call sites readable in the parser.

def cond_true() -> Condition:
    return Condition(COND_TRUE)

def cond_false() -> Condition:
    return Condition(COND_FALSE)

def cond_str_ref(id: String) -> Condition:
    return Condition(COND_STR_REF, 0, id)

def cond_str_at(id: String, offset: Int) -> Condition:
    return Condition(COND_STR_AT, offset, id)

def cond_not(var operand: Condition) -> Condition:
    var kids = List[Condition]()
    kids.append(operand^)
    return Condition(COND_NOT, children=kids^)

def cond_and(var left: Condition, var right: Condition) -> Condition:
    var kids = List[Condition]()
    kids.append(left^)
    kids.append(right^)
    return Condition(COND_AND, children=kids^)

def cond_or(var left: Condition, var right: Condition) -> Condition:
    var kids = List[Condition]()
    kids.append(left^)
    kids.append(right^)
    return Condition(COND_OR, children=kids^)

def cond_all_them() -> Condition:
    return Condition(COND_ALL_THEM)

def cond_any_them() -> Condition:
    return Condition(COND_ANY_THEM)

def cond_n_of_them(count: Int) -> Condition:
    return Condition(COND_N_OF_THEM, count)

def cond_all_of_set(var ids: List[String]) -> Condition:
    return Condition(COND_ALL_OF_SET, str_set=ids^)

def cond_any_of_set(var ids: List[String]) -> Condition:
    return Condition(COND_ANY_OF_SET, str_set=ids^)

def cond_n_of_set(count: Int, var ids: List[String]) -> Condition:
    return Condition(COND_N_OF_SET, count, str_set=ids^)


# ── Rule ─────────────────────────────────────────────────────────

struct Rule(Copyable, Movable):
    var name: String
    var tags: List[String]
    var meta: List[MetaEntry]
    var strings: List[StringDef]
    var condition: Condition

    def __init__(out self,
                 name: String,
                 var tags: List[String],
                 var meta: List[MetaEntry],
                 var strings: List[StringDef],
                 var condition: Condition):
        self.name = name
        self.tags = tags^
        self.meta = meta^
        self.strings = strings^
        self.condition = condition^

    def dump(self) -> String:
        """Stable textual dump for round-trip tests. Not byte-identical to
        the original source — comments, whitespace, and ordering are
        normalized. Semantic equivalence is what we test."""
        var out = String("rule ") + self.name
        if len(self.tags) > 0:
            out += String(" :")
            for i in range(len(self.tags)):
                out += String(" ") + self.tags[i]
        out += String(" {\n")

        if len(self.meta) > 0:
            out += String("    meta:\n")
            for i in range(len(self.meta)):
                out += String("        ") + self.meta[i].dump() + String("\n")

        if len(self.strings) > 0:
            out += String("    strings:\n")
            for i in range(len(self.strings)):
                out += String("        ") + self.strings[i].dump() + String("\n")

        out += String("    condition:\n")
        out += String("        ") + self.condition.dump() + String("\n")
        out += String("}\n")
        return out^
