"""condition.mojo — evaluate a parsed Condition AST against a match-set.

The matcher modules (aho_corasick, hex) produce match streams keyed by
pattern. We assemble them into a per-string match set (string id → list of
offsets) and let evaluate() walk the Condition AST to produce a Bool.

This is the "decide whether the rule fires" stage. The CLI calls it once
per rule, after running the matchers on the target.

Public surface:
    StringMatches      — one entry per string id with the offsets where it matched
    MatchSet           — collection of StringMatches with a `find` helper
    evaluate(cond, ms) — returns Bool

Mojo 1.0 doesn't ship a dict, and a YARA rule typically has < 20 strings,
so we keep MatchSet as a List+linear-scan: dead simple, cache-friendly,
no allocator surprises.
"""

from parser.ast import (
    Condition,
    COND_TRUE, COND_FALSE, COND_STR_REF, COND_STR_AT,
    COND_AND, COND_OR, COND_NOT,
    COND_ALL_THEM, COND_ANY_THEM,
    COND_ALL_OF_SET, COND_ANY_OF_SET,
    COND_N_OF_THEM, COND_N_OF_SET,
)


struct StringMatches(Copyable, Movable):
    var id: String              # the string id WITHOUT the leading $ (matches AST naming)
    var offsets: List[Int]      # zero or more start offsets in the scan target

    def __init__(out self, id: String, var offsets: List[Int]):
        self.id = id
        self.offsets = offsets^

    def matched(self) -> Bool:
        return len(self.offsets) > 0


struct MatchSet(Copyable, Movable):
    var entries: List[StringMatches]

    def __init__(out self, var entries: List[StringMatches]):
        self.entries = entries^

    def find(self, id: String) -> Int:
        """Return the index of the entry with the given id, or -1 if not present."""
        for i in range(len(self.entries)):
            if self.entries[i].id == id:
                return i
        return -1

    def matched(self, id: String) -> Bool:
        """True if there's at least one match for the given string id."""
        var i = self.find(id)
        if i < 0:
            return False
        return self.entries[i].matched()

    def offset_hit(self, id: String, offset: Int) -> Bool:
        """True if id matched exactly at the given offset."""
        var i = self.find(id)
        if i < 0:
            return False
        for k in range(len(self.entries[i].offsets)):
            if self.entries[i].offsets[k] == offset:
                return True
        return False

    def count_matched_all(self) -> Int:
        """Count of string ids in this rule's set that had at least one match."""
        var c: Int = 0
        for i in range(len(self.entries)):
            if self.entries[i].matched():
                c += 1
        return c

    def count_matched_in_set(self, ids: List[String]) -> Int:
        var c: Int = 0
        for i in range(len(ids)):
            if self.matched(ids[i]):
                c += 1
        return c


def evaluate(cond: Condition, ms: MatchSet) raises -> Bool:
    """Walk a Condition AST against a MatchSet, return whether the rule fires."""
    var k = cond.kind
    if k == COND_TRUE:
        return True
    if k == COND_FALSE:
        return False
    if k == COND_STR_REF:
        return ms.matched(cond.str_value)
    if k == COND_STR_AT:
        return ms.offset_hit(cond.str_value, cond.int_value)
    if k == COND_NOT:
        return not evaluate(cond.children[0], ms)
    if k == COND_AND:
        return evaluate(cond.children[0], ms) and evaluate(cond.children[1], ms)
    if k == COND_OR:
        return evaluate(cond.children[0], ms) or evaluate(cond.children[1], ms)
    if k == COND_ALL_THEM:
        # All strings in the rule must have at least one match.
        for i in range(len(ms.entries)):
            if not ms.entries[i].matched():
                return False
        return True
    if k == COND_ANY_THEM:
        for i in range(len(ms.entries)):
            if ms.entries[i].matched():
                return True
        return False
    if k == COND_N_OF_THEM:
        return ms.count_matched_all() >= cond.int_value
    if k == COND_ALL_OF_SET:
        for i in range(len(cond.str_set)):
            if not ms.matched(cond.str_set[i]):
                return False
        return True
    if k == COND_ANY_OF_SET:
        for i in range(len(cond.str_set)):
            if ms.matched(cond.str_set[i]):
                return True
        return False
    if k == COND_N_OF_SET:
        return ms.count_matched_in_set(cond.str_set) >= cond.int_value
    raise Error(String("unknown condition kind: ") + String(k))
