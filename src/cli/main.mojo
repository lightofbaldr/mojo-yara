"""main.mojo — mojo-yara CLI entrypoint.

Usage:
    mojo-yara [--backend=scalar|gpu] <rules.yar> <target>

Reads the rule file as text, parses it, builds matchers, scans the target
file as bytes, evaluates each rule's condition, prints `<rule_name> <target>`
for every rule that fires. Format matches the default `yara` output so
existing pipelines work unchanged.

Backends for the literal-string phase:
  --backend=scalar  (default) Uses the inline Aho-Corasick scanner.
  --backend=gpu             Uses the vendored mojo-multimatch GPU kernel
                            on the RTX 4070 (or any compatible NVIDIA GPU).
                            Hex patterns continue to run on CPU.

Exit codes:
    0  scan completed (may or may not have matches — that's not a failure)
    1  invalid CLI invocation
"""

from std.sys import argv

from cli.file_io import read_text_file, read_binary_file
from parser.parser import parse_source
from parser.ast import (
    Rule, StringDef, STR_LITERAL, STR_HEX, STR_REGEX,
)
from matcher.aho_corasick import AhoCorasick
from matcher.hex import HexPattern, HexMatch, compile_hex, scan_hex
from matcher.condition import StringMatches, MatchSet, evaluate

from gpu_match.automaton import compile_automaton, Automaton
from gpu_match.gpu import scan as gpu_scan


comptime BACKEND_SCALAR: Int = 0
comptime BACKEND_GPU: Int = 1


def _usage():
    print("usage: mojo-yara [--backend=scalar|gpu] <rules.yar> <target>")


def _scan_literals_scalar(
    literal_ids: List[String],
    var literal_pats: List[List[UInt8]],
    target: List[UInt8],
    mut match_entries: List[StringMatches],
) raises:
    """Inline AC scan path. Same code mojo-yara has shipped since phase 2a."""
    var ac = AhoCorasick(literal_pats^)
    var hits = ac.scan(target)
    for k in range(len(hits)):
        var pid = hits[k].pattern_id
        match_entries[pid].offsets.append(hits[k].offset)


def _scan_literals_gpu(
    literal_ids: List[String],
    var literal_pats: List[List[UInt8]],
    target: List[UInt8],
    mut match_entries: List[StringMatches],
) raises:
    """GPU-backed literal-string scan via the vendored mojo-multimatch kernel.

    Bit-equal-correct: gpu output ≡ inline AC scalar output (proven by
    mojo-multimatch's test_gpu.mojo cross-backend test), and scalar output
    ≡ libyara (proven by tests/oracle/run_diff.sh on the 30-rule corpus).
    So gpu output ≡ libyara transitively.
    """
    var automaton = compile_automaton(literal_pats^)
    var gpu_matches = gpu_scan(automaton, target)
    for k in range(len(gpu_matches)):
        var pid = gpu_matches[k].pattern_id
        match_entries[pid].offsets.append(gpu_matches[k].offset)


def _scan_one_rule(rule: Rule, target: List[UInt8], backend: Int) raises -> Bool:
    """Run all of `rule`'s strings against `target`, evaluate the condition.

    The literal-string phase routes through the requested backend. The hex
    phase always runs on CPU (v0.1 — hex GPU is the v0.2 follow-on).
    """
    var literal_ids = List[String]()
    var literal_pats = List[List[UInt8]]()
    var hex_ids = List[String]()
    var hex_pats = List[HexPattern]()

    for i in range(len(rule.strings)):
        var sd = rule.strings[i].copy()
        if sd.kind == STR_LITERAL:
            var b = sd.value.as_bytes()
            var bb = List[UInt8]()
            for j in range(len(b)):
                bb.append(b[j])
            literal_ids.append(sd.id.copy())
            literal_pats.append(bb^)
        elif sd.kind == STR_HEX:
            hex_ids.append(sd.id.copy())
            hex_pats.append(compile_hex(sd.value))
        elif sd.kind == STR_REGEX:
            raise Error(String("regex strings are not supported in v0.1 (rule '") + rule.name + String("')"))

    var match_entries = List[StringMatches]()
    for i in range(len(literal_ids)):
        match_entries.append(StringMatches(literal_ids[i].copy(), List[Int]()))

    if len(literal_pats) > 0:
        if backend == BACKEND_GPU:
            _scan_literals_gpu(literal_ids, literal_pats^, target, match_entries)
        else:
            _scan_literals_scalar(literal_ids, literal_pats^, target, match_entries)

    for i in range(len(hex_pats)):
        var entry = StringMatches(hex_ids[i].copy(), List[Int]())
        var hits = scan_hex(hex_pats[i], target)
        for k in range(len(hits)):
            entry.offsets.append(hits[k].offset)
        match_entries.append(entry^)

    var ms = MatchSet(match_entries^)
    return evaluate(rule.condition, ms)


def _parse_backend_flag(arg: String) raises -> Int:
    # Accepts "--backend=scalar" or "--backend=gpu". Returns BACKEND_*.
    var prefix = String("--backend=")
    var sb = String(arg)
    if sb.byte_length() < prefix.byte_length():
        raise Error(String("malformed --backend flag: ") + sb)
    var v = sb[byte=prefix.byte_length():]
    if v == String("scalar"):
        return BACKEND_SCALAR
    if v == String("gpu"):
        return BACKEND_GPU
    raise Error(String("unknown backend '") + String(v) + String("'; expected scalar|gpu"))


def main() raises:
    var args = argv()
    var backend = BACKEND_SCALAR

    # Strip any --backend=... flag from argv. Order: optional --backend then
    # the two positional args. Keep it minimal — no real flag-parser library
    # in v0.1.
    var positional = List[String]()
    for i in range(1, len(args)):
        var s = String(args[i])
        if s.byte_length() >= 10 and s[byte=0:10] == String("--backend="):
            backend = _parse_backend_flag(s)
        else:
            positional.append(s)

    if len(positional) != 2:
        _usage()
        return

    var rules_path = positional[0]
    var target_path = positional[1]

    var rule_source = read_text_file(rules_path)
    var rules = parse_source(rule_source)
    var target = read_binary_file(target_path)

    for i in range(len(rules)):
        var fired = _scan_one_rule(rules[i], target, backend)
        if fired:
            print(rules[i].name, target_path)
