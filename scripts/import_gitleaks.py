#!/usr/bin/env python3
"""Import the gitleaks default ruleset (MIT) as a scour-secrets detector pack.

Usage:
    python3 -I scripts/import_gitleaks.py <gitleaks-checkout> [--scour-bin PATH]

Reads (never executes) a gitleaks source checkout:

* ``config/gitleaks.toml`` — the generated default ruleset, converted to
  ``src/builtin_rules/gitleaks.yaml`` (scour-secrets ``SecretEntry`` YAML).
* ``cmd/generate/config/rules/*.go`` — each rule's true/false-positive test
  cases. Literal Go strings are copied as-is; generated cases
  (``utils.GenerateSampleSecrets(id, prefix + secrets.NewSecret(regex))``)
  are reproduced by a small expression evaluator that samples the same regex
  with a per-rule deterministic seed. Written to
  ``tests/detection_corpus/gitleaks.yaml``.

With ``--scour-bin``, each candidate false positive is run through the
zero-config scan and only those that pass through unchanged are kept as hard
negatives: gitleaks suppresses many of its false positives with per-rule
allowlists/stopwords that this pack does not carry, and the scour baseline
(emails, URLs, IPs, ...) redacts some others by design.

Conversion:

* Every pattern is prefixed with ``(?-u)`` so ``\\w``/``\\s``/``\\d``/``\\b``
  and ``(?i)`` keep Go RE2's ASCII semantics (also keeps the automata small).
* The leading ``[\\w.-]{0,50}?`` identifier slack gitleaks uses to widen its
  reported match is dropped: scour replaces only capture group 1, so the
  prefix never changed what gets redacted, only how much the regex engine
  has to explore.
* ``secretGroup: N`` is mapped to capture group 1 by turning the other
  capturing groups non-capturing. Otherwise scour, like gitleaks, redacts the
  first capture group that took part in the match; repeated (quantified)
  and named groups are made non-capturing because they are structure, not
  the secret.
* ``entropy`` becomes ``threshold`` (scour's per-regex entropy floor).
* ``keywords`` carry over as scour keyword gates: the rule only runs on a
  scan window containing one of them (gitleaks' own prefilter semantics).
* Rule ids become labels with ``-`` → ``_``.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import re._parser as sre_parse  # type: ignore[import-not-found]
import string
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RULES_OUT = REPO / "src" / "builtin_rules" / "gitleaks.yaml"
CORPUS_OUT = REPO / "tests" / "detection_corpus" / "gitleaks.yaml"

# Rules not imported, with the reason recorded in the generated file header.
SKIP = {
    "generic-api-key": "keyword-only generic rule; noisy without gitleaks' stopword allowlist — covered by scour's secret_kv/password_kv",
    "private-key": "superseded by scour's own private_key block rules (whole BEGIN..END body, truncated-key fallback)",
    "jwt": "superseded by scour's built-in jwt rule (format-preserving jwt category)",
    "pkcs12-file": "path-only rule (no content regex)",
}

# GenerateSampleSecrets contexts kept per rule. gitleaks emits ~25 near-identical
# assignment shapes per token; a representative spread keeps the corpus small
# enough for the chunk-boundary test while still covering each syntax family.
SAMPLE_TEMPLATES = {
    "ini - quoted1": '{i}Token="{s}"',
    "ini - unquoted2": "{i}Token = {s}",
    "json - string": '{\n    "{i}_token": "{s}"\n}',
    "json - escaped newline in string": '{"config.ini": "{I}_TOKEN={s}\\nBACKUP_ENABLED=true"}',
    "xml - element multiline": "<{i}Token>\n    {s}\n</{i}Token>",
    "yaml - singleline - unquoted": "{i}_token: {s}",
    "go - short": '{i}Token := "{s}"',
    "python - single quote": "{i}Token = '{s}'",
    "misc - comma operator": 'System.setProperty("{I}_TOKEN", "{s}")',
    "logstash": '  "{i}Token" => "{s}"',
    "make - shell assignment": '{i}_TOKEN ::= "{s}"',
}

UTIL_CLASSES = {
    "Numeric": "[0-9]{%s}",
    "Hex": "[a-f0-9]{%s}",
    "AlphaNumeric": "[a-z0-9]{%s}",
    "AlphaNumericExtendedShort": "[a-z0-9_-]{%s}",
    "AlphaNumericExtended": r"[a-z0-9=_\-]{%s}",
    "AlphaNumericExtendedLong": r"[a-z0-9\/=_\+\-]{%s}",
}

IDENT_PREFIX = r"[\w.-]{0,50}?"

# Per-rule rewrites, applied after the generic conversion. Each documents why.
REWRITES = {
    # gitleaks scans every test case as its own fragment; scour scans a whole
    # log. The greedy multi-line `.*` runs from one `curl` to the *furthest*
    # `-u` within five lines, swallowing the credentials of the commands in
    # between (a regex never yields overlapping matches of itself). Lazy
    # quantifiers bind each `curl` to its own nearest `-u`, as the sibling
    # curl-auth-header rule already does.
    "curl-auth-user": (
        r"\bcurl\b(?:.*|.*(?:[\r\n]{1,2}.*){1,5})",
        r"\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5}?)",
    ),
}


# ---------------------------------------------------------------------------
# Regex conversion
# ---------------------------------------------------------------------------


def strip_identifier_prefix(rx: str) -> str:
    """Drop leading `[\\w.-]{0,50}?` slack (possibly after `(?i)` / `(?i:`)."""
    out = rx
    changed = True
    while changed:
        changed = False
        for lead in ("", "(?i)", "(?i:"):
            if out.startswith(lead + IDENT_PREFIX):
                out = lead + out[len(lead) + len(IDENT_PREFIX):]
                changed = True
    return out


def group_spans(rx: str):
    """Yield (index_of_open_paren, is_capturing) for each group, in order."""
    i, n, in_class = 0, len(rx), False
    while i < n:
        c = rx[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
            i += 1
            continue
        if c == "[":
            in_class = True
            # a leading ']' or '^]' is literal inside a class
            if rx[i + 1 : i + 2] == "^":
                i += 1
            if rx[i + 1 : i + 2] == "]":
                i += 1
            i += 1
            continue
        if c == "(":
            capturing = not rx.startswith("(?", i) or rx.startswith("(?P<", i) or rx.startswith("(?<", i)
            yield i, capturing
        i += 1


def keep_only_group(rx: str, keep: int) -> str:
    """Make every capturing group except number `keep` non-capturing."""
    out = list(rx)
    num = 0
    for idx, cap in group_spans(rx):
        if not cap:
            continue
        num += 1
        if num != keep:
            out[idx] = "(?:"
    return "".join(out)


def close_paren(rx: str, open_idx: int) -> int:
    """Index of the `)` matching the `(` at `open_idx`."""
    depth, i, in_class = 0, open_idx, False
    while i < len(rx):
        c = rx[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            if rx[i + 1 : i + 2] == "^":
                i += 1
            if rx[i + 1 : i + 2] == "]":
                i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced group")


def drop_quantified_captures(rx: str) -> str:
    """Make capturing groups that carry a quantifier non-capturing.

    A repeated group such as `([a-z0-9]{4}-){3}` is structure, not the secret:
    its capture is only the last repetition, and scour replaces capture group
    1 alone — so leaving it capturing would redact five characters of a webhook
    URL and keep the rest.
    """
    out = list(rx)
    for idx, cap in group_spans(rx):
        if cap and rx[close_paren(rx, idx) + 1 : close_paren(rx, idx) + 2] in ("{", "*", "+", "?"):
            out[idx] = "(?:"
    return "".join(out)


def capture_count(rx: str) -> int:
    return sum(1 for _, cap in group_spans(rx) if cap)


def convert_regex(rule: dict) -> str:
    rx = strip_identifier_prefix(rule["regex"])
    # Named groups only label alternatives (jwt-base64's header-field
    # fragments); left capturing they would become the "secret" and only a
    # ten-character fragment of the token would be redacted.
    rx = re.sub(r"\(\?P?<[A-Za-z_][A-Za-z0-9_]*>", "(?:", rx)
    sg = rule.get("secretGroup", 0)
    if sg and sg > 1:
        rx = keep_only_group(rx, sg)
    else:
        rx = drop_quantified_captures(rx)
    if rule["id"] in REWRITES:
        before, after = REWRITES[rule["id"]]
        if before not in rx:
            raise SystemExit(f"rewrite for {rule['id']} no longer applies — re-check it")
        rx = rx.replace(before, after)
    return "(?-u)" + rx


def to_python_regex(rx: str) -> str:
    """Best-effort Go/Rust → Python `re` translation for computing secrets."""
    rx = rx.replace("(?-u)", "")
    rx = rx.replace(r"\z", r"\Z")
    posix = {"alnum": "A-Za-z0-9", "alpha": "A-Za-z", "digit": "0-9", "upper": "A-Z",
             "lower": "a-z", "xdigit": "0-9A-Fa-f", "space": r" \t\r\n\f\v", "punct": r"!-/:-@\[-`{-~"}
    for name, chars in posix.items():
        rx = rx.replace(f"[:{name}:]", chars)
    # A global flag group in the middle is an error in Python ≥3.11: rewrite
    # a leading `(?i)` that follows nothing into a scoped group.
    if "(?i)" in rx:
        rx = "(?i)" + rx.replace("(?i)", "")
    return rx


# ---------------------------------------------------------------------------
# Regex sampler (stand-in for gitleaks' secrets.NewSecret)
# ---------------------------------------------------------------------------

CATEGORY_CHARS = {
    sre_parse.CATEGORY_DIGIT: string.digits,
    sre_parse.CATEGORY_WORD: string.ascii_letters + string.digits + "_",
    sre_parse.CATEGORY_SPACE: " ",
}


def _class_chars(items) -> str:
    negate = False
    chars: list[str] = []
    for op, av in items:
        if op is sre_parse.NEGATE:
            negate = True
        elif op is sre_parse.LITERAL:
            chars.append(chr(av))
        elif op is sre_parse.RANGE:
            chars.extend(chr(c) for c in range(av[0], av[1] + 1))
        elif op is sre_parse.CATEGORY:
            chars.extend(CATEGORY_CHARS.get(av, ""))
        else:
            raise ValueError(f"unsupported class item {op}")
    if negate:
        pool = string.ascii_letters + string.digits
        chars = [c for c in pool if c not in chars]
    return "".join(dict.fromkeys(chars)) or "x"


def _sample(parsed, rnd: random.Random) -> str:
    out = []
    for op, av in parsed:
        if op is sre_parse.LITERAL:
            out.append(chr(av))
        elif op is sre_parse.NOT_LITERAL:
            out.append("x" if chr(av) != "x" else "y")
        elif op is sre_parse.ANY:
            out.append(rnd.choice(string.ascii_letters))
        elif op is sre_parse.IN:
            out.append(rnd.choice(_class_chars(av)))
        elif op in (sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT):
            lo, hi, sub = av
            hi = lo + 8 if hi == sre_parse.MAXREPEAT else hi
            # Prefer the long end: gitleaks samples skew long and entropy
            # floors reject short draws.
            count = hi if hi - lo <= 64 else lo + 32
            out.extend(_sample(sub, rnd) for _ in range(count))
        elif op is sre_parse.SUBPATTERN:
            out.append(_sample(av[-1], rnd))
        elif op is sre_parse.BRANCH:
            out.append(_sample(rnd.choice(av[1]), rnd))
        elif op is sre_parse.AT:
            continue
        elif op is sre_parse.CATEGORY:
            out.append(rnd.choice(CATEGORY_CHARS.get(av, "x")))
        else:
            raise ValueError(f"unsupported regex op {op}")
    return "".join(out)


def sample_regex(rx: str, rnd: random.Random) -> str:
    return _sample(sre_parse.parse(to_python_regex(rx)), rnd)


# ---------------------------------------------------------------------------
# Minimal Go expression evaluator for the rules' tps/fps
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+|//[^\n]*|/\*.*?\*/)
  | (?P<raw>`[^`]*`)
  | (?P<str>"(?:\\.|[^"\\\n])*")
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>:=|\.\.\.|[{}()\[\],.+=:;&*%!<>-])
    """,
    re.S | re.X,
)


class Unsupported(Exception):
    pass


def tokenize(src: str):
    pos, toks = 0, []
    while pos < len(src):
        m = TOKEN_RE.match(src, pos)
        if not m:
            raise Unsupported(f"cannot tokenize at {src[pos:pos + 20]!r}")
        pos = m.end()
        kind = m.lastgroup
        if kind == "ws":
            continue
        val = m.group()
        if kind == "raw":
            toks.append(("str", val[1:-1]))
        elif kind == "str":
            toks.append(("str", json.loads(go_to_json_string(val))))
        else:
            toks.append((kind, val))
    return toks


def go_to_json_string(lit: str) -> str:
    # Go interpreted strings are close to JSON; translate \x.. and \' escapes.
    lit = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: "\\u00" + m.group(1), lit)
    return lit.replace("\\'", "'").replace("\\`", "`")


class Evaluator:
    def __init__(self, toks, env, rnd):
        self.toks, self.i, self.env, self.rnd = toks, 0, env, rnd

    def peek(self, off=0):
        j = self.i + off
        return self.toks[j] if j < len(self.toks) else ("eof", "")

    def take(self, val=None):
        tok = self.peek()
        if val is not None and tok[1] != val:
            raise Unsupported(f"expected {val!r}, got {tok[1]!r}")
        self.i += 1
        return tok

    def expr(self):
        val = self.term()
        while self.peek()[1] == "+":
            self.take("+")
            rhs = self.term()
            if not isinstance(val, str) or not isinstance(rhs, str):
                raise Unsupported("+ on non-strings")
            val = val + rhs
        return val

    def args(self):
        self.take("(")
        out = []
        while self.peek()[1] != ")":
            out.append(self.expr())
            if self.peek()[1] == "...":
                self.take("...")
                out[-1] = ("spread", out[-1])
            if self.peek()[1] == ",":
                self.take(",")
        self.take(")")
        return out

    def term(self):
        kind, val = self.peek()
        if kind == "str":
            self.take()
            return val
        if val == "map":
            # map[string]string{"path": "content", ...} → the contents
            # (scour has no path scoping, so only the content matters).
            for v in ("map", "[", "string", "]", "string", "{"):
                self.take(v)
            items = []
            while self.peek()[1] != "}":
                self.expr()
                self.take(":")
                items.append(self.expr())
                if self.peek()[1] == ",":
                    self.take(",")
            self.take("}")
            return items
        if val == "[":
            # []string{...}
            self.take("[")
            self.take("]")
            if self.take()[1] != "string":
                raise Unsupported("non-string slice")
            self.take("{")
            items = []
            while self.peek()[1] != "}":
                start = self.i
                try:
                    items.append(self.expr())
                except Unsupported:
                    self.i = start
                    self.skip_element()
                    items.append(None)
                if self.peek()[1] == ",":
                    self.take(",")
            self.take("}")
            return [x for x in items if x is not None]
        if kind == "ident":
            name = self.dotted()
            if self.peek()[1] == "(":
                return self.call(name, self.args())
            if name in self.env:
                return self.env[name]
            if name == "nil":
                return []
            raise Unsupported(f"unknown name {name}")
        raise Unsupported(f"unexpected token {val!r}")

    def skip_element(self):
        depth = 0
        while True:
            _, v = self.peek()
            if v in "([{" and v:
                depth += 1
            elif v in ")]}" and v:
                if depth == 0:
                    return
                depth -= 1
            elif v == "," and depth == 0:
                return
            elif v == "":
                raise Unsupported("eof while skipping")
            self.take()

    def dotted(self):
        parts = [self.take()[1]]
        while self.peek()[1] == "." and self.peek(1)[0] == "ident":
            self.take(".")
            parts.append(self.take()[1])
        return ".".join(parts)

    def call(self, name, args):
        short = name.split(".")[-1]
        if name == "secrets.NewSecret":
            return sample_regex(args[0], self.rnd)
        if name.startswith("utils.") and short in UTIL_CLASSES:
            return UTIL_CLASSES[short] % args[0]
        if name == "utils.Hex8_4_4_4_12":
            return "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        if name == "utils.GenerateSampleSecret":
            return f'{args[0]}_api_token = "{args[1]}"'
        if name == "utils.GenerateSampleSecrets":
            ident, secret = args
            return [
                t.replace("{i}", ident).replace("{I}", ident.upper()).replace("{s}", secret)
                for t in SAMPLE_TEMPLATES.values()
            ]
        if name == "append":
            base = list(args[0])
            for a in args[1:]:
                if isinstance(a, tuple) and a[0] == "spread":
                    base.extend(a[1])
                else:
                    base.append(a)
            return base
        if name == "fmt.Sprintf":
            fmt, rest = args[0], list(args[1:])
            def sub(m):
                if m.group() == "%%":
                    return "%"
                if not rest:
                    raise Unsupported("Sprintf arity")
                return str(rest.pop(0))
            return re.sub(r"%[sdvq%]", sub, fmt)
        if name == "strings.ToUpper":
            return args[0].upper()
        raise Unsupported(f"call {name}")


def mask_go(src: str) -> str:
    """Same-length copy of `src` with comment/string/rune contents blanked,
    so bracket matching and statement splitting ignore them."""
    out = list(src)
    i, n = 0, len(src)

    def blank(j, k):
        for x in range(j, k):
            if out[x] != "\n":
                out[x] = " "

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            j = src.index("*/", i + 2) + 2
            blank(i, j)
            i = j
        elif c == "`":
            j = src.index("`", i + 1)
            blank(i + 1, j)
            i = j + 1
        elif c in "\"'":
            j = i + 1
            while src[j] != c:
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, j)
            i = j + 1
        else:
            i += 1
    return "".join(out)


def split_functions(src: str):
    """Yield the body of each top-level `func` in a Go file."""
    masked = mask_go(src)
    for m in re.finditer(r"^func [^\n]*\{\n", masked, re.M):
        depth, i = 1, m.end()
        while depth and i < len(masked):
            if masked[i] == "{":
                depth += 1
            elif masked[i] == "}":
                depth -= 1
            i += 1
        yield src[m.end(): i - 1]


def statements(body: str):
    """Split Go source into top-level statements (newline-terminated)."""
    masked = mask_go(body)
    out, start, depth = [], 0, 0
    for i, c in enumerate(masked):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "\n" and depth == 0:
            out.append(body[start:i].strip())
            start = i + 1
    out.append(body[start:].strip())
    # Drop trailing line comments (outside strings) from each statement.
    cleaned = []
    for st in out:
        m = mask_go(st)
        k = m.find("//")
        cleaned.append((st[:k] if k >= 0 else st).strip())
    return [s for s in cleaned if s]


def package_vars(src: str, rnd: random.Random) -> dict:
    env: dict[str, object] = {}
    for st in statements(src):
        m = re.match(r"^var\s+(\w+)\s*=\s*(.*)$", st, re.S)
        if not m:
            continue
        try:
            env[m.group(1)] = Evaluator(tokenize(m.group(2)), env, rnd).expr()
        except (Unsupported, ValueError):
            pass
    return env


def extract_cases(go_dir: Path, rule_ids: set[str]):
    """Return {rule_id: (tps, fps)} evaluated from the Go rule sources."""
    result: dict[str, tuple[list[str], list[str]]] = {}
    for path in sorted(go_dir.glob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        src = path.read_text()
        globals_env = package_vars(src, random.Random(f"scour-gitleaks:{path.name}"))
        for body in split_functions(src):
            m = re.search(r'RuleID:\s*"([^"]+)"', body)
            if not m or m.group(1) not in rule_ids:
                continue
            rid = m.group(1)
            rnd = random.Random(f"scour-gitleaks:{rid}")
            env: dict[str, object] = dict(globals_env)
            tps: list[str] = []
            fps: list[str] = []
            for st in statements(body):
                sm = re.match(r"^(?:var\s+)?(\w+)\s*(?::=|=)\s*(.*)$", st, re.S)
                vm = re.match(r"^var\s+(\w+)\s+\[\]string$", st)
                if vm:
                    env[vm.group(1)] = []
                    continue
                vm = re.match(r"^return utils\.Validate(?:WithPaths)?\(r,\s*(.*)\)$", st, re.S)
                if vm:
                    try:
                        ev = Evaluator(tokenize("f(" + vm.group(1) + ")"), env, rnd)
                        ev.take()
                        a = ev.args()
                        tps = a[0] if len(a) > 0 and isinstance(a[0], list) else tps
                        fps = a[1] if len(a) > 1 and isinstance(a[1], list) else fps
                    except Unsupported as e:
                        print(f"  [{rid}] validate args: {e}", file=sys.stderr)
                    continue
                if not sm or sm.group(1) in ("r",):
                    continue
                try:
                    env[sm.group(1)] = Evaluator(tokenize(sm.group(2)), env, rnd).expr()
                except (Unsupported, ValueError, IndexError) as e:
                    print(f"  [{rid}] skip `{sm.group(1)}`: {e}", file=sys.stderr)
            result[rid] = ([t for t in tps if isinstance(t, str)], [f for f in fps if isinstance(f, str)])
    return result


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def yq(s: str) -> str:
    """YAML single-quoted scalar."""
    return "'" + s.replace("'", "''") + "'"


def ydq(s: str) -> str:
    """YAML double-quoted scalar (JSON-compatible escaping)."""
    return json.dumps(s, ensure_ascii=True)


def split_secret(s: str) -> str:
    return "~|~".join(s[i : i + 6] for i in range(0, len(s), 6))


def label_for(rid: str) -> str:
    return rid.replace("-", "_")


def secret_of(py_rx: re.Pattern, text: str):
    m = py_rx.search(text)
    if not m:
        return None
    if m.re.groups:
        for g in m.groups():
            if g:
                return g
    return m.group(0)


def scan(scour_bin: str, text: str) -> str:
    with tempfile.TemporaryDirectory() as d:
        inp = Path(d) / "input.log"
        inp.write_text(text)
        cfg = Path(d) / "config"
        cfg.mkdir()
        env = dict(os.environ, XDG_CONFIG_HOME=str(cfg), APPDATA=str(cfg),
                   SCOUR_SECRETS_LOG="error", SCOUR_SECRETS_NO_SETTINGS="1", SCOUR_NO_CONFIG="1")
        out = subprocess.run([scour_bin, str(inp), "-o", "-"], env=env, capture_output=True,
                             stdin=subprocess.DEVNULL, check=True)
        return out.stdout.decode("utf-8", "replace")


def surviving_negatives(scour_bin: str, negs: list[str]) -> list[str]:
    """Negatives that pass through the zero-config scan unchanged when scanned
    together, as detection_quality_tests does. Keyword gates are per scan
    window, so a candidate can pass alone yet fire once another line supplies
    its keyword: iterate until the set is stable."""
    kept = list(negs)
    while True:
        out = scan(scour_bin, "\n".join(kept))
        nxt = [n for n in kept if n in out]
        if nxt == kept:
            return kept
        kept = nxt


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("gitleaks", type=Path)
    ap.add_argument("--scour-bin")
    args = ap.parse_args()

    src = args.gitleaks
    commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() or "unknown"
    cfg = tomllib.loads((src / "config" / "gitleaks.toml").read_text())
    rules = [r for r in cfg["rules"] if r["id"] not in SKIP and "regex" in r]
    path_scoped = [r["id"] for r in rules if "path" in r]

    # ---- rules pack ----
    lines = [
        "# Detector pack imported from the gitleaks default ruleset.",
        "#",
        "# Source:  https://github.com/gitleaks/gitleaks (config/gitleaks.toml)",
        f"# Commit:  {commit}",
        "# License: MIT, Copyright (c) 2019 Zachary Rice — see THIRD_PARTY_NOTICES.md",
        "#",
        "# GENERATED by scripts/import_gitleaks.py — do not edit by hand.",
        "# Patterns are prefixed (?-u) for Go RE2 ASCII semantics; the leading",
        "# identifier slack is dropped and secretGroup mapped to capture group 1.",
        "# Not imported:",
    ]
    lines += [f"#   {k}: {v}" for k, v in sorted(SKIP.items())]
    if path_scoped:
        lines.append("# Path-scoped in gitleaks, applied to all content here: " + ", ".join(path_scoped))
    lines.append("")
    compiled: dict[str, re.Pattern] = {}
    for r in rules:
        rx = convert_regex(r)
        try:
            compiled[r["id"]] = re.compile(to_python_regex(rx))
        except re.error as e:
            print(f"  [{r['id']}] python re cannot compile ({e}); literal cases skipped", file=sys.stderr)
        lines.append(f"- pattern: {yq(rx)}")
        lines.append("  kind: regex")
        lines.append("  category: auth_token")
        lines.append(f"  label: {label_for(r['id'])}")
        if r.get("entropy"):
            lines.append(f"  threshold: {r['entropy']}")
        if r.get("keywords"):
            kws = sorted({k.lower() for k in r["keywords"]})
            lines.append("  keywords: [" + ", ".join(yq(k) for k in kws) + "]")
    RULES_OUT.parent.mkdir(parents=True, exist_ok=True)
    RULES_OUT.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(rules)} rules → {RULES_OUT.relative_to(REPO)}", file=sys.stderr)

    # ---- corpus ----
    cases_by_rule = extract_cases(src / "cmd" / "generate" / "config" / "rules", {r["id"] for r in rules})
    case_lines, neg_candidates, missing = [], [], []
    seen_cases = set()
    for r in rules:
        rid = r["id"]
        tps, fps = cases_by_rule.get(rid, ([], []))
        py = compiled.get(rid)
        n = 0
        for tp in tps:
            if py is None:
                break
            secret = secret_of(py, tp)
            if not secret or len(secret) < 6:
                continue
            key = (rid, tp)
            if key in seen_cases:
                continue
            seen_cases.add(key)
            text = tp.replace(secret, "{{SECRET}}")
            if "~|~" in text or "~|~" in secret:
                continue
            case_lines += [
                f"  - label: {label_for(rid)}",
                f"    text: {ydq(text)}",
                f"    secret: {ydq(split_secret(secret))}",
            ]
            n += 1
        if n == 0 and py is not None:
            # No usable gitleaks case: sample the converted regex itself.
            rnd = random.Random(f"scour-gitleaks-fallback:{rid}")
            for _ in range(20):
                try:
                    sample = sample_regex(convert_regex(r), rnd)
                except (ValueError, re.error):
                    break
                secret = secret_of(py, sample)
                if secret and len(secret) >= 6:
                    case_lines += [
                        f"  - label: {label_for(rid)}",
                        f"    text: {ydq(sample.replace(secret, '{{SECRET}}'))}",
                        f"    secret: {ydq(split_secret(secret))}",
                    ]
                    n = 1
                    break
        if n == 0:
            missing.append(rid)
        neg_candidates += [f for f in fps if f.strip() and "\n" not in f and "~|~" not in f]
    negs = sorted(set(neg_candidates))
    if args.scour_bin:
        kept = surviving_negatives(args.scour_bin, negs)
        print(f"negatives: kept {len(kept)}/{len(negs)} that pass the zero-config scan", file=sys.stderr)
        negs = kept
    out = [
        "# Detection corpus imported from gitleaks rule tests (MIT, Copyright (c) 2019",
        "# Zachary Rice — see THIRD_PARTY_NOTICES.md). Literal true/false positives are",
        "# copied from cmd/generate/config/rules/*.go; generated positives are re-sampled",
        "# from the same regexes with a fixed per-rule seed.",
        f"# gitleaks commit: {commit}",
        "# GENERATED by scripts/import_gitleaks.py — do not edit by hand.",
        "cases:",
        *case_lines,
        "negatives:",
        # Split like the secrets: gitleaks' placeholder negatives (e.g. the
        # Sourcegraph `sgp_5555…` sample) still trip GitHub push protection.
        *[f"  - {ydq(split_secret(f))}" for f in negs],
    ]
    CORPUS_OUT.write_text("\n".join(out) + "\n")
    print(f"wrote {len(case_lines) // 3} cases, {len(negs)} negatives → {CORPUS_OUT.relative_to(REPO)}", file=sys.stderr)
    if missing:
        print(f"rules without a positive case: {', '.join(missing)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
