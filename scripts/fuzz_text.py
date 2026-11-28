"""Differential fuzzing of the text layer against real parsers (local only).

Usage:
    uv run python scripts/fuzz_text.py corpus LANG DIR [DIR ...] [--limit N] [--seed S]
    uv run python scripts/fuzz_text.py generate LANG [--count N] [--seed S]
    uv run python scripts/fuzz_text.py exec LANG [--count N] [--seed S]
    uv run python scripts/fuzz_text.py yaml DIR [DIR ...] [--limit N]
    uv run python scripts/fuzz_text.py oracles

``corpus`` lexes real files of ``LANG`` (sampled from the directories, at most
``--limit``) with :func:`codeveto.lexers.lex` and with the language's real
tokenizer, and compares, character by character, what each calls code and what
each calls string or comment content. ``generate`` does the same over inputs
built from the tricky constructs of ``LANG`` (prefixes, nesting, heredocs,
raw strings, line terminators and the like). ``exec`` covers languages
without a tokenizer at hand (shell, Perl, Ruby, Lua, Python, JavaScript): it
builds programs that call a canary between random fragments, runs them with
the real interpreter in a temporary directory, and checks that every call
the interpreter ran stays visible in the mask. ``yaml`` compares
:mod:`codeveto.yamlish` with a real YAML parser (strings only, failsafe
schema) on every ``*.y*ml`` file found. ``oracles`` lists which tokenizer
oracles this machine has.

Two kinds of disagreement are reported for a file the oracle accepts and the
lexer does not mark ``partial``:

- ``HIDE``: the lexer blanks a character the real tokenizer reads as code
  (identifier, keyword, operator, number). Every rule is blind to it: this is
  the dangerous direction (SPEC 5.5: the lexer never masks silently).
- ``LEAK``: a letter or digit inside a real string or comment stays visible
  (a false-positive risk, and often the other half of a desync).

Oracles are detected at runtime and skipped when absent; none is a runtime or
CI dependency, and this script is never run in CI:

- ``python``: the running interpreter's :mod:`tokenize` (run the script under
  several versions, for example ``uv run --python 3.11`` and ``3.14``).
- ``javascript``/``typescript``: ``node`` with ``@babel/parser`` (found under
  ``site/node_modules`` or ``$FUZZ_NODE_MODULES``); ``.js`` is read as a
  script (Annex B HTML-like comments), ``.mjs`` as a module.
- ``go``: a small ``go/scanner`` program built in a temporary directory.
- ``c``/``cpp``/``objc``: ``clang -Xclang -dump-raw-tokens``.
- ``ruby``: ``ruby`` with ``Ripper.lex``.
- ``yaml``: ``node`` with the ``yaml`` package.
- ``exec``: ``bash``, ``perl``, ``ruby``, ``lua``, ``node`` and this Python.

Corpora used so far: the Python standard library, ``site/node_modules``,
``~/go/pkg/mod`` and ``/usr/local/go/src``, the macOS SDK and Homebrew C and
C++ headers, the system Ruby library, and the YAML test suite vendored in
``~/go/pkg/mod/github.com/goccy/go-yaml*/testdata``.

Standard library only. Exit status 1 when any ``HIDE`` disagreement is found.
"""

from __future__ import annotations

# ruff: noqa: S311, S603, S607
# (fuzzing, not cryptography; the subprocesses are the local oracles named above)
import argparse
import io
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
import warnings
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from codeveto import lexers, yamlish  # noqa: E402

CODE, STR, COMMENT, NEUTRAL = "code", "str", "comment", "neutral"
Token = tuple[int, int, str]  # start, end (str offsets), class

EXTENSIONS: dict[str, tuple[str, ...]] = {
    "python": (".py",),
    "javascript": (".js", ".cjs", ".mjs", ".jsx"),
    "typescript": (".ts", ".tsx", ".mts", ".cts"),
    "go": (".go",),
    "c": (".c", ".h"),
    "cpp": (".cc", ".cpp", ".cxx", ".hpp", ".hh"),
    "objc": (".m",),
    "ruby": (".rb",),
}


# --- Oracles ---------------------------------------------------------------------


def _node_modules() -> Path | None:
    env = os.environ.get("FUZZ_NODE_MODULES")
    for cand in (
        env,
        ROOT / "site" / "node_modules",
        ROOT.parent.parent.parent / "site" / "node_modules",
    ):
        if cand and (Path(cand) / "@babel" / "parser").is_dir():
            return Path(cand)
    return None


def _line_starts(data: bytes | str, *, cr: bool) -> list[int]:
    """Offsets of line starts; with ``cr`` a lone CR also ends a line."""
    nl = b"\n" if isinstance(data, bytes) else "\n"
    rr = b"\r" if isinstance(data, bytes) else "\r"
    starts = [0]
    i = 0
    n = len(data)
    while i < n:
        c = data[i : i + 1]
        if c == nl:
            starts.append(i + 1)
        elif cr and c == rr:
            if data[i + 1 : i + 2] == nl:
                i += 1
            starts.append(i + 1)
        i += 1
    return starts


def _byte_to_char(text: str) -> list[int]:
    """Map every UTF-8 byte offset (and the end) to its str offset."""
    out: list[int] = []
    for k, ch in enumerate(text):
        out.extend([k] * len(ch.encode("utf-8", "surrogatepass")))
    out.append(len(text))
    return out


class Oracle:
    name = ""
    languages: tuple[str, ...] = ()

    def available(self) -> bool:
        raise NotImplementedError

    def tokens(self, texts: list[tuple[str, str]], lang: str) -> list[list[Token] | None]:
        """Token classes per (text, path); ``None`` when the oracle rejects it."""
        raise NotImplementedError


class PythonOracle(Oracle):
    name = "python-tokenize"
    languages = ("python",)

    def available(self) -> bool:
        return True

    def tokens(self, texts: list[tuple[str, str]], lang: str) -> list[list[Token] | None]:
        return [self._one(text) for text, _path in texts]

    @staticmethod
    def _one(text: str) -> list[Token] | None:
        if text.startswith("\ufeff"):
            return None
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                compile(text, "<fuzz>", "exec", dont_inherit=True)
        except Exception:  # SyntaxError, ValueError and CPython bugs (SystemError)
            return None
        # tokenize splits on LF only; the compiler also ends lines at a lone CR,
        # so normalise like the compiler does (offsets are unchanged).
        norm = text.replace("\r\n", "\n\x00").replace("\r", "\n").replace("\n\x00", "\r\n")
        norm = text if "\r" not in text else norm
        starts = _line_starts(norm, cr=False)
        out: list[Token] = []
        strs = {"STRING", "FSTRING_MIDDLE", "TSTRING_MIDDLE"}
        delims = {"FSTRING_START", "FSTRING_END", "TSTRING_START", "TSTRING_END"}
        # Per open f-string: bracket depth inside its current replacement field.
        fields: list[int] = []
        after_bang = False
        try:
            for tok in tokenize.generate_tokens(io.StringIO(norm).readline):
                name = tokenize.tok_name[tok.type]
                (r1, c1), (r2, c2) = tok.start, tok.end
                if r1 > len(starts) or r2 > len(starts):
                    continue
                a = starts[r1 - 1] + c1
                b = starts[r2 - 1] + c2
                cls = CODE
                if name == "STRING" and re.match(r"[A-Za-z]*[fFtT]", tok.string):
                    cls = NEUTRAL  # Python < 3.12: one token for a whole f-string
                elif name in strs:
                    cls = STR
                elif name == "COMMENT":
                    cls = COMMENT
                elif name in delims or name in ("NEWLINE", "NL", "INDENT", "DEDENT", "ENDMARKER"):
                    cls = NEUTRAL
                    if name.endswith("_START"):
                        fields.append(0)
                    elif name.endswith("_END") and fields:
                        fields.pop()
                elif fields and name == "OP" and tok.string in ("{", "}", "!", ":"):
                    # A field's own braces, "!" and ":" are string content to
                    # the lexer (SPEC 5.5); a lone bracket hides nothing.
                    cls = NEUTRAL
                elif fields and after_bang and name == "NAME":
                    cls = NEUTRAL
                after_bang = name == "OP" and tok.string == "!"
                if name in ("FSTRING_MIDDLE", "TSTRING_MIDDLE"):
                    # tokenize reports these with "{{" undoubled, so the
                    # reported end can be short: use the neighbours instead.
                    a = out[-1][1] if out else a
                    cls = "fmid"
                out.append((a, b, cls))
        except Exception:  # TokenError, SyntaxError, CPython bugs (MemoryError)
            return None
        for k, (a, b, cls) in enumerate(out):
            if cls == "fmid":
                nxt = out[k + 1][0] if k + 1 < len(out) else b
                out[k] = (a, max(nxt, a), STR)
        return out


_BABEL_JS = r"""
const path = process.argv[1];
const babel = require(path + '/@babel/parser');
const items = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const name = t => (typeof t.type === 'object' ? t.type.label : t.type);
const out = [];
for (const it of items) {
  const src = it.text;
  // UTF-16 offset -> code point offset
  const map = new Int32Array(src.length + 1);
  let cp = 0;
  for (let i = 0; i < src.length; i++) {
    map[i] = cp;
    const c = src.charCodeAt(i);
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < src.length) { map[i + 1] = cp; i++; }
    cp++;
  }
  map[src.length] = cp;
  const plugins = it.ts ? ['typescript'] : [];
  if (it.jsx) plugins.push('jsx');
  plugins.push('decorators', 'importAttributes', 'explicitResourceManagement');
  let ast;
  try {
    ast = babel.parse(src, {
      tokens: true, sourceType: it.module ? 'module' : 'script', plugins,
      allowReturnOutsideFunction: true, allowAwaitOutsideFunction: !!it.module,
      errorRecovery: false, createParenthesizedExpressions: true});
  } catch (e) {
    out.push(null);
    continue;
  }
  const toks = [];
  const tks = ast.tokens;
  for (let k = 0; k < tks.length; k++) {
    const t = tks[k];
    const label = name(t);
    const next = tks[k + 1] ? name(tks[k + 1]) : '';
    let cls = 'code';
    if (label === 'string' || label === 'template' || label === 'regexp') cls = 'str';
    else if (['CommentLine', 'CommentBlock', '#!...'].includes(label)) cls = 'comment';
    else if (['jsxText', 'eof', '`', '${', 'jsxTagStart', 'jsxTagEnd'].includes(label)) {
      cls = 'neutral';
    } else if (label === '}' && next === 'template') cls = 'neutral';  // closes ${
    toks.push([map[t.start], map[t.end], cls]);
  }
  out.push(toks);
}
process.stdout.write(JSON.stringify(out));
"""


class BabelOracle(Oracle):
    name = "babel"
    languages = ("javascript", "typescript")

    def available(self) -> bool:
        return shutil.which("node") is not None and _node_modules() is not None

    def tokens(self, texts: list[tuple[str, str]], lang: str) -> list[list[Token] | None]:
        items = []
        for text, path in texts:
            ext = path.rsplit(".", 1)[-1]
            items.append(
                {
                    "text": text,
                    "ts": lang == "typescript",
                    "jsx": ext in ("js", "jsx", "tsx", "cjs", "mjs") and ext != "ts",
                    "module": ext in ("mjs", "mts")
                    or bool(re.search(r"^\s*(import|export)\b", text, re.M)),
                }
            )
        return _run_json(["node", "-e", _BABEL_JS, "--", str(_node_modules())], items)


_GO_SCANNER = r"""
package main

import (
	"encoding/json"
	"go/scanner"
	"go/token"
	"io"
	"os"
)

func main() {
	data, _ := io.ReadAll(os.Stdin)
	var items []string
	json.Unmarshal(data, &items)
	out := make([]interface{}, 0, len(items))
	for _, src := range items {
		b := []byte(src)
		fset := token.NewFileSet()
		file := fset.AddFile("x.go", -1, len(b))
		var s scanner.Scanner
		bad := false
		s.Init(file, b, func(pos token.Position, msg string) { bad = true }, scanner.ScanComments)
		toks := [][3]interface{}{}
		for {
			pos, tok, lit := s.Scan()
			if tok == token.EOF {
				break
			}
			off := file.Offset(pos)
			n := len(lit)
			if n == 0 {
				n = len(tok.String())
			}
			cls := "code"
			switch tok {
			case token.STRING, token.CHAR:
				cls = "str"
			case token.COMMENT:
				cls = "comment"
				// the scanner drops CRs from comment text
				end := off
				for k := 0; end < len(b) && k < len(lit); end++ {
					if b[end] != '\r' {
						k++
					}
				}
				n = end - off
			case token.SEMICOLON:
				if lit == "\n" || lit == "" {
					cls = "neutral"
					n = 0
				}
			}
			toks = append(toks, [3]interface{}{off, off + n, cls})
		}
		if bad {
			out = append(out, nil)
		} else {
			out = append(out, toks)
		}
	}
	json.NewEncoder(os.Stdout).Encode(out)
}
"""


class GoOracle(Oracle):
    name = "go-scanner"
    languages = ("go",)
    _binary: str | None = None

    def available(self) -> bool:
        return shutil.which("go") is not None

    def _build(self) -> str:
        if self._binary is None:
            tmp = Path(tempfile.mkdtemp(prefix="fuzz-go-"))
            (tmp / "main.go").write_text(_GO_SCANNER)
            (tmp / "go.mod").write_text("module fuzz\n\ngo 1.21\n")
            subprocess.run(["go", "build", "-o", "scan", "."], cwd=tmp, check=True)
            type(self)._binary = str(tmp / "scan")
        return self._binary

    def tokens(self, texts: list[tuple[str, str]], lang: str) -> list[list[Token] | None]:
        raw = _run_json([self._build()], [t for t, _ in texts])
        return [None if r is None else _bytes_to_chars(texts[k][0], r) for k, r in enumerate(raw)]


def _bytes_to_chars(text: str, toks: list[list]) -> list[Token]:
    b2c = _byte_to_char(text)
    out: list[Token] = []
    for a, b, cls in toks:
        a = min(a, len(b2c) - 1)
        b = min(b, len(b2c) - 1)
        out.append((b2c[a], b2c[b], cls))
    return out


class ClangOracle(Oracle):
    name = "clang-raw-tokens"
    languages = ("c", "cpp", "objc")
    _LOC = re.compile(r"^(\S+) '.*?'\t.*?Loc=<(?:.*):(\d+):(\d+)>$", re.S)

    def available(self) -> bool:
        return shutil.which("clang") is not None

    def tokens(self, texts: list[tuple[str, str]], lang: str) -> list[list[Token] | None]:
        return [self._one(text, lang) for text, _ in texts]

    def _one(self, text: str, lang: str) -> list[Token] | None:
        x = {"c": "c", "cpp": "c++", "objc": "objective-c"}[lang]
        std = {"c": "-std=c2x", "cpp": "-std=c++2b", "objc": "-std=c2x"}[lang]
        data = text.encode("utf-8", "surrogateescape")
        with tempfile.NamedTemporaryFile(suffix=".src", delete=False) as fh:
            fh.write(data)
            name = fh.name
        try:
            proc = subprocess.run(
                ["clang", "-x", x, std, "-fsyntax-only", "-Xclang", "-dump-raw-tokens", name],
                capture_output=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            return None
        finally:
            os.unlink(name)
        out = proc.stderr.decode("utf-8", "replace")
        starts = _line_starts(data, cr=True)
        b2c = _byte_to_char(text)
        toks: list[tuple[int, str]] = []
        # each token record ends with "Loc=<file:line:col>"
        for m in re.finditer(r"(?m)^([a-z_]+) '(?:.|\n)*?Loc=<[^>]*?:(\d+):(\d+)>$", out):
            kind, line, col = m.group(1), int(m.group(2)), int(m.group(3))
            if line - 1 >= len(starts):
                continue
            off = starts[line - 1] + col - 1
            if off > len(data):
                continue
            toks.append((off, kind))
        result: list[Token] = []
        for k, (off, kind) in enumerate(toks):
            nxt = toks[k + 1][0] if k + 1 < len(toks) else len(data)
            if kind in (
                "string_literal",
                "wide_string_literal",
                "utf8_string_literal",
                "utf16_string_literal",
                "utf32_string_literal",
                "char_constant",
                "wide_char_constant",
                "utf8_char_constant",
                "utf16_char_constant",
                "utf32_char_constant",
                "header_name",
            ):
                cls = STR
            elif kind == "comment":
                cls = COMMENT
            elif kind in ("unknown", "eof", "eod"):
                cls = NEUTRAL
            else:
                cls = CODE
            # whitespace is a separate "unknown" token in raw mode
            result.append((b2c[min(off, len(b2c) - 1)], b2c[min(nxt, len(b2c) - 1)], cls))
        return result


_RIPPER = r"""
require 'ripper'
require 'json'
items = JSON.parse(STDIN.read)
out = items.map do |src|
  lines = src.split(/(?<=\n)/)
  starts = [0]
  lines.each { |l| starts << starts[-1] + l.bytesize }
  toks = Ripper.lex(src)
  if Ripper.sexp(src).nil? || toks.nil?
    nil
  else
    delims = %w[on_heredoc_end on_tstring_beg on_tstring_end on_regexp_beg on_regexp_end
                on_qwords_beg on_words_beg on_qsymbols_beg on_symbols_beg on_words_sep
                on_heredoc_beg on_label_end on_backtick on_symbeg on_sp on_nl on_ignored_nl
                on_ignored_sp on_embexpr_beg on_embexpr_end on_embvar on_embdoc_beg
                on_embdoc_end]
    toks.map do |(line, col), ev, tok, _state|
      ev = ev.to_s
      off = starts[line - 1] + col
      cls = if delims.include?(ev) then 'neutral'
            elsif %w[on_comment on_embdoc on___end__].include?(ev) then 'comment'
            elsif %w[on_tstring_content on_CHAR].include?(ev) then 'str'
            else 'code' end
      [off, off + tok.bytesize, cls]
    end
  end
end
STDOUT.write(JSON.generate(out))
"""


class RubyOracle(Oracle):
    name = "ruby-ripper"
    languages = ("ruby",)

    def available(self) -> bool:
        return shutil.which("ruby") is not None

    def tokens(self, texts: list[tuple[str, str]], lang: str) -> list[list[Token] | None]:
        raw = _run_json(["ruby", "-e", _RIPPER], [t for t, _ in texts])
        return [None if r is None else _bytes_to_chars(texts[k][0], r) for k, r in enumerate(raw)]


def _run_json(cmd: list[str], payload: object) -> list:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8", "surrogatepass")
    proc = subprocess.run(cmd, input=data, capture_output=True, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed: {proc.stderr.decode()[:2000]}")
    return json.loads(proc.stdout)


ORACLES: list[Oracle] = [PythonOracle(), BabelOracle(), GoOracle(), ClangOracle(), RubyOracle()]


def oracle_for(lang: str) -> Oracle | None:
    for o in ORACLES:
        if lang in o.languages and o.available():
            return o
    return None


# --- Comparison ----------------------------------------------------------------------


@dataclass
class Finding:
    kind: str  # HIDE | LEAK
    path: str
    offset: int
    text: str

    def render(self) -> str:
        line, col = lexers.position(self.text, self.offset)
        lo = self.text.rfind("\n", 0, self.offset) + 1
        hi = self.text.find("\n", self.offset)
        hi = len(self.text) if hi < 0 else hi
        snippet = self.text[lo:hi]
        if len(snippet) > 160:
            snippet = snippet[max(0, col - 80) : col + 80]
        return f"{self.kind} {self.path}:{line}:{col}: {snippet!r}"


@dataclass
class Stats:
    files: int = 0
    rejected: int = 0
    partial: int = 0
    hide: int = 0
    leak: int = 0
    findings: list[Finding] = field(default_factory=list)


_WORDISH = re.compile(r"[A-Za-z0-9]")


def compare(text: str, path: str, lang: str, toks: list[Token], stats: Stats) -> None:
    res = lexers.lex(text, lang, path=path)
    stats.files += 1
    if res.partial:
        stats.partial += 1
        return
    masked = lexers.mask(text, res)
    if len(masked) != len(text):
        stats.findings.append(Finding("INVARIANT-length", path, 0, text))
        return
    hide = leak = None
    for a, b, cls in toks:
        if cls == CODE:
            for i in range(a, min(b, len(text))):
                if masked[i] != text[i] and not text[i].isspace():
                    hide = i
                    break
        elif cls in (STR, COMMENT) and leak is None:
            seg = text[a:b]
            # skip prefix letters, quotes and comment markers at both ends
            m = re.match(
                r"[A-Za-z0-9_]*(?:[\"'`]+|//[/!]?|/\*+!?|#+|--|%[qQwWiIrsx]?.|<<[-~]?)?", seg
            )
            lo = a + (m.end() if m else 0)
            m2 = re.search(r"(?:[\"'`]+|\*/)?[A-Za-z0-9_]*\Z", seg)
            hi = a + (m2.start() if m2 and m2.start() > m.end() else len(seg))
            for i in range(lo, min(hi, len(text))):
                if masked[i] == text[i] and _WORDISH.match(text[i]):
                    leak = i
                    break
        if hide is not None:
            break
    if hide is not None:
        stats.hide += 1
        stats.findings.append(Finding("HIDE", path, hide, text))
    elif leak is not None:
        stats.leak += 1
        stats.findings.append(Finding("LEAK", path, leak, text))


def check_invariants(text: str, lang: str, path: str) -> list[str]:
    """Structural invariants every lexer result must hold."""
    problems: list[str] = []
    res = lexers.lex(text, lang, path=path)
    masked = lexers.mask(text, res)
    if len(masked) != len(text):
        problems.append("mask changes length")
    for k, (a, b) in enumerate(zip(text, masked, strict=False)):
        if a != b and (a in "\r\n" or b != " "):
            problems.append(f"mask changes a line break or writes non-space at {k}")
            break
    strings, comments = lexers.flatten(res)
    spans = sorted([*strings, *comments], key=lambda s: (s.start, s.end))
    for s in spans:
        if not (0 <= s.start <= s.content_start <= s.content_end <= s.end <= len(text)):
            problems.append(f"bad span bounds {s}")
    top = sorted(res.spans, key=lambda s: s.start)
    for x, y in itertools.pairwise(top):
        if y.start < x.end:
            problems.append(f"overlapping top-level spans {x} {y}")
            break
    return problems


# --- Corpus and generators -----------------------------------------------------------


def walk(dirs: Iterable[str], exts: tuple[str, ...], limit: int, seed: int) -> list[Path]:
    found: list[Path] = []
    for d in dirs:
        for root, _dirs, files in os.walk(d):
            for f in files:
                if f.endswith(exts):
                    p = Path(root) / f
                    try:
                        if 0 < p.stat().st_size <= 512 * 1024:
                            found.append(p)
                    except OSError:
                        pass
    found.sort()
    random.Random(seed).shuffle(found)
    return found[:limit]


def read(p: Path) -> str | None:
    try:
        return p.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def run_batch(lang: str, items: list[tuple[str, str]], stats: Stats, chunk: int = 200) -> None:
    oracle = oracle_for(lang)
    if oracle is None:
        raise SystemExit(f"no oracle available for {lang}")
    for k in range(0, len(items), chunk):
        part = items[k : k + chunk]
        toks = oracle.tokens(part, lang)
        for (text, path), tk in zip(part, toks, strict=True):
            for problem in check_invariants(text, lang, path):
                stats.findings.append(Finding("INVARIANT " + problem, path, 0, text))
            if tk is None:
                stats.rejected += 1
                continue
            compare(text, path, lang, [tuple(t) for t in tk], stats)


GENERATORS: dict[str, Callable[[random.Random], tuple[str, str]]] = {}


def generator(
    lang: str,
) -> Callable[
    [Callable[[random.Random], tuple[str, str]]], Callable[[random.Random], tuple[str, str]]
]:
    def deco(
        fn: Callable[[random.Random], tuple[str, str]],
    ) -> Callable[[random.Random], tuple[str, str]]:
        GENERATORS[lang] = fn
        return fn

    return deco


def _assemble(rng: random.Random, atoms: list[str], n: int) -> str:
    return "".join(rng.choice(atoms) for _ in range(n))


def _py_string(rng: random.Random, depth: int, outer: str) -> str:
    prefix = rng.choice(["", "", "f", "f", "rf", "Rf", "fR", "r", "b", "rb", "u", "t", "tr"])
    q = rng.choice(["'", '"', "'''", '"""'])
    if outer and rng.random() < 0.5:
        q = outer  # PEP 701: the same quote inside a replacement field
    fmt = "f" in prefix.lower() or "t" in prefix.lower()
    atoms = ["a", " ", "#", "\\\\", "\\n", "\\'", '\\"', "\\{", "\\N{DASH}", "!", ":", "=", "\\\n"]
    if fmt:
        atoms += ["{{", "}}"]
    if len(q) == 3:
        atoms += ["\n", "'", '"', "\r\n"]
    body = []
    for _ in range(rng.randint(0, 6)):
        if fmt and depth < 3 and rng.random() < 0.3:
            inner = rng.choice(
                ["x", "x.y", "x[0]", "(x)", "{1: 2}", "x if x else y", "x=", "(lambda: 1)"]
            )
            if rng.random() < 0.4:
                inner = _py_string(rng, depth + 1, q)
            conv = rng.choice(["", "", "!r", "!s"])
            spec = rng.choice(["", "", ":>10", ":{w}", ":{w}.{p}", ":#x", ":%Y-%m"])
            if len(q) == 3 and rng.random() < 0.1:
                inner += " # note\n"
            body.append("{" + inner + conv + spec + "}")
        else:
            body.append(rng.choice(atoms))
    return prefix + q + "".join(body) + q


@generator("python")
def _gen_python(rng: random.Random) -> tuple[str, str]:
    lines = []
    for _ in range(rng.randint(1, 4)):
        parts = ["v = " + _py_string(rng, 0, "")]
        while rng.random() < 0.3:
            parts.append(_py_string(rng, 0, ""))
        line = " ".join(parts)
        if rng.random() < 0.3:
            line += rng.choice(["  # c", "  # 'q", "  # c\rx = 1", " \\\n  + 'a'"])
        lines.append(line)
    sep = rng.choice(["\n", "\r\n"])
    return "x = y = w = p = 1" + sep + sep.join(lines) + sep, "gen.py"


@generator("javascript")
def _gen_js(rng: random.Random) -> tuple[str, str]:
    atoms = [
        "x",
        " ",
        "\n",
        "/",
        "/=",
        "//",
        "/*",
        "*/",
        "'",
        '"',
        "`",
        "${",
        "}",
        "{",
        "(",
        ")",
        "[",
        "]",
        "=",
        "+",
        "++",
        "-",
        "--",
        "1",
        ";",
        ",",
        "return ",
        "typeof ",
        "of ",
        "await ",
        "yield ",
        "if (a) ",
        "<div>",
        "</div>",
        "<a b={1}/>",
        "<!--",
        "-->",
        "\u2028",
        "\r",
        "\\",
        "a.b",
        "=>",
        "?",
        ":",
        "!",
        "<",
        ">",
        "function(){}",
        "class{}",
        "let ",
        "get ",
        "in ",
    ]
    ext = rng.choice(["js", "js", "mjs", "jsx"])
    return _assemble(rng, atoms, rng.randint(3, 25)), f"gen.{ext}"


@generator("typescript")
def _gen_ts(rng: random.Random) -> tuple[str, str]:
    text, _ = _gen_js(rng)
    atoms = ["<T>", "as ", ": number", "type ", "x!", "<T,>(", "satisfies "]
    extra = _assemble(rng, atoms, rng.randint(0, 4))
    return text + extra, rng.choice(["gen.ts", "gen.tsx"])


@generator("go")
def _gen_go(rng: random.Random) -> tuple[str, str]:
    atoms = [
        "x",
        " ",
        "\n",
        "/",
        "//",
        "/*",
        "*/",
        "'",
        '"',
        "`",
        "\\",
        "a",
        "'\\''",
        "\r",
        "1",
        "+",
    ]
    return "package p\n" + _assemble(rng, atoms, rng.randint(3, 25)), "gen.go"


@generator("cpp")
def _gen_cpp(rng: random.Random) -> tuple[str, str]:
    atoms = [
        "x",
        " ",
        "\n",
        "/",
        "//",
        "/*",
        "*/",
        "'",
        '"',
        "\\",
        "\\\n",
        "\\\r\n",
        "\\ \n",
        'R"(',
        ')"',
        'R"d(',
        ')d"',
        'u8R"(',
        "1'000",
        "#",
        "#include <a'b>\n",
        "#define X ",
        "??/",
        "\r",
        "L'",
        "'\\''",
        "0x1'2",
        "a",
        "<",
        ">",
    ]
    return _assemble(rng, atoms, rng.randint(3, 25)), "gen.cpp"


@generator("c")
def _gen_c(rng: random.Random) -> tuple[str, str]:
    text, _ = _gen_cpp(rng)
    return text, "gen.c"


@generator("ruby")
def _gen_ruby(rng: random.Random) -> tuple[str, str]:
    atoms = [
        "x",
        " ",
        "\n",
        "#",
        "'",
        '"',
        "`",
        "#{",
        "}",
        "{",
        "<<~EOS",
        "<<-EOS",
        "<<EOS",
        "<<'EOS'",
        "\nEOS\n",
        "  EOS\n",
        "%q{",
        "%w[",
        "]",
        "%(",
        ")",
        "/",
        "?a",
        ':"',
        "=begin\n",
        "\n=end\n",
        "__END__\n",
        "a",
        "puts ",
        "1",
        "\\",
        "\r",
        ":",
        "?",
        "=",
        "def ",
        "end",
    ]
    return _assemble(rng, atoms, rng.randint(3, 25)), "gen.rb"


# --- Execution oracle --------------------------------------------------------------------
#
# For languages without a tokenizer at hand: a program defines canary(), then
# random fragments (quotes, comment markers, heredoc openers) surround a call
# to it. When the interpreter accepts the program and prints the canary's
# marker, the call is code, so the lexer must leave it visible or say partial.
# Fragments come from a fixed, harmless set; programs run in a temporary
# directory with a short timeout.


@dataclass(frozen=True)
class ExecLang:
    name: str  # codeveto language
    suffix: str
    command: tuple[str, ...]  # the file path is appended
    header: str
    call: str
    atoms: tuple[str, ...]


EXEC_LANGS: dict[str, ExecLang] = {
    "shell": ExecLang(
        "shell",
        ".sh",
        ("bash",),
        "canary() { echo CANARY_RAN; }\n",
        "canary",
        (
            " ",
            "\n",
            "#",
            "'",
            '"',
            "`",
            "\\",
            "$(",
            ")",
            "${",
            "}",
            "<<EOF\n",
            "<<-EOF\n",
            "<<'EOF'\n",
            "EOF\n",
            "\tEOF\n",
            "$'",
            "echo ",
            ": ",
            "x=",
            ";",
            "&&",
            "case x in x) ",
            ";; esac",
            "((",
            "))",
            "[[ ",
            " ]]",
            "{ ",
            " }",
            "$((1))",
            "\r",
            "#!",
            '<<"EOF"\n',
            "<<EOF \n",
        ),
    ),
    "perl": ExecLang(
        "perl",
        ".pl",
        ("perl",),
        'sub canary { print "CANARY_RAN\\n" }\n',
        "canary();",
        (
            " ",
            "\n",
            "#",
            "'",
            '"',
            "`",
            "\\",
            "q{",
            "}",
            "qq(",
            ")",
            "qw/",
            "/",
            "s{",
            "m#",
            "<<EOF;\n",
            "<<'EOF';\n",
            "<<~EOF;\n",
            "EOF\n",
            "  EOF\n",
            "=pod\n",
            "=cut\n",
            "\n=head1 x\n",
            "__END__\n",
            "my $x = ",
            ";",
            "y/",
            "tr[",
            "]",
            "$x =~ ",
            "1 / 2",
            "//",
            "?",
            ":",
            "{",
            "%h = ",
            "print ",
            '<<"EOF";\n',
            "format STDOUT =\n",
            ".\n",
        ),
    ),
    "ruby": ExecLang(
        "ruby",
        ".rb",
        ("ruby",),
        "def canary; puts 'CANARY_RAN'; end\n",
        "canary",
        (
            " ",
            "\n",
            "#",
            "'",
            '"',
            "`",
            "\\",
            "#{",
            "}",
            "<<~EOS\n",
            "<<-EOS\n",
            "<<EOS\n",
            "EOS\n",
            "  EOS\n",
            "%q{",
            "%w[",
            "]",
            "%(",
            ")",
            "/",
            "?a",
            ':"',
            "=begin\n",
            "\n=end\n",
            "x = ",
            ";",
            "1",
            "puts ",
            "?",
            ":",
            "%r{",
            "%Q|",
            "|",
            "__END__\n",
            "<<'EOS'\n",
            "p ",
            "foo ",
            "x /",
            "x %",
        ),
    ),
    "lua": ExecLang(
        "lua",
        ".lua",
        ("lua",),
        "function canary() print('CANARY_RAN') end\n",
        "canary()",
        (
            " ",
            "\n",
            "--",
            "'",
            '"',
            "[[",
            "]]",
            "[==[",
            "]==]",
            "--[[",
            "--[==[",
            "\\",
            "x = ",
            ";",
            "\r",
            "\\z",
            "\\\n",
            "[=[",
            "]=]",
            "a",
            "1",
        ),
    ),
    "python": ExecLang(
        "python",
        ".py",
        (sys.executable,),
        "def canary():\n    print('CANARY_RAN')\n",
        "canary()",
        (
            " ",
            "\n",
            "#",
            "'",
            '"',
            "'" * 3,
            '"' * 3,
            "f'",
            'f"',
            "rf'",
            "b'",
            "{",
            "}",
            "\\",
            "\\\n",
            "x = ",
            ";",
            "\r",
            "(",
            ")",
            "[",
            "]",
            "!r",
            ":",
            "t'",
        ),
    ),
    "javascript": ExecLang(
        "javascript",
        ".js",
        ("node",),
        "function canary(){console.log('CANARY_RAN')}\n",
        "canary();",
        (
            " ",
            "\n",
            "//",
            "/*",
            "*/",
            "'",
            '"',
            "`",
            "${",
            "}",
            "{",
            "\\",
            "/",
            "<!--",
            "-->",
            "x = ",
            ";",
            "\r",
            "\u2028",
            "(",
            ")",
            "a",
            "1",
            "if (1) ",
            "of ",
            "/re/",
            "<div>",
        ),
    ),
}


def exec_fuzz(lang: str, count: int, seed: int, show: int) -> int:
    spec = EXEC_LANGS[lang]
    if shutil.which(spec.command[0]) is None and not Path(spec.command[0]).exists():
        raise SystemExit(f"{spec.command[0]} is not available")
    rng = random.Random(seed)
    stats = {"programs": 0, "ran": 0, "partial": 0, "hidden": 0}
    shown = 0
    word = spec.call.rstrip("();")
    with tempfile.TemporaryDirectory(prefix="fuzz-exec-") as tmp:
        for _ in range(count):
            before = "".join(rng.choice(spec.atoms) for _ in range(rng.randint(0, 6)))
            after = "".join(rng.choice(spec.atoms) for _ in range(rng.randint(0, 6)))
            sep_a = rng.choice(["\n", " ", ";\n", ""])
            sep_b = rng.choice(["\n", " ", ";\n", ""])
            text = spec.header + before + sep_a + spec.call + sep_b + after + "\n"
            at = len(spec.header) + len(before) + len(sep_a)
            path = Path(tmp) / f"p{spec.suffix}"
            path.write_text(text, encoding="utf-8", newline="")
            stats["programs"] += 1
            try:
                proc = subprocess.run(
                    [*spec.command, str(path)],
                    cwd=tmp,
                    capture_output=True,
                    timeout=5,
                    stdin=subprocess.DEVNULL,
                )
            except subprocess.TimeoutExpired:
                continue
            if b"CANARY_RAN" not in proc.stdout or proc.returncode != 0:
                continue
            stats["ran"] += 1
            res = lexers.lex(text, spec.name, path=f"p{spec.suffix}")
            if res.partial:
                stats["partial"] += 1
                continue
            masked = lexers.mask(text, res)
            if masked[at : at + len(word)] != word:
                stats["hidden"] += 1
                if shown < show:
                    shown += 1
                    print(f"HIDE {lang}: {text[len(spec.header) :]!r}")
    print(f"{lang}: {json.dumps(stats)}")
    return 1 if stats["hidden"] else 0


# --- YAML --------------------------------------------------------------------------

_YAML_JS = r"""
const YAML = require(process.argv[1] + '/yaml');
const items = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = items.map(src => {
  try {
    const docs = YAML.parseAllDocuments(src, {uniqueKeys: false, merge: false, schema: 'failsafe'});
    const errors = docs.flatMap(d => d.errors).map(e => e.message);
    if (errors.length) return {error: errors.join('; ').slice(0, 300)};
    const js = docs.map(d => d.toJS({maxAliasCount: -1}));
    try { return JSON.parse(JSON.stringify({docs: js})); } catch (e) { return {error: 'circular'}; }
  } catch (e) { return {error: String(e).slice(0, 300)}; }
});
process.stdout.write(JSON.stringify(out));
"""


def yaml_compare(dirs: list[str], limit: int, seed: int) -> int:
    nm = _node_modules()
    if nm is None or not (nm / "yaml").is_dir():
        raise SystemExit("the yaml npm package is not available")
    paths = walk(dirs, (".yml", ".yaml"), limit, seed)
    items = [(str(p), read(p)) for p in paths]
    items = [(p, t) for p, t in items if t is not None]
    texts = [t for _, t in items]
    results = _run_json(["node", "-e", _YAML_JS, "--", str(nm)], texts)
    bad = 0
    stats = {
        "files": 0,
        "both-ok": 0,
        "real-only": 0,
        "ours-only": 0,
        "differ": 0,
        "unsupported": 0,
    }
    for (path, text), real in zip(items, results, strict=True):
        stats["files"] += 1
        doc = yamlish.parse(text)
        ours_ok = not doc.errors
        if doc.unsupported:
            stats["unsupported"] += 1
        real_ok = "docs" in real
        if real_ok and not ours_ok:
            stats["real-only"] += 1
            print(f"REAL-ONLY {path}: {[(e.line, e.code) for e in doc.errors][:3]}")
            continue
        if ours_ok and not real_ok:
            stats["ours-only"] += 1
            print(f"OURS-ONLY {path}: {real['error'][:120]}")
            continue
        if not (ours_ok and real_ok):
            continue
        if doc.unsupported:
            continue
        if any(d.aliases for d in doc.documents):
            continue  # yamlish never expands aliases
        mine = [yamlish.to_python(d.root) for d in doc.documents]
        theirs = [d for d in real["docs"]]
        if len(theirs) > len(mine) and all(t is None for t in theirs[len(mine) :]):
            theirs = theirs[: len(mine)]
        if _norm(mine) != _norm(theirs):
            stats["differ"] += 1
            bad += 1
            print(f"DIFFER {path}")
            print("   ours:  ", json.dumps(_norm(mine))[:300])
            print("   theirs:", json.dumps(_norm(theirs))[:300])
        else:
            stats["both-ok"] += 1
    print(json.dumps(stats))
    return 1 if bad else 0


def _norm(v: object) -> object:
    if v is None:
        return ""
    if isinstance(v, dict):
        return {str(k): _norm(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_norm(x) for x in v]
    return str(v)


# --- CLI -----------------------------------------------------------------------------


def report(lang: str, stats: Stats, show: int) -> int:
    print(
        f"{lang}: files={stats.files} rejected-by-oracle={stats.rejected} partial={stats.partial} "
        f"HIDE={stats.hide} LEAK={stats.leak}"
    )
    shown: dict[str, int] = {}
    for f in stats.findings:
        key = f.kind.split()[0]
        if shown.get(key, 0) >= show:
            continue
        shown[key] = shown.get(key, 0) + 1
        print("  " + f.render())
    return 1 if stats.hide or any(f.kind.startswith("INVARIANT") for f in stats.findings) else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("corpus")
    c.add_argument("lang")
    c.add_argument("dirs", nargs="+")
    c.add_argument("--limit", type=int, default=2000)
    c.add_argument("--seed", type=int, default=0)
    c.add_argument("--show", type=int, default=15)
    c.add_argument("--ext", action="append", help="file suffixes to read (default: the language's)")
    g = sub.add_parser("generate")
    g.add_argument("lang")
    g.add_argument("--count", type=int, default=2000)
    g.add_argument("--seed", type=int, default=0)
    g.add_argument("--show", type=int, default=15)
    y = sub.add_parser("yaml")
    y.add_argument("dirs", nargs="+")
    y.add_argument("--limit", type=int, default=5000)
    y.add_argument("--seed", type=int, default=0)
    x = sub.add_parser("exec")
    x.add_argument("lang", choices=sorted(EXEC_LANGS))
    x.add_argument("--count", type=int, default=500)
    x.add_argument("--seed", type=int, default=0)
    x.add_argument("--show", type=int, default=15)
    sub.add_parser("oracles")
    args = ap.parse_args(argv)

    if args.cmd == "oracles":
        for o in ORACLES:
            print(f"{o.name:20} {'yes' if o.available() else 'no':4} {', '.join(o.languages)}")
        return 0
    if args.cmd == "exec":
        return exec_fuzz(args.lang, args.count, args.seed, args.show)
    if args.cmd == "yaml":
        return yaml_compare(args.dirs, args.limit, args.seed)
    stats = Stats()
    if args.cmd == "corpus":
        exts = tuple(args.ext) if args.ext else EXTENSIONS.get(args.lang)
        if exts is None:
            raise SystemExit(f"no extensions known for {args.lang}")
        items = []
        for p in walk(args.dirs, exts, args.limit, args.seed):
            t = read(p)
            if t is not None:
                items.append((t, str(p)))
        run_batch(args.lang, items, stats)
    else:
        gen = GENERATORS.get(args.lang)
        if gen is None:
            raise SystemExit(f"no generator for {args.lang}")
        rng = random.Random(args.seed)
        run_batch(args.lang, [gen(rng) for _ in range(args.count)], stats)
    return report(args.lang, stats, args.show)


if __name__ == "__main__":
    sys.exit(main())
