"""Rust pack (SPEC 6.1, 6.5): language bug patterns.

Every rule matches the changed lines of ``masked_code``, so strings, raw
strings, char literals and comments (doc comments and their doctests
included) never match. Test code is ``#[cfg(test)]`` items
(``FileContext.in_test_region``) and files of the ``test`` class
(``tests/``); the rules that tolerate panicking in tests skip both.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterator

from codeveto.rules.base import FileContext, Hit, Severity, rule

_TODO = re.compile(r"(?<![\w$])(?:todo|unimplemented)[ \t]*![ \t]*[(\[{]")
_DBG = re.compile(r"(?<![\w$])dbg[ \t]*![ \t]*[(\[{]")
_UNSAFE = re.compile(r"(?<![\w$])unsafe[ \t]*\{")
_UNWRAP = re.compile(r"\.[ \t]*unwrap[ \t]*\([ \t]*\)")
_PANIC = re.compile(r"(?<![\w$])panic[ \t]*![ \t]*[(\[{]")
_TRANSMUTE = re.compile(r"(?<![\w$])transmute(?:_copy)?[ \t]*(?:::[ \t]*<|\()")
_ALLOW = re.compile(r"#[ \t]*(?:![ \t]*)?\[[ \t]*allow[ \t]*\(")
_NAMING_LINTS = frozenset({"non_snake_case", "non_camel_case_types", "non_upper_case_globals"})

_SCRIPT_DIRS = ("examples/", "benches/")


def _scripts(path: str) -> bool:
    """Build scripts, examples and benchmarks: programs where panicking is the idiom."""
    name = path.rsplit("/", 1)[-1]
    return name == "build.rs" or any(path.startswith(d) or f"/{d}" in path for d in _SCRIPT_DIRS)


def _masked_lines(ctx: FileContext) -> Iterator[tuple[int, str]]:
    """``(line, masked text)`` of each added line."""
    masked = ctx.masked_code
    if not masked:
        return
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        start = index.line_start(number)
        end = masked.find("\n", start)
        yield number, masked[start : end if end >= 0 else len(masked)]


def _find(
    ctx: FileContext, pattern: re.Pattern[str], *, skip_tests: bool, label: str
) -> Iterator[Hit]:
    for number, text in _masked_lines(ctx):
        m = pattern.search(text)
        if m is None or (skip_tests and ctx.in_test_region(number)):
            continue
        yield Hit(
            number,
            column=m.start() + 1,
            evidence=f"{label}: {' '.join(text.split())[:300]}",
        )


@rule(
    id="rust/todo-macro",
    severity="error",
    title="todo!() or unimplemented!() in non-test code",
    languages={"rust"},
    classes={"source"},
    rationale=(
        "`todo!()` and `unimplemented!()` compile and then panic when reached, so an "
        "unfinished path ships as a crash. Test files and `#[cfg(test)]` code are not "
        "reported. `unimplemented!()` is a warning: libraries also use it on purpose for "
        "trait methods a type cannot support, while `todo!()` always marks unfinished work."
    ),
    hint="Implement the path, or return an error the caller can handle.",
    tags={"rust", "correctness"},
)
def todo_macro(ctx: FileContext) -> Iterator[Hit]:
    """``todo!`` (error) and ``unimplemented!`` (warning) outside test code."""
    for hit in _find(ctx, _TODO, skip_tests=True, label="todo"):
        line = ctx.lines[hit.line - 1] if hit.line is not None else ""
        macro = line[(hit.column or 1) - 1 :]
        if macro.startswith("unimplemented"):
            hit = dataclasses.replace(hit, severity=Severity.WARNING)
        yield hit


@rule(
    id="rust/dbg-macro",
    severity="error",
    title="dbg!() left in the code",
    languages={"rust"},
    rationale=(
        "`dbg!` is a debugging aid: it prints file, line and value to stderr in every "
        "build, release included, and `clippy::dbg_macro` exists to keep it out of "
        "committed code."
    ),
    hint="Remove it, or log the value through the crate's logger.",
    tags={"rust", "hygiene"},
)
def dbg_macro(ctx: FileContext) -> Iterator[Hit]:
    """Any ``dbg!(...)``."""
    yield from _find(ctx, _DBG, skip_tests=False, label="dbg")


@rule(
    id="rust/unsafe-block",
    severity="warning",
    title="New unsafe block",
    languages={"rust"},
    rationale=(
        "Inside `unsafe { ... }` the compiler no longer checks memory safety; each block "
        "needs a reviewer to check the invariants it relies on (ideally written down in a "
        "`// SAFETY:` comment)."
    ),
    hint="Prefer a safe API; otherwise document the invariant in a // SAFETY: comment.",
    tags={"rust", "security", "memory-safety"},
)
def unsafe_block(ctx: FileContext) -> Iterator[Hit]:
    """``unsafe {`` (blocks, not ``unsafe fn`` or ``unsafe impl`` declarations)."""
    yield from _find(ctx, _UNSAFE, skip_tests=False, label="unsafe")


@rule(
    id="rust/unwrap",
    severity="warning",
    title=".unwrap() outside tests",
    languages={"rust"},
    classes={"source"},
    rationale=(
        "`.unwrap()` panics on `None` or `Err` without saying why. Tests, `#[cfg(test)]` "
        "code, build scripts (`build.rs`), `examples/` and `benches/` are not reported; "
        '`.expect("why")` documents the invariant and is not reported either.'
    ),
    hint='Propagate with ?, handle the case, or use .expect("reason it cannot fail").',
    tags={"rust", "robustness"},
)
def unwrap(ctx: FileContext) -> Iterator[Hit]:
    """``.unwrap()`` outside test and script code."""
    if not _scripts(ctx.path):
        yield from _find(ctx, _UNWRAP, skip_tests=True, label="unwrap")


@rule(
    id="rust/panic",
    severity="warning",
    title="panic!() outside tests",
    languages={"rust"},
    classes={"source"},
    rationale=(
        '`panic!` aborts the thread (or the process with panic = "abort"); library code '
        "returns `Result` instead. Tests, `#[cfg(test)]` code, `build.rs`, `examples/` "
        "and `benches/` are not reported."
    ),
    hint="Return an error, or document why the state is impossible.",
    tags={"rust", "robustness"},
)
def panic(ctx: FileContext) -> Iterator[Hit]:
    """``panic!(...)`` outside test and script code."""
    if not _scripts(ctx.path):
        yield from _find(ctx, _PANIC, skip_tests=True, label="panic")


@rule(
    id="rust/transmute",
    severity="warning",
    title="mem::transmute",
    languages={"rust"},
    rationale=(
        "`transmute` reinterprets bits as another type with no checks; a size, alignment "
        "or validity mistake is undefined behaviour. Safe conversions (`from_ne_bytes`, "
        "`as`, `bytemuck`) cover most uses."
    ),
    hint="Use a safe conversion, or document the layout guarantee being relied on.",
    tags={"rust", "security", "memory-safety"},
)
def transmute(ctx: FileContext) -> Iterator[Hit]:
    """``transmute(...)``, ``transmute::<..>`` and ``transmute_copy``."""
    yield from _find(ctx, _TRANSMUTE, skip_tests=False, label="transmute")


@rule(
    id="rust/allow-attribute",
    severity="note",
    title="Lint silenced with #[allow(...)]",
    languages={"rust"},
    rationale=(
        "`#[allow(...)]` and `#![allow(...)]` turn off compiler or clippy lints for an "
        "item or a whole module; worth a look to see that the lint is wrong here, not "
        "inconvenient. An allow of naming lints only (non_snake_case, non_camel_case_types, "
        "non_upper_case_globals) is not reported: FFI bindings use it to keep C's names, and "
        "it was 90% of the hits in the Cargo registry."
    ),
    hint="Fix the lint, or use #[expect(...)] with a reason so it is revisited.",
    tags={"rust", "hygiene"},
)
def allow_attribute(ctx: FileContext) -> Iterator[Hit]:
    """``#[allow(`` and ``#![allow(``, unless the list names only naming lints."""
    lines = ctx.lines
    for hit in _find(ctx, _ALLOW, skip_tests=False, label="allow"):
        line = lines[hit.line - 1] if hit.line is not None else ""
        rest = line[(hit.column or 1) - 1 :]
        start, close = rest.find("("), rest.find(")")
        if 0 <= start < close:
            names = [n.strip() for n in rest[start + 1 : close].split(",") if n.strip()]
            if names and all(n in _NAMING_LINTS for n in names):
                continue
        yield hit
