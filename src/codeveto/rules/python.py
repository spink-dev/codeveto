"""Python pack (SPEC 6.1, 6.5): language bug patterns."""

from __future__ import annotations

import ast
import sys
import warnings
from collections.abc import Iterator

from codeveto.rules.base import FileContext, Hit, PartialCoverage, rule

NEWEST_PYTHON = (3, 15)
"""Newest Python CodeVeto supports (SPEC 6.5); a parse failure there is not newer syntax.

A test keeps it at or above the newest ``Programming Language :: Python :: 3.x``
classifier in ``pyproject.toml``.
"""

_PARSE_ERRORS = (SyntaxError, ValueError, RecursionError, MemoryError)


def _compile_error(
    text: str, tree: ast.Module | None, parse_error: BaseException | None, filename: str
) -> BaseException | None:
    """Why ``text`` is not valid Python on this interpreter, or ``None``.

    ``ast.parse`` (the context's cached ``tree`` or ``parse_error``) and then
    ``compile(..., dont_inherit=True)`` as legacy did: the compiler pass
    catches what the parser accepts but Python rejects (``return`` outside a
    function, ``nonlocal`` at module level). Text with surrogate escapes
    (non-UTF-8 bytes) is parsed again as bytes, so a coding cookie decides its
    encoding as Python would. Compiling an AST never runs it.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            try:
                text.encode("utf-8")
            except UnicodeEncodeError:
                tree = ast.parse(text.encode("utf-8", "surrogateescape"), filename=filename)
            else:
                if tree is None:
                    return parse_error
            compile(tree, filename, "exec", dont_inherit=True, optimize=0)
        except _PARSE_ERRORS as exc:
            return exc
    return None


def _nearest(target: int, candidates: frozenset[int]) -> int | None:
    if not candidates:
        return None
    return min(candidates, key=lambda n: (abs(n - target), n))


@rule(
    id="python/syntax-error",
    severity="error",
    title="Python file no longer parses",
    languages={"python"},
    scope="file",
    rationale=(
        "The change leaves a Python file that the interpreter rejects, so importing or "
        "running it fails."
    ),
    hint="Fix the syntax near the reported line; run the file through python -m py_compile.",
    tags={"python", "correctness"},
)
def syntax_error(ctx: FileContext) -> Iterator[Hit]:
    """New side fails to parse on the newest supported Python (SPEC 5.2, 6.5).

    Reported at the changed line or deletion point nearest the error. Only
    the newest supported Python (or a newer one) can tell newer syntax from a
    real error, so on an older interpreter a failure only makes coverage
    partial; an old side that already failed to parse is existing breakage
    (partial too).
    """
    new = ctx.new_text
    if new is None:
        return
    error = _compile_error(new, ctx.python_ast, ctx.python_ast_error, ctx.path)
    if error is None:
        return
    if sys.version_info[:2] < NEWEST_PYTHON:
        major, minor = NEWEST_PYTHON
        raise PartialCoverage(f"run on Python {major}.{minor} to parse this file")
    old = ctx.old_text
    if old is not None:
        old_name = ctx.old_path or ctx.path
        if _compile_error(old, ctx.old_python_ast, ctx.old_python_ast_error, old_name) is not None:
            raise PartialCoverage("the old side already fails to parse")
    reported = getattr(error, "lineno", None)
    target = reported if isinstance(reported, int) and reported > 0 else 1
    line = _nearest(target, ctx.added_lines | ctx.deletion_points)
    if line is None:
        raise PartialCoverage("the parse error has no changed line to report at")
    kind = type(error).__name__
    yield Hit(line, message=f"Python no longer parses ({kind} near line {target})", evidence=kind)
