"""Python pack (SPEC 6.1, 6.5): language bug patterns."""

from __future__ import annotations

import ast
import builtins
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


# --- AST helpers -------------------------------------------------------------------
#
# Every rule below works on ``ctx.python_ast`` (and ``old_python_ast`` where it
# compares sides). When the AST is unavailable the rule yields nothing:
# ``python/syntax-error`` covers a file that does not parse. Hits span the
# reported node, so the engine anchors them at the node's first changed line.

_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
_TRY = (ast.Try, ast.TryStar)
_EVIDENCE_CHARS = 160


def _lone_cr_map(text: str) -> list[int] | None:
    """AST line -> Git line when a lone CR (a line end to Python, not to Git) occurs."""
    if "\r" not in text or "\r" not in text.replace("\r\n", ""):
        return None
    mapping = [1, 1]  # index 0 unused; AST line 1 is Git line 1
    git = 1
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            git += 1
            mapping.append(git)
        elif ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 1
                git += 1
            mapping.append(git)
        i += 1
    return mapping


class _Source:
    """The parsed new side of a context with line, column and parent lookups."""

    def __init__(self, ctx: FileContext, tree: ast.Module) -> None:
        self.ctx = ctx
        self.tree = tree
        self.lines = ctx.lines
        self._parents: dict[int, ast.AST] | None = None
        self._map = _lone_cr_map(ctx.new_text or "")

    def parent(self, node: ast.AST) -> ast.AST | None:
        if self._parents is None:
            parents: dict[int, ast.AST] = {}
            for current in ast.walk(self.tree):
                for child in ast.iter_child_nodes(current):
                    parents[id(child)] = current
            self._parents = parents
        return self._parents.get(id(node))

    def line(self, ast_line: int) -> int:
        """Git line of AST line ``ast_line`` (they differ only after a lone CR)."""
        if self._map is not None:
            ast_line = self._map[min(ast_line, len(self._map) - 1)]
        return max(1, min(ast_line, max(len(self.lines), 1)))

    def column(self, ast_line: int, col_offset: int) -> int | None:
        """1-based character column of a UTF-8 byte offset on an AST line."""
        if self._map is not None or not 1 <= ast_line <= len(self.lines):
            return None
        text = self.lines[ast_line - 1]
        extra = 0
        if ast_line == 1 and text.startswith("\ufeff"):
            text, extra = text[1:], 1  # the parser never saw the byte order mark
        prefix = text.encode("utf-8", "surrogateescape")[:col_offset]
        return len(prefix.decode("utf-8", "replace")) + 1 + extra

    def hit(
        self,
        node: ast.AST,
        *,
        message: str,
        evidence: str | None = None,
        end: int | None = None,
    ) -> Hit:
        """A hit spanning ``node`` (or its first line through AST line ``end``)."""
        first: int = node.lineno  # type: ignore[attr-defined]
        last: int = end if end is not None else getattr(node, "end_lineno", None) or first
        start = self.line(first)
        stop = max(start, self.line(last))
        return Hit(
            start,
            end_line=stop if stop > start else None,
            column=self.column(first, node.col_offset),  # type: ignore[attr-defined]
            message=message,
            evidence=evidence,
        )


def _source(ctx: FileContext) -> _Source | None:
    tree = ctx.python_ast
    if tree is None:
        return None
    return _Source(ctx, tree)


def _short(node: ast.AST, limit: int = _EVIDENCE_CHARS) -> str:
    """Whitespace-collapsed ``ast.unparse(node)``, at most ``limit`` characters."""
    try:
        text = ast.unparse(node)
    except (RecursionError, ValueError, AttributeError, TypeError):
        return type(node).__name__
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _scoped(roots: list[ast.AST] | list[ast.stmt]) -> Iterator[ast.AST]:
    """Nodes under ``roots`` in the same scope: nested defs, lambdas and classes are
    yielded but not entered."""
    stack: list[ast.AST] = list(reversed(roots))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, _SCOPES):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _blocks(tree: ast.AST) -> Iterator[list[ast.stmt]]:
    """Every statement list in ``tree`` (bodies, else, finally, handlers, cases)."""
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            value = getattr(node, field, None)
            if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                yield value


def _final_name(func: ast.expr) -> str | None:
    """``f`` for ``f(...)``, ``attr`` for ``x.attr(...)``."""
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _dotted(node: ast.AST) -> str | None:
    """``a.b.c`` for a chain of attributes on a name, else ``None``."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def _header_end(node: ast.AST) -> int:
    """Last AST line of a compound statement's header (``def ...:``, ``except ...:``)."""
    start: int = node.lineno  # type: ignore[attr-defined]
    body = getattr(node, "body", None)
    if isinstance(body, list) and body:
        return max(start, body[0].lineno - 1)
    return start


def _bound_names(tree: ast.AST) -> set[str]:
    """Names the module binds itself (defs, classes, imports, assignment targets)."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (*_FUNCS, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
    return names


def _path_parts(path: str) -> list[str]:
    return [p for p in path.split("/") if p]


def _decorator_names(node: ast.AST) -> set[str]:
    """Final names of a def's decorators (``overload``, ``setter``, ``property``)."""
    names: set[str] = set()
    for deco in getattr(node, "decorator_list", ()):
        target = deco.func if isinstance(deco, ast.Call) else deco
        name = _final_name(target)
        if name is not None:
            names.add(name)
    return names


def _numeric_literal(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.USub, ast.UAdd))
        and isinstance(node.operand, ast.Constant)
        and type(node.operand.value) in (int, float, complex)
    )


# --- Errors: code that cannot do what it says ------------------------------------


_LITERAL_DISPLAYS = (
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.JoinedStr,
)


_FRESH_DISPLAYS = (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.SetComp, ast.DictComp)


def _is_literal(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        value = node.value
        return value is not None and value is not Ellipsis and not isinstance(value, bool)
    return _numeric_literal(node) or isinstance(node, _LITERAL_DISPLAYS)


@rule(
    id="python/is-literal",
    severity="error",
    title="Identity comparison with a literal",
    languages={"python"},
    rationale=(
        "'is' compares object identity. Whether two equal strings or numbers are the same "
        "object is an interpreter detail, and a list, dict or f-string literal is a new "
        "object every time, so the comparison is unreliable or always false."
    ),
    hint="Compare values with == or != (keep 'is' for None, True, False and sentinels).",
    tags={"python", "correctness"},
)
def is_literal(ctx: FileContext) -> Iterator[Hit]:
    """``x is "a"``, ``x is not 0``, ``x is []`` (CPython's own SyntaxWarning).

    None, True, False and ``...`` are singletons and stay silent, and so does a
    comparison of two list, dict or set displays (``[] is not []``), which only
    tests that each display builds a new object.
    """
    src = _source(ctx)
    if src is None:
        return
    for node in ast.walk(src.tree):
        if not isinstance(node, ast.Compare):
            continue
        operands = [node.left, *node.comparators]
        for i, op in enumerate(node.ops):
            left, right = operands[i], operands[i + 1]
            if isinstance(left, _FRESH_DISPLAYS) and isinstance(right, _FRESH_DISPLAYS):
                continue  # ``[] is not []``: a deliberate check that displays are new objects
            if isinstance(op, (ast.Is, ast.IsNot)) and (_is_literal(left) or _is_literal(right)):
                yield src.hit(
                    node,
                    message="'is' compares identity with a literal; use == or !=",
                    evidence=_short(node),
                )
                break


@rule(
    id="python/assert-tuple",
    severity="error",
    title="Assertion on a tuple is always true",
    languages={"python"},
    rationale=(
        "assert (cond, 'message') tests a non-empty tuple, which is always true, so the "
        "assertion can never fail."
    ),
    hint="Drop the parentheses: assert cond, 'message'.",
    tags={"python", "correctness"},
)
def assert_tuple(ctx: FileContext) -> Iterator[Hit]:
    src = _source(ctx)
    if src is None:
        return
    for node in ast.walk(src.tree):
        if isinstance(node, ast.Assert) and isinstance(node.test, ast.Tuple) and node.test.elts:
            yield src.hit(
                node, message="assert on a non-empty tuple never fails", evidence=_short(node)
            )


def _key_value(node: ast.expr | None) -> tuple[object, ...] | None:
    """Identity of a literal dict key under Python's equality (1 == 1.0 == True)."""
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        value = node.value
    elif _numeric_literal(node):
        operand = node.operand.value  # type: ignore[attr-defined]
        value = -operand if isinstance(node.op, ast.USub) else +operand  # type: ignore[attr-defined]
    else:
        return None
    if isinstance(value, (bool, int, float, complex)):
        return ("number", value)
    if isinstance(value, str):
        return ("str", value)
    if isinstance(value, bytes):
        return ("bytes", value)
    if value is None:
        return ("none",)
    if value is Ellipsis:
        return ("ellipsis",)
    return None


@rule(
    id="python/duplicate-dict-key",
    severity="error",
    title="Dictionary literal repeats a key",
    languages={"python"},
    rationale=(
        "A dict literal keeps only the last value of a repeated key, so the earlier entry "
        "is silently lost. Python treats 1, 1.0 and True as the same key."
    ),
    hint="Remove or rename one of the entries.",
    tags={"python", "correctness"},
)
def duplicate_dict_key(ctx: FileContext) -> Iterator[Hit]:
    """Literal keys only (strings, bytes, numbers, None, ``...``); computed keys, names
    and tuples are ignored. Reported at the repeated key."""
    src = _source(ctx)
    if src is None:
        return
    for node in ast.walk(src.tree):
        if not isinstance(node, ast.Dict):
            continue
        seen: dict[tuple[object, ...], ast.expr] = {}
        for key in node.keys:
            value = _key_value(key)
            if value is None or key is None:
                continue
            first = seen.get(value)
            if first is None:
                seen[value] = key
                continue
            yield src.hit(
                key,
                message=f"dict key repeated; the entry on line {src.line(first.lineno)} is lost",
                evidence=f"duplicate key {_short(key, 80)}",
            )


@rule(
    id="python/return-in-finally",
    severity="error",
    title="return, break or continue in finally",
    languages={"python"},
    rationale=(
        "Leaving a finally block with return, break or continue discards the exception "
        "that is propagating, so errors vanish silently (PEP 765 makes this a warning)."
    ),
    hint="Move the return after the try statement, or re-raise explicitly.",
    tags={"python", "correctness"},
)
def return_in_finally(ctx: FileContext) -> Iterator[Hit]:
    """``return`` anywhere in a ``finally`` of the same function, and ``break`` or
    ``continue`` that leave it (not those of a loop inside the ``finally``).

    The catalogue names ``return``; ``break`` and ``continue`` swallow the
    exception the same way (PEP 765), so they are reported too.
    """
    src = _source(ctx)
    if src is None:
        return
    for node in ast.walk(src.tree):
        if not isinstance(node, _TRY) or not node.finalbody:
            continue
        stack: list[tuple[ast.AST, bool]] = [(s, False) for s in reversed(node.finalbody)]
        while stack:
            current, in_loop = stack.pop()
            if isinstance(current, _SCOPES):
                continue
            if isinstance(current, ast.Return) or (
                isinstance(current, (ast.Break, ast.Continue)) and not in_loop
            ):
                word = type(current).__name__.lower()
                yield src.hit(
                    current,
                    message=f"'{word}' in finally discards any exception in flight",
                    evidence=f"{word} in finally",
                )
                continue
            if isinstance(current, _LOOPS):
                children = [(c, True) for c in current.body]
                children += [(c, in_loop) for c in current.orelse]
                stack.extend(reversed(children))
                continue
            stack.extend((c, in_loop) for c in reversed(list(ast.iter_child_nodes(current))))


_DEBUG_MODULES = frozenset(
    {"pdb", "ipdb", "pudb", "bpdb", "remote_pdb", "web_pdb", "rpdb", "wdb", "pdbr"}
)
_DEBUG_FUNCS = frozenset({"set_trace", "sset_trace"})
# Other modules' calls that stop for a debugger or open a REPL (module root -> functions).
_DEBUG_ATTRS = {
    "IPython": frozenset({"embed"}),
    "code": frozenset({"interact"}),
    "debugpy": frozenset({"listen", "wait_for_client", "breakpoint"}),
    "pydevd_pycharm": frozenset({"settrace"}),
    "pydevd": frozenset({"settrace"}),
    "sys": frozenset({"breakpointhook"}),
}
_DEBUGGER_CLASSES = frozenset({"Pdb", "Pdb_", "Debugger"})


def _always_true(test: ast.expr) -> bool:
    """``x or True``: a condition that holds whatever it names."""
    return any(
        isinstance(n, ast.BoolOp)
        and isinstance(n.op, ast.Or)
        and any(isinstance(v, ast.Constant) and bool(v.value) for v in n.values)
        for n in ast.walk(test)
    )


def _mentions_debug(test: ast.expr) -> bool:
    if _always_true(test):
        return False
    for node in ast.walk(test):
        text = None
        if isinstance(node, ast.Name):
            text = node.id
        elif isinstance(node, ast.Attribute):
            text = node.attr
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
        if text is not None and ("debug" in text.lower() or "pdb" in text.lower()):
            return True
    return False


def _bound_in_function(src: _Source, node: ast.AST, name: str) -> bool:
    """Does the function around ``node`` bind ``name`` itself, other than by an import?

    ``pdb = Pdb(...)`` or a parameter named ``pdb`` makes ``pdb.set_trace()`` a
    method call on a debugger object (the debugger's own implementation), even
    when another function of the module imports the ``pdb`` module.
    """
    scope = src.parent(node)
    while scope is not None and not isinstance(scope, (*_FUNCS, ast.Lambda)):
        scope = src.parent(scope)
    if scope is None:
        return False  # module level: the module-wide check covers it
    bound = imported = False
    for n in ast.walk(scope):
        if (isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store)) or (
            isinstance(n, ast.arg) and n.arg == name
        ):
            bound = True
        elif isinstance(n, (ast.Import, ast.ImportFrom)) and any(
            (a.asname or a.name.split(".")[0]) == name for a in n.names
        ):
            imported = True
    return bound and not imported


def _debugger_class(func: ast.expr, modules: set[str], classes: set[str]) -> bool:
    """``pdb.Pdb`` or a ``Pdb`` imported from a debugger module."""
    if isinstance(func, ast.Name):
        return func.id in classes
    return (
        isinstance(func, ast.Attribute)
        and func.attr in _DEBUGGER_CLASSES
        and isinstance(func.value, ast.Name)
        and func.value.id in modules
    )


def _debug_guarded(src: _Source, node: ast.AST) -> bool:
    """Is ``node`` inside the body of an ``if``/``while`` whose condition names debugging?"""
    current: ast.AST | None = node
    while current is not None:
        parent = src.parent(current)
        if (
            isinstance(parent, (ast.If, ast.IfExp, ast.While))
            and current is not parent.test
            and _mentions_debug(parent.test)
        ):
            return True
        current = parent
    return False


@rule(
    id="python/debugger",
    severity="error",
    title="Debugger breakpoint left in source",
    languages={"python"},
    classes={"source", "agent-config"},
    rationale=(
        "breakpoint() and pdb.set_trace() stop the program and wait for a debugger "
        "session; in a server, worker or CI job that hangs it. IPython.embed(), "
        "code.interact(), debugpy.listen()/wait_for_client(), pydevd settrace() and "
        "sys.breakpointhook() do the same (debugpy.listen also opens a debug port). A "
        "breakpoint inside `if settings.DEBUG:` is developer tooling and not reported, "
        "unless the condition is forced true (`or True`)."
    ),
    hint="Remove the breakpoint before merging.",
    tags={"python", "debug"},
)
def debugger(ctx: FileContext) -> Iterator[Hit]:
    """``breakpoint()`` and ``set_trace()`` of pdb, ipdb, pudb, remote_pdb and friends
    (also via ``from pdb import set_trace``, an import alias or ``__import__("pdb")``)
    in non-test source.

    Silent when the module binds ``breakpoint`` itself, when the function binds
    ``pdb`` to a debugger object (``pdb = Pdb()``, a parameter), for ``pdb.post_mortem`` and
    ``pdb.run`` (deliberate tooling such as a ``--pdb`` flag), and inside an ``if``
    whose condition names debugging (``if __debug__``, ``if settings.DEBUG``,
    ``if os.environ.get("PDB")``): a guarded breakpoint is developer tooling.
    """
    src = _source(ctx)
    if src is None:
        return
    stored = {
        n.id
        for n in ast.walk(src.tree)
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)
    }
    modules = set(_DEBUG_MODULES - stored)  # ``pdb = Pdb()`` is a debugger object, not a call site
    funcs: set[str] = set()
    others: dict[str, frozenset[str]] = {}  # local name of IPython, code, debugpy... -> calls
    classes: set[str] = set()
    for node in ast.walk(src.tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if alias.name in _DEBUG_MODULES:
                    modules.add(alias.asname or alias.name)
                elif root in _DEBUG_ATTRS and (alias.asname or "." not in alias.name):
                    others[alias.asname or root] = _DEBUG_ATTRS[root]
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in _DEBUG_MODULES or root == "IPython":
                for alias in node.names:
                    if alias.name in _DEBUG_FUNCS:
                        funcs.add(alias.asname or alias.name)
            for alias in node.names:
                if alias.name in _DEBUG_ATTRS.get(root, ()):
                    funcs.add(alias.asname or alias.name)
                elif root in _DEBUG_MODULES and alias.name in _DEBUGGER_CLASSES:
                    classes.add(alias.asname or alias.name)
    others = {k: v for k, v in others.items() if k not in stored}
    funcs -= stored
    own = _bound_names(src.tree)
    for node in ast.walk(src.tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        found = False
        if isinstance(func, ast.Name):
            found = (func.id == "breakpoint" and "breakpoint" not in own) or func.id in funcs
        elif (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.attr in others.get(func.value.id, ())
        ):
            found = not _bound_in_function(src, node, func.value.id)
        elif isinstance(func, ast.Attribute) and func.attr in _DEBUG_FUNCS:
            base = func.value
            if isinstance(base, ast.Name):
                found = base.id in modules and not _bound_in_function(src, node, base.id)
            elif isinstance(base, ast.Call) and _debugger_class(base.func, modules, classes):
                found = True  # pdb.Pdb().set_trace()
            else:
                found = (
                    isinstance(base, ast.Call)
                    and isinstance(base.func, ast.Name)
                    and base.func.id == "__import__"
                    and bool(base.args)
                    and isinstance(base.args[0], ast.Constant)
                    and base.args[0].value in _DEBUG_MODULES
                )
        if found and not _debug_guarded(src, node):
            yield src.hit(
                node, message="debugger breakpoint stops the program", evidence=_short(func, 60)
            )


_BUILTIN_EXCEPTIONS = frozenset(
    name
    for name, value in vars(builtins).items()
    if isinstance(value, type) and issubclass(value, BaseException)
)


# Framework exceptions whose names do not end in Error/Exception (Django, Werkzeug/Flask,
# Pyramid/WebOb, Starlette, DRF), reported only when imported by name or through a module.
_FRAMEWORK_EXCEPTIONS = frozenset(
    {
        "PermissionDenied",
        "Http404",
        "SuspiciousOperation",
        "DisallowedHost",
        "ObjectDoesNotExist",
        "MultipleObjectsReturned",
        "ImproperlyConfigured",
        "BadRequest",
        "Unauthorized",
        "Forbidden",
        "NotFound",
        "MethodNotAllowed",
        "NotAcceptable",
        "Conflict",
        "Gone",
        "TooManyRequests",
        "UnprocessableEntity",
        "ServiceUnavailable",
        "HTTPNotFound",
        "HTTPForbidden",
        "HTTPBadRequest",
        "HTTPUnauthorized",
        "HTTPConflict",
        "NotAuthenticated",
        "AuthenticationFailed",
        "Throttled",
    }
)


def _exception_like(name: str) -> bool:
    if name in _FRAMEWORK_EXCEPTIONS:
        return True
    return name[:1].isupper() and name.endswith(("Error", "Exception")) and name != "Error"


def _expects_exception(func: ast.expr) -> bool:
    """A context manager that expects its body to raise or warn: ``pytest.raises``,
    ``self.assertRaises(Regex)``, ``pytest.warns``, ``deprecated_call``, or a test
    helper such as ``self.check_suggestion(...)`` or ``expect_error(...)``."""
    name = _final_name(func) or ""
    lowered = name.lower()
    return (
        "raises" in lowered
        or "warns" in lowered
        or name.startswith(("assert", "expect", "check_"))
        or name == "deprecated_call"
    )


def _expecting_bodies(tree: ast.AST) -> set[int]:
    """IDs of statements inside a ``with`` whose context manager expects an exception."""
    inside: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.With, ast.AsyncWith)):
            continue
        if not any(
            isinstance(item.context_expr, ast.Call) and _expects_exception(item.context_expr.func)
            for item in node.items
        ):
            continue
        for statement in node.body:
            inside.update(id(n) for n in ast.walk(statement))
    return inside


@rule(
    id="python/missing-raise",
    severity="error",
    title="Exception created but not raised",
    languages={"python"},
    rationale=(
        "A statement that only constructs an exception (ValueError('bad input')) does "
        "nothing: the 'raise' is missing, so the error case falls through. Builtin "
        "exceptions, imported or local classes named *Error/*Exception and well-known "
        "framework exceptions (Django PermissionDenied and Http404, Werkzeug Forbidden "
        "and NotFound, ...) are recognised, also through a module alias."
    ),
    hint="Add 'raise' in front of the exception.",
    tags={"python", "correctness"},
)
def missing_raise(ctx: FileContext) -> Iterator[Hit]:
    """An expression statement that only calls an exception class: a builtin one
    (``ValueError(...)``), or a CamelCase name ending in ``Error``/``Exception`` that
    the module defines as a class or imports by name, or reaches through an imported
    module (``errors.ValidationError(...)``).

    Silent for methods (``self.LogError(...)`` in CamelCase-method code bases), for
    a name the module defines as a function, for a bare ``Error(...)``, which
    result-type libraries use as a constructor, and inside a ``with`` block that
    expects an exception or warning (``pytest.raises``, ``self.assertRaises``,
    ``self.assertRaisesRegex``, ``pytest.warns``): there the constructor call is
    the code under test.
    """
    src = _source(ctx)
    if src is None:
        return
    expecting = _expecting_bodies(src.tree)
    functions: set[str] = set()
    known: set[str] = set()
    modules: set[str] = set()
    for node in ast.walk(src.tree):
        if isinstance(node, _FUNCS):
            functions.add(node.name)
        elif isinstance(node, ast.ClassDef):
            known.add(node.name)
        elif isinstance(node, ast.ImportFrom):
            known.update(a.asname or a.name for a in node.names)
            if node.module is None:
                modules.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Import):
            modules.update(a.asname or a.name.split(".")[0] for a in node.names)
    for node in ast.walk(src.tree):
        if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
            continue
        if id(node) in expecting:
            continue
        func = node.value.func
        name = _final_name(func)
        if name is None or name in functions:
            continue
        if isinstance(func, ast.Name):
            found = name in _BUILTIN_EXCEPTIONS or (name in known and _exception_like(name))
        else:
            root = _dotted(func)
            found = (
                root is not None
                and root.split(".")[0] in modules | known
                and (_exception_like(name) or name in _BUILTIN_EXCEPTIONS)
            )
        if found:
            yield src.hit(
                node,
                message=f"{name}(...) is created but never raised",
                evidence=f"bare {_short(node.value.func, 80)}()",
            )


# --- Warnings: likely bugs -------------------------------------------------------

_MUTABLE_CALLS = frozenset(
    {"list", "dict", "set", "bytearray", "defaultdict", "OrderedDict", "deque", "Counter"}
)


def _mutable(node: ast.expr) -> bool:
    if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
        return True
    if isinstance(node, ast.Call):
        return _final_name(node.func) in _MUTABLE_CALLS
    return False


@rule(
    id="python/mutable-default",
    severity="warning",
    title="Mutable default argument",
    languages={"python"},
    rationale=(
        "A default value is created once, when the function is defined, so a list, dict "
        "or set default is shared by every call and keeps what earlier calls put in it."
    ),
    hint="Default to None and create the container inside the function.",
    tags={"python", "correctness"},
)
def mutable_default(ctx: FileContext) -> Iterator[Hit]:
    src = _source(ctx)
    if src is None:
        return
    for node in ast.walk(src.tree):
        if not isinstance(node, (*_FUNCS, ast.Lambda)):
            continue
        args = node.args
        positional = [*args.posonlyargs, *args.args]
        pairs = list(
            zip(positional[len(positional) - len(args.defaults) :], args.defaults, strict=True)
        )
        pairs += [
            (a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True) if d is not None
        ]
        for arg, default in pairs:
            if _mutable(default):
                yield src.hit(
                    default,
                    message=f"default of '{arg.arg}' is one mutable object shared by every call",
                    evidence=f"{arg.arg}={_short(default, 80)}",
                )


def _reraises(handler: ast.ExceptHandler) -> bool:
    return any(isinstance(n, ast.Raise) and n.exc is None for n in _scoped(handler.body))


@rule(
    id="python/bare-except",
    severity="warning",
    title="Bare except catches everything",
    languages={"python"},
    rationale=(
        "'except:' also catches KeyboardInterrupt, SystemExit and GeneratorExit, so Ctrl-C "
        "and shutdown are swallowed along with real errors."
    ),
    hint="Catch Exception (or the specific errors you expect) instead.",
    tags={"python", "error-handling"},
)
def bare_except(ctx: FileContext) -> Iterator[Hit]:
    """``except:`` whose handler does not re-raise with a bare ``raise`` (cleanup then
    re-raise is the one sound use)."""
    src = _source(ctx)
    if src is None:
        return
    for node in ast.walk(src.tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None and not _reraises(node):
            yield src.hit(
                node, message="bare 'except:' also catches Ctrl-C and SystemExit", end=node.lineno
            )


_BROAD = frozenset({"Exception", "BaseException"})


def _broad(handler: ast.ExceptHandler) -> bool:
    kind = handler.type
    if kind is None:
        return True
    names = kind.elts if isinstance(kind, ast.Tuple) else [kind]
    return any(_final_name(n) in _BROAD for n in names)


def _does_nothing(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Pass, ast.Continue)):
        return True
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)


@rule(
    id="python/swallowed-exception",
    severity="warning",
    title="Broad exception silently swallowed",
    languages={"python"},
    rationale=(
        "Catching every exception and doing nothing hides bugs: the failure leaves no "
        "trace and the program continues in an unknown state."
    ),
    hint="Catch the specific exception you expect, or at least log it.",
    tags={"python", "error-handling"},
)
def swallowed_exception(ctx: FileContext) -> Iterator[Hit]:
    """A bare ``except:``, ``except Exception`` or ``except BaseException`` (alone or in
    a tuple) whose body is only ``pass``, ``...``, a string or ``continue``.

    Narrower than "any handler that does nothing": ``except KeyError: pass`` or
    ``except ImportError: pass`` names what is expected and is deliberate.
    """
    src = _source(ctx)
    if src is None:
        return
    for node in ast.walk(src.tree):
        if (
            isinstance(node, ast.ExceptHandler)
            and _broad(node)
            and all(_does_nothing(s) for s in node.body)
        ):
            caught = "except:" if node.type is None else f"except {_short(node.type, 60)}:"
            yield src.hit(
                node,
                message="exception caught and ignored without a trace",
                evidence=f"{caught} {type(node.body[0]).__name__.lower()}",
            )


_TERMINATORS = (ast.Return, ast.Raise, ast.Continue, ast.Break)


def _harmless_dead(stmt: ast.stmt) -> bool:
    """``pass``, ``...`` or a bare ``yield`` after ``return``/``raise`` (the idiom that
    turns a function into an empty generator)."""
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr):
        return isinstance(stmt.value, (ast.Constant, ast.Yield, ast.YieldFrom))
    return False


@rule(
    id="python/unreachable-code",
    severity="warning",
    title="Code after return, raise, break or continue",
    languages={"python"},
    rationale=(
        "Statements after return, raise, break or continue in the same block never run; "
        "usually a misplaced line or a leftover early return."
    ),
    hint="Remove the dead code or move the return.",
    tags={"python", "correctness"},
)
def unreachable_code(ctx: FileContext) -> Iterator[Hit]:
    """Spans from the terminating statement to the end of the dead code, so adding
    either reports. Dead ``pass``/``...``/``yield`` alone is the empty-generator idiom
    and stays silent."""
    src = _source(ctx)
    if src is None:
        return
    for block in _blocks(src.tree):
        for i, stmt in enumerate(block[:-1]):
            if not isinstance(stmt, _TERMINATORS):
                continue
            dead = block[i + 1 :]
            if all(_harmless_dead(s) for s in dead):
                break
            word = type(stmt).__name__.lower()
            first = _short(dead[0], 80).split("\n")[0]
            yield src.hit(
                stmt,
                message=f"code after '{word}' never runs (line {src.line(dead[0].lineno)})",
                evidence=f"{word} then {first}",
                end=dead[-1].end_lineno or dead[-1].lineno,
            )
            break


@rule(
    id="python/redefined-function",
    severity="warning",
    title="Function redefined before use",
    languages={"python"},
    rationale=(
        "A second def with the same name in the same block replaces the first before "
        "anything used it, so one of them is dead code, often a copy-paste slip that "
        "hides a test or a method."
    ),
    hint="Rename one of the functions or remove the stale one.",
    tags={"python", "correctness"},
)
def redefined_function(ctx: FileContext) -> Iterator[Hit]:
    """Same name defined twice in one statement list with no use of the name in
    between.

    Silent for ``@overload`` stubs, for a later def whose decorator names the
    function (``@x.setter``, ``@handler.register``), for ``_`` and for conditional
    definitions (``if``/``else`` and ``try``/``except`` are separate blocks).
    """
    src = _source(ctx)
    if src is None:
        return
    for block in _blocks(src.tree):
        seen: dict[str, ast.stmt] = {}
        for stmt in block:
            if isinstance(stmt, _FUNCS):
                name = stmt.name
                deco_uses = {
                    n.id
                    for d in stmt.decorator_list
                    for n in ast.walk(d)
                    if isinstance(n, ast.Name)
                }
                earlier = seen.get(name)
                if (
                    earlier is not None
                    and name != "_"
                    and name not in deco_uses
                    and "overload" not in _decorator_names(stmt)
                    and "overload" not in _decorator_names(earlier)
                ):
                    yield src.hit(
                        stmt,
                        message=(
                            f"'{name}' redefined; the definition on line "
                            f"{src.line(earlier.lineno)} is never used"
                        ),
                        evidence=f"def {name}",
                        end=_header_end(stmt),
                    )
                for used in deco_uses:
                    seen.pop(used, None)
                for child in stmt.args.defaults + [d for d in stmt.args.kw_defaults if d]:
                    for n in ast.walk(child):
                        if isinstance(n, ast.Name):
                            seen.pop(n.id, None)
                seen[name] = stmt
                continue
            for n in ast.walk(stmt):
                if isinstance(n, ast.Name):
                    seen.pop(n.id, None)
                elif isinstance(n, (*_FUNCS, ast.ClassDef)) and n is not stmt:
                    seen.pop(n.name, None)
            if isinstance(stmt, ast.ClassDef):
                seen.pop(stmt.name, None)


@rule(
    id="python/star-import",
    severity="warning",
    title="Wildcard import",
    languages={"python"},
    rationale=(
        "'from module import *' pulls in names nobody can see at the import site; they "
        "can shadow builtins or local names and change when the module changes."
    ),
    hint="Import the names you use explicitly.",
    tags={"python", "maintainability"},
)
def star_import(ctx: FileContext) -> Iterator[Hit]:
    """Silent for relative star imports in a package's ``__init__.py`` (re-exports)."""
    src = _source(ctx)
    if src is None:
        return
    init = _path_parts(ctx.path)[-1:] == ["__init__.py"]
    for node in ast.walk(src.tree):
        if not isinstance(node, ast.ImportFrom) or not any(a.name == "*" for a in node.names):
            continue
        if init and node.level > 0:
            continue
        module = "." * node.level + (node.module or "")
        yield src.hit(
            node, message=f"wildcard import from {module}", evidence=f"from {module} import *"
        )


_CLIENT_CONSTRUCTORS = {"requests": ("Session", "session"), "httpx": ("Client", "AsyncClient")}
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "request", "head", "options"})


def _timeout_problem(call: ast.Call, *, missing_counts: bool) -> str | None:
    """Why ``call`` has no usable timeout, or ``None`` when it has one or may have one."""
    for kw in call.keywords:
        if kw.arg is None:
            return None  # **kwargs may carry a timeout
        if kw.arg == "timeout":
            if isinstance(kw.value, ast.Constant) and kw.value.value is None:
                return "timeout=None"
            return None
    if len(call.args) >= 8:
        return None  # Session.request takes timeout positionally
    return "no timeout" if missing_counts else None


@rule(
    id="python/requests-without-timeout",
    severity="warning",
    title="HTTP request without a timeout",
    languages={"python"},
    rationale=(
        "requests waits forever by default, so a server that stops answering hangs the "
        "caller (a worker, a web request, a CI job) indefinitely. httpx has a 5-second "
        "default, but timeout=None disables it."
    ),
    hint="Pass timeout=(connect, read) seconds.",
    tags={"python", "reliability"},
)
def requests_without_timeout(ctx: FileContext) -> Iterator[Hit]:
    """requests calls (``requests.get`` and the other verbs, names imported from
    requests, and methods of a ``requests.Session()`` assigned or bound with ``with``)
    without ``timeout=`` or with ``timeout=None``.

    httpx is refined against the catalogue: httpx functions and clients default to a
    5 s timeout, so a missing ``timeout=`` is not a hang. They are reported only when
    ``timeout=None`` turns the default off (on the call, or on a client created with
    ``timeout=None`` whose call sets no timeout). A call with ``**kwargs`` may carry a
    timeout and stays silent. Modules count only when the file imports them.
    """
    src = _source(ctx)
    if src is None:
        return
    lib_alias: dict[str, str] = {}  # local name -> "requests" | "httpx"
    lib_funcs: dict[str, str] = {}  # from requests import get -> {"get": "requests"}
    lib_classes: dict[str, str] = {}  # Session / Client -> library
    for node in ast.walk(src.tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in ("requests", "httpx"):
                    lib_alias[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module in ("requests", "httpx"):
            for alias in node.names:
                local = alias.asname or alias.name
                if alias.name in _HTTP_METHODS:
                    lib_funcs[local] = node.module
                elif alias.name in ("Session", "session", "Client", "AsyncClient"):
                    lib_classes[local] = node.module
    if not lib_alias and not lib_funcs and not lib_classes:
        return

    def client_kind(value: ast.expr) -> str | None:
        """``requests``, ``httpx`` (default timeout) or ``httpx-none`` for a client call."""
        if not isinstance(value, ast.Call):
            return None
        func = value.func
        lib = None
        if isinstance(func, ast.Name):
            lib = lib_classes.get(func.id)
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            owner = lib_alias.get(func.value.id)
            constructors = _CLIENT_CONSTRUCTORS.get(owner or "", ())
            if func.attr in constructors:
                lib = owner
        if lib != "httpx":
            return lib
        if _timeout_problem(value, missing_counts=False) == "timeout=None":
            return "httpx-none"
        return "httpx"

    clients: dict[str, str] = {}
    for node in ast.walk(src.tree):
        pairs: list[tuple[ast.expr, ast.expr]] = []
        if isinstance(node, ast.Assign):
            pairs = [(t, node.value) for t in node.targets]
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            pairs = [(node.target, node.value)]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            pairs = [(i.optional_vars, i.context_expr) for i in node.items if i.optional_vars]
        for target, value in pairs:
            name = _dotted(target)
            kind = client_kind(value)
            if name is not None and kind is not None:
                clients[name] = kind
    for node in ast.walk(src.tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        lib = None
        if isinstance(func, ast.Name):
            lib = lib_funcs.get(func.id)
        elif isinstance(func, ast.Attribute) and func.attr in _HTTP_METHODS:
            owner = func.value
            if isinstance(owner, ast.Name) and owner.id in lib_alias:
                lib = lib_alias[owner.id]
            else:
                name = _dotted(owner)
                lib = clients.get(name) if name is not None else None
                if lib is None and isinstance(owner, ast.Call):
                    lib = client_kind(owner)
        if lib is None:
            continue
        problem = _timeout_problem(node, missing_counts=lib in ("requests", "httpx-none"))
        if problem is None:
            continue
        yield src.hit(
            node,
            message=f"HTTP call with {problem} can wait forever",
            evidence=f"{_short(func, 60)} {problem}",
        )


# --- signature-break -------------------------------------------------------------

_PUBLIC_DUNDERS = frozenset({"__init__", "__new__", "__call__"})
_ACCESSOR_DECORATORS = frozenset(
    {"property", "cached_property", "setter", "getter", "deleter", "overload"}
)


def _public(name: str) -> bool:
    return not name.startswith("_") or name in _PUBLIC_DUNDERS


def _api(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef | None]:
    """Public module functions and methods of public module classes, by qualified name.

    A name defined more than once on one side maps to ``None`` (ambiguous).
    """
    found: dict[str, ast.FunctionDef | ast.AsyncFunctionDef | None] = {}

    def add(key: str, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        found[key] = None if key in found else node

    for stmt in tree.body:
        if isinstance(stmt, _FUNCS) and not stmt.name.startswith("_"):
            add(stmt.name, stmt)
        elif isinstance(stmt, ast.ClassDef) and not stmt.name.startswith("_"):
            for item in stmt.body:
                if isinstance(item, _FUNCS) and _public(item.name):
                    add(f"{stmt.name}.{item.name}", item)
    return found


def _signature_break(
    old: ast.FunctionDef | ast.AsyncFunctionDef, new: ast.FunctionDef | ast.AsyncFunctionDef
) -> str | None:
    """How ``new`` breaks callers of ``old``, or ``None``."""
    o, n = old.args, new.args
    old_pos = [*o.posonlyargs, *o.args]
    new_pos = [*n.posonlyargs, *n.args]
    old_required = len(old_pos) - len(o.defaults)
    new_required = len(new_pos) - len(n.defaults)
    old_posonly = len(o.posonlyargs)
    new_posonly = len(n.posonlyargs)
    for i, arg in enumerate(old_pos[:old_required]):
        if i >= len(new_pos):
            if n.vararg is None:
                return f"required parameter '{arg.arg}' was removed"
            continue
        other = new_pos[i]
        if i >= old_posonly and n.kwarg is None:
            if other.arg != arg.arg:
                if any(p.arg == arg.arg for p in [*new_pos, *n.kwonlyargs]):
                    return f"required parameter '{arg.arg}' moved"
                return f"required parameter '{arg.arg}' was renamed to '{other.arg}'"
            if i < new_posonly:
                return f"required parameter '{arg.arg}' became positional-only"
    new_kw = {p.arg for p in [*new_pos[new_posonly:], *n.kwonlyargs]}
    for arg, default in zip(o.kwonlyargs, o.kw_defaults, strict=True):
        if default is None and arg.arg not in new_kw and n.kwarg is None:
            return f"required keyword parameter '{arg.arg}' was removed"
    old_kw_required = {a.arg for a, d in zip(o.kwonlyargs, o.kw_defaults, strict=True) if d is None}
    for i in range(old_required, new_required):
        arg = new_pos[i]
        if arg.arg in old_kw_required and i >= new_posonly:
            continue  # every caller already passed it by keyword
        if i < len(old_pos) and old_pos[i].arg == arg.arg:
            return f"parameter '{arg.arg}' is now required"
        return f"new required parameter '{arg.arg}'"
    old_names = {p.arg: p for p in [*old_pos, *o.kwonlyargs]}
    old_pos_required = {a.arg for a in old_pos[:old_required]}
    for arg, default in zip(n.kwonlyargs, n.kw_defaults, strict=True):
        if default is None and (
            arg.arg not in old_names
            or (arg.arg not in old_kw_required and arg.arg not in old_pos_required)
        ):
            return f"new required keyword parameter '{arg.arg}'"
    return None


def _private_module(path: str) -> bool:
    parts = _path_parts(path)
    return any(p.startswith("_") and p not in ("__init__.py", "__main__.py") for p in parts)


@rule(
    id="python/signature-break",
    severity="warning",
    title="Public function signature breaks callers",
    languages={"python"},
    classes={"source", "agent-config"},
    introduced_only=False,
    rationale=(
        "Removing, renaming or reordering a required parameter of a public function, or "
        "adding a new required one, breaks every existing caller, including code outside "
        "this repository."
    ),
    hint="Keep the old parameters (with defaults or a deprecation path) or update every caller.",
    tags={"python", "api"},
)
def signature_break(ctx: FileContext) -> Iterator[Hit]:
    """Old and new AST compared for module functions and methods of module-level
    classes whose names have no leading underscore (``__init__``, ``__new__`` and
    ``__call__`` count as public: they are the class's call signature).

    Ignored: private names, test files, modules under a ``_private`` path segment,
    names defined twice on one side, properties and ``@overload`` stubs, and a
    change between plain, ``staticmethod`` and ``classmethod``. A new ``*args`` or
    ``**kwargs`` absorbs removed and renamed parameters. Removing an optional
    parameter is not reported (the catalogue targets required ones).
    """
    src = _source(ctx)
    old_tree = ctx.old_python_ast
    if src is None or old_tree is None or _private_module(ctx.path):
        return
    old_api = _api(old_tree)
    for key, new in _api(src.tree).items():
        old = old_api.get(key)
        if new is None or old is None:
            continue
        new_decos, old_decos = _decorator_names(new), _decorator_names(old)
        if (new_decos | old_decos) & _ACCESSOR_DECORATORS:
            continue
        binding = {"staticmethod", "classmethod"}
        if new_decos & binding != old_decos & binding:
            continue
        reason = _signature_break(old, new)
        if reason is not None:
            kind = "method" if "." in key else "function"
            yield src.hit(new, message=f"public {kind} '{key}': {reason}", end=_header_end(new))


# --- loop-closure ------------------------------------------------------------------

_DEFERRED_CALLS = frozenset(
    {
        "append",
        "appendleft",
        "add",
        "insert",
        "extend",
        "setdefault",
        "register",
        "connect",
        "submit",
        "Thread",
        "Timer",
        "Process",
        "call_soon",
        "call_soon_threadsafe",
        "call_later",
        "call_at",
        "add_done_callback",
        "after",
        "after_idle",
        "bind",
        "subscribe",
        "add_listener",
        "add_callback",
        "add_handler",
        "on",
        "schedule",
    }
)
_DEFERRED_KEYWORDS = frozenset({"target", "callback", "command", "handler", "on_click"})


def _escapes(src: _Source, node: ast.AST) -> bool:
    """Does the value ``node`` outlive the current iteration (stored, registered, yielded)?"""
    parent = src.parent(node)
    if isinstance(parent, ast.keyword):
        call = src.parent(parent)
        if parent.arg in _DEFERRED_KEYWORDS:
            return True
        return isinstance(call, ast.Call) and _final_name(call.func) in _DEFERRED_CALLS
    if isinstance(parent, ast.Call):
        return node is not parent.func and _final_name(parent.func) in _DEFERRED_CALLS
    if isinstance(parent, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
        return True
    if isinstance(parent, (ast.Yield, ast.YieldFrom)):
        return True
    if isinstance(parent, (ast.Assign, ast.AnnAssign)) and node is parent.value:
        targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
        return any(isinstance(t, (ast.Subscript, ast.Attribute)) for t in targets)
    return False


def _free_reads(func: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> set[str]:
    """Names ``func`` reads but does not bind itself (parameters or local stores)."""
    args = func.args
    params = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
    if args.vararg:
        params.add(args.vararg.arg)
    if args.kwarg:
        params.add(args.kwarg.arg)
    body: list[ast.AST] = [func.body] if isinstance(func, ast.Lambda) else list(func.body)
    loads: set[str] = set()
    stores: set[str] = set()
    for root in body:
        for node in ast.walk(root):
            if isinstance(node, ast.Name):
                (loads if isinstance(node.ctx, ast.Load) else stores).add(node.id)
    return loads - params - stores


def _target_names(target: ast.expr) -> set[str]:
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


@rule(
    id="python/loop-closure",
    severity="warning",
    title="Closure captures a loop variable late",
    languages={"python"},
    rationale=(
        "A lambda or nested def reads the loop variable when it is called, not when it "
        "is created, so every closure made in the loop sees the last value."
    ),
    hint="Bind the value as a default argument (lambda i=i: ...) or use functools.partial.",
    tags={"python", "correctness"},
)
def loop_closure(ctx: FileContext) -> Iterator[Hit]:
    """A lambda or nested def created in a ``for`` body (or a comprehension element)
    that reads the loop variable without binding it as a default, and that outlives
    the iteration: stored in a container, subscript or attribute, passed to a
    registering call (``append``, ``submit``, ``Thread``, ``connect``,
    ``call_later``, ``target=``/``callback=``...), yielded, or decorated.

    A closure used at once (``sorted(..., key=lambda x: x[i])``) is correct and
    stays silent; ``while`` loops have no loop variable and are not checked.
    """
    src = _source(ctx)
    if src is None:
        return
    for loop in ast.walk(src.tree):
        if isinstance(loop, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            names = set().union(*(_target_names(g.target) for g in loop.generators))
            elts = [loop.key, loop.value] if isinstance(loop, ast.DictComp) else [loop.elt]
            for elt in elts:
                items = elt.elts if isinstance(elt, (ast.Tuple, ast.List)) else [elt]
                for item in items:
                    if isinstance(item, ast.Lambda):
                        captured = sorted(_free_reads(item) & names)
                        if captured:
                            yield _closure_hit(src, item, captured[0])
            continue
        if not isinstance(loop, (ast.For, ast.AsyncFor)):
            continue
        names = _target_names(loop.target)
        body = list(_scoped(loop.body))
        for node in body:
            if not isinstance(node, (*_FUNCS, ast.Lambda)):
                continue
            captured = sorted(_free_reads(node) & names)
            if not captured:
                continue
            if isinstance(node, ast.Lambda):
                escaped = _escapes(src, node)
                parent = src.parent(node)
                if not escaped and isinstance(parent, ast.Assign) and node is parent.value:
                    local = {t.id for t in parent.targets if isinstance(t, ast.Name)}
                    escaped = _name_escapes(src, body, local)
            else:
                escaped = bool(node.decorator_list) or _name_escapes(src, body, {node.name})
            if escaped:
                yield _closure_hit(src, node, captured[0])


def _name_escapes(src: _Source, body: list[ast.AST], names: set[str]) -> bool:
    return any(
        isinstance(n, ast.Name)
        and isinstance(n.ctx, ast.Load)
        and n.id in names
        and _escapes(src, n)
        for n in body
    )


def _closure_hit(src: _Source, node: ast.AST, name: str) -> Hit:
    kind = "lambda" if isinstance(node, ast.Lambda) else "nested function"
    end = None if isinstance(node, ast.Lambda) else _header_end(node)
    return src.hit(
        node,
        message=f"{kind} reads loop variable '{name}' late; it sees the last value",
        evidence=f"{kind} reads loop variable {name}",
        end=end,
    )


# --- Notes -------------------------------------------------------------------------


@rule(
    id="python/raise-without-from",
    severity="note",
    title="Exception re-raised without 'from'",
    languages={"python"},
    rationale=(
        "Raising a new exception inside 'except' without 'from' reports the original as "
        "'During handling ... another exception occurred', which reads like a second bug."
    ),
    hint="Write 'raise NewError(...) from exc' (or 'from None' to hide the cause).",
    tags={"python", "error-handling"},
)
def raise_without_from(ctx: FileContext) -> Iterator[Hit]:
    """``raise X(...)`` or ``raise X`` (a CamelCase class) inside an ``except`` body of
    the same function, without ``from``. Re-raising the caught name, a bare ``raise``,
    ``.with_traceback(...)`` and ``SystemExit``/``KeyboardInterrupt`` (an exit, not a
    translated error) stay silent."""
    src = _source(ctx)
    if src is None:
        return
    for handler in ast.walk(src.tree):
        if not isinstance(handler, ast.ExceptHandler):
            continue
        for node in _scoped(handler.body):
            if not isinstance(node, ast.Raise) or node.exc is None or node.cause is not None:
                continue
            exc = node.exc
            target = exc.func if isinstance(exc, ast.Call) else exc
            name = _final_name(target)
            if (
                name is None
                or not name[:1].isupper()
                or name in ("SystemExit", "KeyboardInterrupt")
                or not isinstance(target, (ast.Name, ast.Attribute))
            ):
                continue
            yield src.hit(
                node,
                message="exception raised in 'except' without 'from'",
                evidence=f"raise {_short(target, 80)}",
            )


_QUERY_CALLS = frozenset(
    {"filter", "where", "filter_by", "having", "join", "outerjoin", "case", "and_", "or_", "not_"}
)


@rule(
    id="python/eq-none",
    severity="note",
    title="Comparison to None with == or !=",
    languages={"python"},
    rationale=(
        "== None calls the operand's __eq__, which may be overridden (NumPy, pandas); "
        "'is None' is the exact, idiomatic test."
    ),
    hint="Use 'is None' or 'is not None'.",
    tags={"python", "style"},
)
def eq_none(ctx: FileContext) -> Iterator[Hit]:
    """Silent inside query-builder calls (``filter``, ``where``, ``and_``...), where
    SQLAlchemy and similar libraries need ``== None`` to build ``IS NULL``."""
    src = _source(ctx)
    if src is None:
        return
    for node in ast.walk(src.tree):
        if not isinstance(node, ast.Compare):
            continue
        operands = [node.left, *node.comparators]
        if not any(
            isinstance(op, (ast.Eq, ast.NotEq))
            and any(
                isinstance(x, ast.Constant) and x.value is None
                for x in (operands[i], operands[i + 1])
            )
            for i, op in enumerate(node.ops)
        ):
            continue
        if _in_query_call(src, node):
            continue
        yield src.hit(node, message="compare with None using 'is'", evidence=_short(node))


def _in_query_call(src: _Source, node: ast.AST) -> bool:
    current: ast.AST | None = src.parent(node)
    while current is not None and not isinstance(current, ast.stmt):
        if isinstance(current, ast.Call) and _final_name(current.func) in _QUERY_CALLS:
            return True
        current = src.parent(current)
    return False


@rule(
    id="python/utcnow",
    severity="note",
    title="Naive UTC datetime",
    languages={"python"},
    rationale=(
        "datetime.utcnow() and utcfromtimestamp() return naive datetimes that later code "
        "takes for local time; both are deprecated since Python 3.12."
    ),
    hint="Use datetime.now(timezone.utc) or datetime.fromtimestamp(ts, timezone.utc).",
    tags={"python", "correctness"},
)
def utcnow(ctx: FileContext) -> Iterator[Hit]:
    """On ``datetime``, ``datetime.datetime`` or a name imported as the datetime class
    (``arrow.utcnow()`` and similar aware APIs stay silent)."""
    src = _source(ctx)
    if src is None:
        return
    classes = {"datetime"}
    for node in ast.walk(src.tree):
        if isinstance(node, ast.ImportFrom) and node.module == "datetime":
            for alias in node.names:
                if alias.name == "datetime":
                    classes.add(alias.asname or alias.name)
    for node in ast.walk(src.tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        func = node.func
        if func.attr not in ("utcnow", "utcfromtimestamp"):
            continue
        base = func.value
        if (isinstance(base, ast.Name) and base.id in classes) or (
            isinstance(base, ast.Attribute) and base.attr == "datetime"
        ):
            yield src.hit(
                node,
                message=f"{func.attr}() returns a naive datetime",
                evidence=f"datetime.{func.attr}",
            )


_CLI_IMPORTS = frozenset({"argparse", "click", "typer", "fire", "docopt"})
_CLI_DIRS = frozenset({"scripts", "bin", "cli"})


def _cli_file(path: str, tree: ast.Module, first_line: str) -> bool:
    """A script or command-line module, where printing is the interface."""
    parts = _path_parts(path)
    name = parts[-1] if parts else ""
    if any(p in _CLI_DIRS for p in parts[:-1]):
        return True
    stem = name.removesuffix(".py")
    if name in ("__main__.py", "manage.py", "setup.py", "noxfile.py") or stem == "cli":
        return True
    if stem.startswith("cli_") or stem.endswith("_cli"):
        return True
    if first_line.lstrip("\ufeff").startswith("#!"):
        return True
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.If)
            and isinstance(stmt.test, ast.Compare)
            and isinstance(stmt.test.left, ast.Name)
            and stmt.test.left.id == "__name__"
        ):
            return True
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            modules = (
                [a.name for a in stmt.names] if isinstance(stmt, ast.Import) else [stmt.module]
            )
            if any(m and m.split(".")[0] in _CLI_IMPORTS for m in modules):
                return True
    return False


@rule(
    id="python/print-call",
    severity="note",
    title="print() in library code",
    languages={"python"},
    classes={"source", "agent-config"},
    default_enabled=False,
    rationale=(
        "print() in library or service code writes to stdout that nobody reads and "
        "bypasses logging levels and handlers; often a debugging leftover."
    ),
    hint="Use the logging module, or remove the leftover.",
    tags={"python", "debug"},
)
def print_call(ctx: FileContext) -> Iterator[Hit]:
    """Opt-in. Never in tests or in scripts and CLI modules, which are: files under a
    ``scripts/``, ``bin/`` or ``cli/`` directory; ``__main__.py``, ``manage.py``,
    ``setup.py``, ``noxfile.py``, ``cli.py``, ``cli_*.py`` and ``*_cli.py``; files
    with a shebang; and modules with a top-level ``if __name__ == "__main__":`` or a
    top-level import of argparse, click, typer, fire or docopt.

    Silent for ``print(..., file=...)`` (a deliberate stream) and when the module
    binds ``print`` itself (``from rich import print``).
    """
    src = _source(ctx)
    if src is None:
        return
    first = src.lines[0] if src.lines else ""
    if _cli_file(ctx.path, src.tree, first) or "print" in _bound_names(src.tree):
        return
    for node in ast.walk(src.tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "print"
            and not any(kw.arg == "file" for kw in node.keywords)
        ):
            yield src.hit(node, message="print() in library code", evidence=_short(node, 80))
