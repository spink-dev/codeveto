"""Swift pack (SPEC 6.1, PLAN phase F): Swift bug patterns and App Transport Security.

``force-try`` reads ``masked_code``, where string, raw-string and comment
interiors are blanked while ``\\(...)`` interpolations stay code.
``ats-disabled`` reads XML property lists whose name ends in ``Info.plist``
(``Info.plist``, ``<Target>-Info.plist``; language
``text``) with a small bounded scanner: it pairs each ``<key>`` with the
next value element and skips XML comments. Binary property lists are not
text and never reach it. Swift TLS trust-all delegates live in the
``security`` pack.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from codeveto.rules.base import FileContext, Hit, PartialCoverage, rule

_SWIFT = frozenset({"swift"})
_SOURCE = frozenset({"source"})

# Test code the language table does not class as ``test``: test-support and
# benchmark targets (``Sources/NIOTestUtils/``, ``Benchmarks/``,
# ``Sources/XCTVapor/``) and testing helpers (``AsyncTestingChannel.swift``).
_TEST_SUPPORT = re.compile(
    r"(?:^|/)(?:[\w.-]{0,80}(?:Tests?|Tester|Testing|TestUtils?|TestSupport|TestKit|Benchmarks?)"
    r"|XCT[\w-]{1,80}|benchmarks?|tests?|testing)/"
    r"|(?:^|/)[\w.-]{0,80}(?:Testing|TestUtils?|TestHelpers?|Mocks?|Stubs?)[\w.-]{0,40}\.swift$"
)


def _is_test_support(path: str) -> bool:
    return _TEST_SUPPORT.search(path) is not None


def _changed_masked_lines(ctx: FileContext) -> Iterator[tuple[int, str]]:
    masked = ctx.masked_code
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        start = index.line_start(number)
        end = masked.find("\n", start)
        yield number, masked[start : end if end >= 0 else len(masked)]


# --- force-try --------------------------------------------------------------------------

_FORCE_TRY = re.compile(r"(?<![\w.$#@])try!(?!=)\s{0,20}(?:await\s{1,20})?([\w.$]{0,80})")


@rule(
    id="swift/force-try",
    severity="warning",
    title="Force try (try!)",
    languages=_SWIFT,
    classes=_SOURCE,
    rationale=(
        "try! turns any error the call throws into a crash: the process stops with a "
        "fatal error instead of reporting the failure. Each new try! is a claim that "
        "the call can never fail that the compiler cannot check; input, the network or "
        "the file system eventually prove it wrong. It is fine where a failure really is "
        "a programmer error (a literal regular expression, a bundled resource), but say "
        "so with a do/catch and a precondition message. Test files, test-support and "
        "benchmark targets are not reported."
    ),
    hint=(
        "Propagate the error with try, handle it with do/catch, or use try? where "
        "nil is a valid outcome."
    ),
    tags={"swift", "error-handling", "crash"},
)
def force_try(ctx: FileContext) -> Iterator[Hit]:
    """``try!`` before a throwing call."""
    if _is_test_support(ctx.path):
        return
    for number, text in _changed_masked_lines(ctx):
        callees = []
        first = None
        for m in _FORCE_TRY.finditer(text):
            if first is None:
                first = m.start()
            callees.append("try! " + m.group(1))
        if first is not None:
            yield Hit(number, column=first + 1, evidence=" ".join(callees)[:300])


# --- ats-disabled -----------------------------------------------------------------------

_MAX_PLIST_LINES = 20_000
_LOOKAHEAD_LINES = 8
_KEY = re.compile(r"<key>\s{0,20}NSAllowsArbitraryLoads\s{0,20}</key>")
_TAG = re.compile(r"<(/?)([A-Za-z]{1,20})\s{0,20}(/?)>")
_COMMENT_END = "-->"


def _strip_comments(lines: tuple[str, ...]) -> list[str]:
    """The lines with XML comment interiors blanked (one pass, linear)."""
    out: list[str] = []
    in_comment = False
    for line in lines[:_MAX_PLIST_LINES]:
        parts: list[str] = []
        i = 0
        while i < len(line):
            if in_comment:
                end = line.find(_COMMENT_END, i)
                if end < 0:
                    parts.append(" " * (len(line) - i))
                    i = len(line)
                else:
                    parts.append(" " * (end + 3 - i))
                    i = end + 3
                    in_comment = False
            else:
                start = line.find("<!--", i)
                if start < 0:
                    parts.append(line[i:])
                    i = len(line)
                else:
                    parts.append(line[i:start])
                    i = start
                    in_comment = True
        out.append("".join(parts))
    return out


def _value_after(lines: list[str], number: int, column: int) -> tuple[int, str] | None:
    """``(line, element name)`` of the first value element after ``column`` on ``number``."""
    for k in range(number, min(len(lines), number + _LOOKAHEAD_LINES) + 1):
        line = lines[k - 1]
        start = column if k == number else 0
        m = _TAG.search(line, start)
        if m is None:
            continue
        if m.group(1):
            return None  # a closing tag: the key has no value
        return k, m.group(2)
    return None


@rule(
    id="swift/ats-disabled",
    severity="warning",
    title="App Transport Security disabled",
    languages=frozenset({"text"}),
    rationale=(
        "NSAllowsArbitraryLoads set to true in an app's Info.plist turns off App Transport "
        "Security for every connection: the app may load plain HTTP and accept weak TLS, "
        "so traffic can be read and altered on the network. App Store review asks for a "
        "justification. Scope exceptions to the hosts that need them with "
        "NSExceptionDomains, or NSAllowsLocalNetworking for local development servers. "
        "Only files named Info.plist or <Target>-Info.plist outside test targets are read."
    ),
    hint=(
        "Remove NSAllowsArbitraryLoads and add NSExceptionDomains entries "
        "for the hosts that need HTTP."
    ),
    tags={"swift", "ios", "security", "tls", "cwe-319"},
)
def ats_disabled(ctx: FileContext) -> Iterator[Hit]:
    """``<key>NSAllowsArbitraryLoads</key><true/>`` in an XML ``Info.plist``."""
    if not ctx.path.rsplit("/", 1)[-1].endswith("Info.plist") or not ctx.added_lines:
        return
    if ctx.file_class == "test" or _is_test_support(ctx.path):
        return
    lines = _strip_comments(ctx.lines)
    for number, line in enumerate(lines, start=1):
        if "NSAllowsArbitraryLoads" not in line:
            continue
        m = _KEY.search(line)
        if m is None:
            continue
        value = _value_after(lines, number, m.end())
        if value is None or value[1] != "true":
            continue
        yield Hit(
            number,
            end_line=value[0],
            column=m.start() + 1,
            evidence="NSAllowsArbitraryLoads=true",
        )
    if len(ctx.lines) > _MAX_PLIST_LINES:
        raise PartialCoverage("Info.plist longer than the scanned limit")
