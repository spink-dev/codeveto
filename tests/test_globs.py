from __future__ import annotations

import time

import pytest

from codeveto.globs import MAX_PATTERN_LENGTH, Glob, GlobError, compile_glob, match_any


def _m(pattern: str, path: str) -> bool:
    return compile_glob(pattern).match(path)


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        # Whole-path, case-sensitive matching; no implicit basename matching.
        ("README.md", "README.md", True),
        ("README.md", "readme.md", False),
        ("README.md", "docs/README.md", False),
        ("*.py", "a.py", True),
        ("*.py", "src/a.py", False),
        ("*.py", ".py", True),
        ("*.PY", "a.py", False),
        # "*" and "?" stay inside one segment.
        ("src/*", "src/a", True),
        ("src/*", "src/a/b", False),
        ("a*b", "a/b", False),
        ("a?c", "abc", True),
        ("a?c", "a/c", False),
        ("a?c", "ac", False),
        ("*_test.go", "x_test.go", True),
        ("test_*.py", "test_a.py", True),
        ("*.test.*", "a.test.ts", True),
        ("*.test.*", "a.test", False),
        ("a*b*c", "aXbYc", True),
        ("a*b*c", "abcabc", True),
        ("a*b*c", "acb", False),
        # "**" as a whole segment spans directories.
        ("a/**/b", "a/b", True),
        ("a/**/b", "a/x/b", True),
        ("a/**/b", "a/x/y/b", True),
        ("a/**/b", "a/x/y/c", False),
        ("a/**/b", "b", False),
        ("**/x", "x", True),
        ("**/x", "d/x", True),
        ("**/x", "d/e/x", True),
        ("**/x", "d/xx", False),
        ("**/x/**", "x/a", True),
        ("**/x/**", "a/x/b/c", True),
        ("**/x/**", "a/x", False),
        ("a/**", "a/b", True),
        ("a/**", "a/b/c", True),
        ("a/**", "a", False),
        ("**", "anything/at/all", True),
        ("**", "x", True),
        ("**/*", "x", True),
        ("**/*.md", "a/b/c.md", True),
        ("**/**/x", "x", True),
        # Classes.
        ("[abc].txt", "b.txt", True),
        ("[abc].txt", "d.txt", False),
        ("[a-c]x", "bx", True),
        ("[a-c]x", "dx", False),
        ("[!a]x", "bx", True),
        ("[!a]x", "ax", False),
        ("[]a]x", "]x", True),
        ("[!]]x", "ax", True),
        ("[!]]x", "]x", False),
        ("[a-]x", "-x", True),
        # Escapes and braces.
        ("\\*.py", "*.py", True),
        ("\\*.py", "a.py", False),
        ("a\\[b", "a[b", True),
        ("{a,b}.py", "{a,b}.py", True),
        ("{a,b}.py", "a.py", False),
        # A trailing "/" means the directory and everything below it.
        ("docs/", "docs", True),
        ("docs/", "docs/a.md", True),
        ("docs/", "docs/a/b.md", True),
        ("docs/", "docsx/a.md", False),
        ("docs/", "src/docs/a.md", False),
        (".forgejo/workflows/", ".forgejo/workflows/ci.yml", True),
        ("**/vendor/", "a/vendor/b.go", True),
        ("**/vendor/", "vendor", True),
        # Paths that are not valid Git paths never match.
        ("*", "", False),
        ("a/*", "a/", False),
        ("**", "a//b", False),
    ],
)
def test_glob_semantics(pattern: str, path: str, expected: bool) -> None:
    assert _m(pattern, path) is expected


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        ("", "empty"),
        ("a**", "whole path segment"),
        ("**a/b", "whole path segment"),
        ("a/***", "whole path segment"),
        ("[abc", "unclosed"),
        ("[!", "unclosed"),
        ("[]", "unclosed"),
        ("[z-a]", "reversed"),
        ("[^a]", "[!...]"),
        ("[a/b]", "cannot match '/'"),
        ("x[!/]y", "cannot match '/'"),
        ("a//b", "empty path segment"),
        ("/abs", "relative"),
        ("a\\", "escape"),
        ("a\\/b", "cannot be escaped"),
        ("./a", "never match"),
        ("a/../b", "never match"),
        ("a\nb", "control"),
        ("/", "relative"),
        ("x" * (MAX_PATTERN_LENGTH + 1), "longer than"),
    ],
)
def test_invalid_patterns_raise_one_error_type(pattern: str, reason: str) -> None:
    with pytest.raises(GlobError, match="invalid glob") as info:
        compile_glob(pattern)
    assert reason in info.value.reason
    assert isinstance(info.value, ValueError)
    assert info.value.pattern == pattern


def test_non_string_pattern_is_an_error() -> None:
    with pytest.raises(GlobError):
        compile_glob(3)  # type: ignore[arg-type]


def test_pattern_at_the_length_cap_is_accepted() -> None:
    glob = compile_glob("a" * MAX_PATTERN_LENGTH)
    assert glob.match("a" * MAX_PATTERN_LENGTH)


def test_compiled_glob_is_frozen_and_reports_its_pattern() -> None:
    glob = compile_glob("src/**/*.py")
    assert isinstance(glob, Glob)
    assert glob.pattern == "src/**/*.py"
    assert repr(glob) == "Glob('src/**/*.py')"
    with pytest.raises(AttributeError):
        glob.pattern = "x"  # type: ignore[misc]


def test_match_rejects_non_string_paths() -> None:
    assert compile_glob("*").match(None) is False  # type: ignore[arg-type]


def test_match_any_accepts_strings_and_globs() -> None:
    patterns = ["*.md", compile_glob("src/**/*.py")]
    assert match_any(patterns, "README.md")
    assert match_any(patterns, "src/a/b.py")
    assert not match_any(patterns, "lib/b.py")
    assert not match_any([], "a")


def test_match_any_raises_for_an_invalid_pattern() -> None:
    with pytest.raises(GlobError):
        match_any(["a**"], "a")


@pytest.mark.parametrize(
    ("pattern", "path"),
    [
        ("*a*a*a*a*a*a*a*a*a*a*b", "a" * 20_000),
        ("**/**/**/**/**/**/**/**/x", "a/" * 10_000 + "y"),
        ("[a-z]*[a-z]*[a-z]*[a-z]*!", "q" * 20_000),
        ("**/a*b*c*d*e/**", "/".join(["abcd" * 50] * 400)),
    ],
)
def test_matching_does_not_backtrack(pattern: str, path: str) -> None:
    glob = compile_glob(pattern)
    started = time.perf_counter()
    assert glob.match(path) is False
    assert time.perf_counter() - started < 2.0
