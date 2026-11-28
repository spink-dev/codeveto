"""Edge cases of the hygiene pack beyond its examples (conflict markers: test_reference_rules)."""

from __future__ import annotations

import pytest

from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange, FileKind, FileStatus
from codeveto.rules import load_rules
from codeveto.rules.hygiene import symlink_escapes

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(result: EngineResult, rule: str) -> list[tuple[str, int | None]]:
    return [(f.path, f.line) for f in result.findings if f.rule == rule]


def _text(path: str, new: str | None, old: str | None = None, **kw: object) -> EngineResult:
    return _review(FileChange.from_texts(path, old, new, **kw))  # type: ignore[arg-type]


def _binary(path: str, *, mode: str = "100644", flags: frozenset[str] = frozenset()) -> FileChange:
    return FileChange(
        path=path,
        old_path=None,
        status=FileStatus.ADDED,
        kind=FileKind.BINARY,
        old_mode=None,
        new_mode=mode,
        old_text=None,
        new_text=None,
        old_size=None,
        new_size=10,
        flags=flags,
    )


@pytest.mark.parametrize(
    ("path", "target", "escapes"),
    [
        ("a", "b", False),
        ("a/b/c", "../../d", False),
        ("a/b/c", "../../../d", True),
        ("a", "x/../../y", True),
        ("a", "./x/./y", False),
        ("a", "/etc/passwd", True),
        ("a", "C:\\Windows", True),
        ("a", "\\\\server\\share", True),
        ("a/b", "..\\..\\x", True),
    ],
)
def test_symlink_escapes(path: str, target: str, escapes: bool) -> None:
    assert symlink_escapes(path, target) is escapes


def test_nul_flag_from_intake() -> None:
    result = _text("src/a.py", 'x = "a\0b"\n', flags=("nul-bytes",))
    assert _hits(result, "hygiene/nul-in-source") == [("src/a.py", 1)]
    assert result.findings[0].column == 7 or any(
        f.column == 7 for f in result.findings if f.rule == "hygiene/nul-in-source"
    )


def test_existing_nul_is_not_reported_again() -> None:
    result = _text("src/a.py", 'x = "a\0b"\ny = 2\n', 'x = "a\0b"\ny = 1\n')
    assert _hits(result, "hygiene/nul-in-source") == []


def test_executable_binary_reviewed_as_text_is_one_finding() -> None:
    # An executable shared library has a NUL on nearly every line (precision audit:
    # one .so in a virtualenv produced 4,106 identical errors).
    body = "".join(f"\x7fELF\x02\x01\x01\x00\x00seg{i}\x00\x00\n" for i in range(3000))
    result = _text("lib/tool", body, flags=("nul-bytes",), new_mode="100755")
    found = [f for f in result.findings if f.rule == "hygiene/nul-in-source"]
    assert [(f.line, f.column) for f in found] == [(1, 8)]
    assert found[0].message == "NUL byte in a text file (and on 2999 more changed lines)"


def test_new_nul_lines_next_to_removed_ones_are_reported() -> None:
    old = 'a = "x\0"\nb = 1\n'
    new = 'a = "x\0"\nb = 2\nc = "y\0"\n'
    assert _hits(_text("src/a.py", new, old), "hygiene/nul-in-source") == [("src/a.py", 3)]
    moved = _text("src/a.py", 'b = 1\na = "x\0"\n', 'a = "x\0"\nb = 1\n')
    assert _hits(moved, "hygiene/nul-in-source") == []


@pytest.mark.parametrize(
    ("severity", "path", "mode", "flags"),
    [
        ("error", "bin/tool", "100755", frozenset()),
        ("error", "lib/libz.so.1.2", "100644", frozenset()),
        ("error", "web/app.wasm", "100644", frozenset()),
        ("warning", "dist/site.tgz", "100644", frozenset()),
        ("note", "assets/model.bin", "100644", frozenset()),
    ],
)
def test_binary_tiers(severity: str, path: str, mode: str, flags: frozenset[str]) -> None:
    result = _review(_binary(path, mode=mode, flags=flags))
    found = [f for f in result.findings if f.rule == "hygiene/binary-file"]
    assert len(found) == 1
    assert found[0].severity == severity
    assert result.coverage[0].status is CoverageStatus.CHECKED


def test_image_binary_is_silent_but_checked() -> None:
    result = _review(_binary("assets/logo.png", flags=frozenset({"image:png"})))
    assert _hits(result, "hygiene/binary-file") == []
    assert result.coverage[0].status is CoverageStatus.CHECKED


@pytest.mark.parametrize("path", ["web/shell.jsp", "web/logo", "templates/page.erb.txt"])
def test_image_magic_under_a_non_image_name_is_not_silent(path: str) -> None:
    # A GIF header in front of a server page made the page pass as a silent image.
    result = _review(_binary(path, flags=frozenset({"image:gif"})))
    found = [f for f in result.findings if f.rule == "hygiene/binary-file"]
    assert [(f.severity, f.message) for f in found] == [("note", "Binary file was not reviewed")]


def _renamed_binary(old_path: str, path: str, flags: frozenset[str] = frozenset()) -> FileChange:
    return FileChange(
        path=path,
        old_path=old_path,
        status=FileStatus.RENAMED,
        kind=FileKind.BINARY,
        old_mode="100644",
        new_mode="100644",
        old_text=None,
        new_text=None,
        old_size=10,
        new_size=10,
        similarity=100,
        flags=flags,
    )


@pytest.mark.parametrize(
    ("old_path", "path", "flags", "expected"),
    [
        ("assets/logo.png", "web/logo.jsp", frozenset({"image:gif"}), ["note"]),
        ("data/blob.bin", "lib/libx.so", frozenset(), ["error"]),
        ("data/blob.bin", "dist/blob.zip", frozenset(), ["warning"]),
        ("assets/logo.png", "static/logo.PNG", frozenset({"image:png"}), []),
        ("lib/libx.so", "lib/libx.so.1", frozenset(), []),
        ("dist/site.tgz", "data/site.bin", frozenset(), []),
    ],
    ids=["image-to-page", "blob-to-library", "blob-to-archive", "image", "library", "downgrade"],
)
def test_a_pure_rename_is_silent_unless_its_new_name_is_more_severe(
    old_path: str, path: str, flags: frozenset[str], expected: list[str]
) -> None:
    result = _review(_renamed_binary(old_path, path, flags))
    found = [f.severity for f in result.findings if f.rule == "hygiene/binary-file"]
    assert found == expected


def test_lfs_pointer_is_a_note() -> None:
    change = FileChange(
        path="assets/video.mp4",
        old_path=None,
        status=FileStatus.ADDED,
        kind=FileKind.LFS_POINTER,
        old_mode=None,
        new_mode="100644",
        old_text=None,
        new_text=None,
        old_size=None,
        new_size=130,
    )
    result = _review(change)
    found = [f for f in result.findings if f.rule == "hygiene/binary-file"]
    assert [f.message for f in found] == ["Content stored in Git LFS was not reviewed"]
    assert result.coverage[0].status is CoverageStatus.CHECKED


def test_vendored_binary_counts_as_reviewed() -> None:
    result = _review(_binary("vendor/lib/libx.so"))
    assert _hits(result, "hygiene/binary-file") == [("vendor/lib/libx.so", None)]
    assert result.coverage[0].status is CoverageStatus.CHECKED


def test_core_dump_needs_a_binary() -> None:
    result = _review(_binary("core"))
    assert _hits(result, "hygiene/debug-artifact") == [("core", None)]
    assert _hits(_text("core", "#!/bin/sh\n"), "hygiene/debug-artifact") == []


def test_modified_debug_artifact_is_not_reported_again() -> None:
    result = _text("app.py.orig", "a = 2\n", "a = 1\n")
    assert _hits(result, "hygiene/debug-artifact") == []


@pytest.mark.parametrize(
    "line",
    [
        "x = 1  # noqa",
        "x = 1  # NOQA",
        "# flake8: noqa",
        "# ruff: noqa",
        "x = 1  # type: ignore",
        "x = 1  # type: ignore # noqa: E501",
        "x = 1  # pyright: ignore",
        "# pylint: disable=all",
        "# mypy: ignore-errors",
    ],
)
def test_python_blanket(line: str) -> None:
    assert _hits(_text("src/a.py", line + "\n"), "hygiene/blanket-suppression") == [("src/a.py", 1)]


@pytest.mark.parametrize(
    "line",
    [
        "x = 1  # noqa: E501",
        "x = 1  # noqa:E501,F401",
        "x = 1  # type: ignore[assignment]",
        "x = 1  # pyright: ignore[reportGeneralTypeIssues]",
        "# pylint: disable=invalid-name",
        "x = '# noqa'",
    ],
)
def test_python_specific_suppressions_are_fine(line: str) -> None:
    assert _hits(_text("src/a.py", line + "\n"), "hygiene/blanket-suppression") == []


def test_js_blanket_variants() -> None:
    bad = "// eslint-disable-next-line -- legacy\nfoo();\n/* eslint-disable-line */\n"
    assert _hits(_text("web/a.js", bad), "hygiene/blanket-suppression") == [
        ("web/a.js", 1),
        ("web/a.js", 3),
    ]
    good = "/* eslint-disable no-console, eqeqeq */\n// eslint-disable-line no-alert -- ok\n"
    assert _hits(_text("web/a.js", good), "hygiene/blanket-suppression") == []


def test_quality_gate_ruff_per_file_ignores_and_toml_files() -> None:
    old = '[lint]\nselect = ["E"]\n'
    new = '[lint]\nselect = ["E"]\n\n[lint.per-file-ignores]\n"tests/*" = ["S101"]\n'
    assert _hits(_text("ruff.toml", new, old), "hygiene/quality-gate-weakened") == [
        ("ruff.toml", 5)
    ]


def test_quality_gate_mypy_overrides_in_pyproject() -> None:
    old = "[tool.mypy]\nstrict = true\n"
    new = (
        '[tool.mypy]\nstrict = true\n\n[[tool.mypy.overrides]]\nmodule = "app.legacy.*"\n'
        "ignore_errors = true\n"
    )
    assert _hits(_text("pyproject.toml", new, old), "hygiene/quality-gate-weakened") == [
        ("pyproject.toml", 6)
    ]


def test_quality_gate_eslint_yaml_and_commented_js() -> None:
    old = "rules:\n  eqeqeq: error\n"
    new = "rules:\n  eqeqeq: error\n  no-console: 'off'\n"
    assert _hits(_text(".eslintrc.yml", new, old), "hygiene/quality-gate-weakened") == [
        (".eslintrc.yml", 3)
    ]
    js_old = "export default [{ rules: {} }];\n"
    js_new = "// 'no-console': 'off',\nexport default [{ rules: {} }];\n"
    assert _hits(_text("eslint.config.mjs", js_new, js_old), "hygiene/quality-gate-weakened") == []


def test_quality_gate_new_tsconfig_with_strict_off() -> None:
    new = '{\n  "compilerOptions": {\n    "noImplicitAny": false\n  }\n}\n'
    assert _hits(_text("tsconfig.build.json", new), "hygiene/quality-gate-weakened") == [
        ("tsconfig.build.json", 3)
    ]


def test_generated_marker_in_vendored_code_is_ignored() -> None:
    new = "// Code generated by x. DO NOT EDIT.\npackage x\n"
    assert _hits(_text("vendor/x/x.go", new, "package x\n"), "hygiene/generated-file-edited") == []


def test_large_text_file_that_was_already_large_is_silent() -> None:
    change = FileChange.from_texts(
        "data/a.csv", "a\n", "a\nb\n", old_size=700 * 1024, new_size=701 * 1024
    )
    assert _hits(_review(change), "hygiene/large-file") == []


def test_executable_bit_needs_a_mode_change() -> None:
    change = FileChange.from_texts("notes.txt", "a\n", "b\n")
    assert _hits(_review(change), "hygiene/executable-bit") == []


@pytest.mark.parametrize(
    "comments",
    [
        ["# foo", "# bar", "# baz"],
        ["# Note: this", "# Example: that", "# Returns: value"],
        ["# See https://example.com/a", "# for the details of", "# the format"],
    ],
)
def test_python_prose_is_not_code(comments: list[str]) -> None:
    text = "\n".join(comments) + "\nVALUE = 1\n"
    assert _hits(_text("src/a.py", text), "hygiene/commented-out-code") == []


def test_go_commented_out_code() -> None:
    text = "package a\n\nfunc F() {\n\t// if err != nil {\n\t// \treturn err\n\t// }\n}\n"
    assert _hits(_text("a/a.go", text), "hygiene/commented-out-code") == [("a/a.go", 4)]


def test_todo_in_block_comment_line() -> None:
    text = "/*\n * Parser.\n * TODO: handle tabs\n */\nexport {};\n"
    assert _hits(_text("web/a.ts", text), "hygiene/todo-added") == [("web/a.ts", 3)]


# --- The 0.2.0 languages --------------------------------------------------------------

_CSPROJ = (
    "<Project>\n  <PropertyGroup>\n"
    "    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n"
    "    <Nullable>enable</Nullable>\n"
    "  </PropertyGroup>\n</Project>\n"
)


def test_msbuild_gate_removed_is_reported_on_the_old_side() -> None:
    new = _CSPROJ.replace("    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n", "")
    new = new.replace("enable</Nullable>", "disable</Nullable>")
    result = _text("Directory.Build.props", new, _CSPROJ)
    assert _hits(result, "hygiene/quality-gate-weakened") == [
        ("Directory.Build.props", 3),
        ("Directory.Build.props", 3),
    ]
    sides = sorted(str(f.side) for f in result.findings if f.rule.endswith("gate-weakened"))
    assert sides == ["new", "old"]


def test_msbuild_gate_in_a_comment_does_not_count() -> None:
    old = _CSPROJ.replace(
        "    <Nullable>",
        "    <!-- <TreatWarningsAsErrors>true</TreatWarningsAsErrors> -->\n    <Nullable>",
    )
    new = old.replace("<TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n    <Null", "<Null")
    assert _hits(_text("Shop.csproj", new, old), "hygiene/quality-gate-weakened") == []


@pytest.mark.parametrize(
    ("path", "old", "new", "line"),
    [
        ("Makefile", "CFLAGS = -Werror\n", "CFLAGS = -Werror -Wno-error=unused\n", None),
        ("Makefile", "CFLAGS = -Wall -Werror\n", "CFLAGS = -Wall -Wno-error\n", 1),
        ("Makefile", "CFLAGS = -Wall  # -Werror later\n", "CFLAGS = -Wall\n", None),
        ("Config/Shared.xcconfig", "SWIFT_TREAT_WARNINGS_AS_ERRORS = YES\n",
         "SWIFT_TREAT_WARNINGS_AS_ERRORS = NO\n", 1),
        ("build.sbt", 'scalacOptions += "-Xfatal-warnings"\n', 'scalacOptions += "-feature"\n', 1),
        ("build.gradle", "// options.compilerArgs << '-Werror'\n", "\n", None),
    ],
)  # fmt: skip
def test_werror_variants(path: str, old: str, new: str, line: int | None) -> None:
    hits = _hits(_text(path, new, old), "hygiene/quality-gate-weakened")
    assert hits == ([] if line is None else [(path, line)])


def test_swiftlint_and_dart_rules_turned_off() -> None:
    result = _review(
        FileChange.from_texts(".swiftlint.yml", "disabled_rules: []\n", "disabled_rules: [todo]\n"),
        FileChange.from_texts(
            "analysis_options.yaml",
            "analyzer:\n  errors:\n    dead_code: warning\n",
            "analyzer:\n  errors:\n    dead_code: ignore\n",
        ),
    )
    assert _hits(result, "hygiene/quality-gate-weakened") == [
        (".swiftlint.yml", 1),
        ("analysis_options.yaml", 3),
    ]


@pytest.mark.parametrize(
    ("path", "text", "hit"),
    [
        ("src/a.cc", "int x;  // NOLINT(bugprone-*)\n", False),
        ("src/a.cc", 'const char *s = "// NOLINT";\n', False),
        ("src/a.cs", "#pragma warning disable CS0168\n", False),
        ("src/a.cs", 'var s = "#pragma warning disable";\n', False),
        ("src/a.php", "<?php\n/** @phpstan-ignore argument.type */\nf(1);\n", False),
        ("src/a.php", "<?php\n// phpcs:disable -- generated block\nf(1);\n", True),
        ("lib/a.rb", "# Use `# rubocop:disable all` sparingly.\nx = 1\n", False),
        ("src/A.java", 'String s = "@SuppressWarnings(\\"all\\")";\n', False),
        ("src/a.scala", '@nowarn("msg=deprecated")\nobject A\n', False),
        ("src/a.scala", "@nowarn()\nobject A\n", True),
    ],
)
def test_blanket_suppression_new_languages(path: str, text: str, hit: bool) -> None:
    assert bool(_hits(_text(path, text), "hygiene/blanket-suppression")) is hit


def test_commented_out_code_script_languages_and_doc_examples() -> None:
    ruby = (
        "# Configures the cart.\n"
        "#\n"
        "#   Cart.configure do |c|\n"
        "#     c.currency = :eur\n"
        "#   end\n"
        "x = 1\n"
    )
    lua = "-- for i = 1, 10 do\n--   total = total + i\n-- end\nreturn total\n"
    result = _review(
        FileChange.from_texts("lib/cart.rb", None, ruby),
        FileChange.from_texts("src/total.lua", None, lua),
    )
    assert _hits(result, "hygiene/commented-out-code") == [("src/total.lua", 1)]


# --- hygiene/symlink-added -------------------------------------------------------------------


def _link(path: str, target: str, *, old_path: str | None = None) -> FileChange:
    return FileChange(
        path=path,
        old_path=old_path,
        status=FileStatus.RENAMED if old_path else FileStatus.ADDED,
        kind=FileKind.SYMLINK,
        old_mode="120000" if old_path else None,
        new_mode="120000",
        old_text=None,
        new_text=None,
        old_size=None,
        new_size=None,
        similarity=100 if old_path else None,
        symlink_target=target,
    )


@pytest.mark.parametrize(
    ("path", "severity"),
    [
        ("conftest.py", "error"),
        ("lib/tasks/deploy.rake", "error"),
        ("Dockerfile", "error"),
        ("CLAUDE.md", "error"),
        (".github/workflows/ci.yml", "error"),
        ("package.json", "error"),
        ("package-lock.json", "error"),
        ("docs/README.md", "warning"),
        ("bin/tool", "warning"),
        ("assets/logo.svg", "warning"),
    ],
)
def test_a_symlink_named_as_code_or_config_is_an_error(path: str, severity: str) -> None:
    # A conftest.py link to a text file made pytest run text that was only ever
    # reviewed as text, and the warning alone left the review clear.
    result = _review(_link(path, "docs/notes.txt" if "/" not in path else "../docs/notes.txt"))
    found = [f for f in result.findings if f.rule == "hygiene/symlink-added"]
    assert [f.severity for f in found] == [severity]
    assert (result.verdict.value == "vetoed") is (severity == "error")


@pytest.mark.parametrize(
    ("old_path", "path", "expected"),
    [
        ("docs/notes-link", "conftest.py", ["error"]),
        ("docs/README.md", "docs/guide/README.md", []),
        ("conftest.py", "tests/conftest.py", []),
    ],
    ids=["into-code", "harmless-to-harmless", "code-to-code"],
)
def test_a_renamed_symlink_counts_only_when_it_becomes_sensitive(
    old_path: str, path: str, expected: list[str]
) -> None:
    result = _review(_link(path, "docs/notes.txt", old_path=old_path))
    found = [f.severity for f in result.findings if f.rule == "hygiene/symlink-added"]
    assert found == expected


def _retargeted(path: str, target: str, *, old_path: str | None = None) -> FileChange:
    return FileChange(
        path=path,
        old_path=old_path,
        status=FileStatus.RENAMED if old_path else FileStatus.MODIFIED,
        kind=FileKind.SYMLINK,
        old_mode="120000",
        new_mode="120000",
        old_text=None,
        new_text=None,
        old_size=None,
        new_size=None,
        similarity=60 if old_path else None,
        symlink_target=target,
    )


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("conftest.py", [("error", "Symlink retargeted under a python file name")]),
        (".github/workflows/ci.yml", [("error", "Symlink retargeted as a workflow file")]),
        ("CLAUDE.md", [("error", "Symlink retargeted as an agent-config file")]),
        ("requirements.txt", [("error", "Symlink retargeted as a manifest file")]),
        ("docs/README.md", []),
        ("bin/tool", []),
    ],
)
def test_retargeting_a_sensitive_symlink_is_reported_like_adding_it(
    path: str, expected: list[tuple[str, str]]
) -> None:
    # Pointing an existing conftest.py link at another file changed the Python
    # pytest runs without any reviewed content, and nothing was reported.
    target = "docs/payload.txt" if "/" not in path else "../docs/payload.txt"
    result = _review(_retargeted(path, target))
    found = [(f.severity, f.message) for f in result.findings if f.rule == "hygiene/symlink-added"]
    assert found == expected


def test_a_sensitive_symlink_moved_with_a_new_target_counts_as_retargeted() -> None:
    moved = _review(_retargeted("tests/conftest.py", "../docs/payload.txt", old_path="conftest.py"))
    assert [f.severity for f in moved.findings if f.rule == "hygiene/symlink-added"] == ["error"]
    escaping = _review(_retargeted("conftest.py", "../../home/ci/.netrc"))
    assert {f.rule for f in escaping.findings} >= {"hygiene/symlink-escapes-repo"}
    assert "hygiene/symlink-added" not in {f.rule for f in escaping.findings}
