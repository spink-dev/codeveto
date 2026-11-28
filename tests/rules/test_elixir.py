"""Edge cases of the elixir pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
SRC = "lib/shop/a.ex"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _found(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[tuple]:
    return [
        (f.line, f.severity.value) for f in _review(F(path, old, text)).findings if f.rule == rule
    ]


# --- string-to-atom ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "severity"),
    [
        ('String.to_atom(params["kind"])', "error"),
        ('String.to_atom(conn.params["kind"])', "error"),
        ('params["kind"] |> String.to_atom()', "error"),
        ('params |> Map.get("kind") |> String.to_atom', "error"),
        (':erlang.binary_to_atom(params["k"], :utf8)', "error"),
        ("String.to_atom(name)", "warning"),
        ('String.to_atom("#{prefix}_id")', "warning"),
        ("List.to_atom(chars)", "warning"),
        (":erlang.list_to_atom(chars)", "warning"),
        ("Enum.map(keys, &String.to_atom/1)", "warning"),
        ("name |> String.to_atom()", "warning"),
        ("String.to_atom(my_params)", "warning"),
    ],
)
def test_string_to_atom_severity(line: str, severity: str) -> None:
    assert _found(f"x = {line}\n", "elixir/string-to-atom") == [(1, severity)]


def test_string_to_atom_multiline_pipeline_reaches_params() -> None:
    text = 'kind =\n  params\n  |> Map.fetch!("kind")\n  |> String.trim()\n  |> String.to_atom()\n'
    assert _found(text, "elixir/string-to-atom") == [(5, "error")]


@pytest.mark.parametrize(
    "line",
    [
        'String.to_atom("inserted_at")',
        "String.to_existing_atom(name)",
        "Macro.to_atom(name)",
        "# String.to_atom(params)",
        '"String.to_atom(params)"',
        "~s(String.to_atom(x))",
        "MyString.to_atom(x)",
    ],
)
def test_string_to_atom_near_misses_are_quiet(line: str) -> None:
    assert _found(f"x = {line}\n", "elixir/string-to-atom") == []


def test_string_to_atom_in_a_heredoc_is_quiet() -> None:
    text = '@doc """\nUse String.to_atom(params) never.\n"""\ndef f, do: :ok\n'
    assert _found(text, "elixir/string-to-atom") == []


@pytest.mark.parametrize(
    "path",
    [
        "test/shop/a_test.exs",
        "test/support/factory.ex",
        "lib/mix/tasks/shop.gen.ex",
        "installer/lib/mix/tasks/phx.new.ex",
        "bench/atoms.exs",
    ],
)
def test_string_to_atom_quiet_in_tests_and_mix_tasks(path: str) -> None:
    assert _found('x = String.to_atom(params["k"])\n', "elixir/string-to-atom", path) == []


def test_string_to_atom_existing_debt_is_not_reported() -> None:
    old = "def f(name) do\n  String.to_atom(name)\nend\n"
    new = "def f(name) do\n  String.to_atom(name )\nend\n"
    assert _found(new, "elixir/string-to-atom", old=old) == []


def test_string_to_atom_moving_to_params_is_reported() -> None:
    old = "def f(name) do\n  String.to_atom(name)\nend\n"
    new = 'def f(params) do\n  String.to_atom(params["name"])\nend\n'
    assert _found(new, "elixir/string-to-atom", old=old) == [(2, "error")]


# --- io-inspect -------------------------------------------------------------------------


def test_io_inspect_forms() -> None:
    text = (
        "x |> IO.inspect()\n"
        'IO.inspect(x, label: "x")\n'
        "x |> IO.inspect\n"
        "Enum.map(xs, &IO.inspect/1)\n"
        '"#{IO.inspect(x)}"\n'
    )
    assert [line for line, _ in _found(text, "elixir/io-inspect")] == [1, 2, 3, 4, 5]


def test_io_inspect_near_misses_are_quiet() -> None:
    text = (
        "# IO.inspect(x)\n"
        '"IO.inspect(x)"\n'
        "~S(IO.inspect(x))\n"
        "inspect(x)\n"
        "Kernel.inspect(x)\n"
        "IO.puts(x)\n"
        "MyIO.inspect(x)\n"
    )
    assert _found(text, "elixir/io-inspect") == []


@pytest.mark.parametrize("path", ["test/a_test.exs", "test/support/conn_case.ex", "bench/run.exs"])
def test_io_inspect_quiet_in_test_code(path: str) -> None:
    assert _found("IO.inspect(x)\n", "elixir/io-inspect", path) == []
