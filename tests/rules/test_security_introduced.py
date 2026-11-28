"""Introduced-only pairing and binding anchoring of the security pack in the 0.2.0 languages.

The engine pairs a new-side hit with an old-side hit of the same rule and
evidence (SPEC 5.2). The sinks keep their normalized argument in the
evidence, so a rewritten argument on an existing sink line is reported again
while a pure reformat is not; and an unchanged sink fed by a changed
assignment is reported at the assignment, naming the sink's line.
"""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()


def _review(path: str, new: str, old: str | None) -> EngineResult:
    changeset = Changeset(
        "range", None, None, None, None, "base", files=(FileChange.from_texts(path, old, new),)
    )
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule-")], result.issues
    return result


def _lines(rule: str, path: str, new: str, old: str | None = None) -> list[int | None]:
    return [f.line for f in _review(path, new, old).findings if f.rule == f"security/{rule}"]


# (rule, path, text with {x} where the sink's argument changes, old value, new value)
# Each text puts the sink on its own line; the reformat re-indents that line and
# pads the call's brackets and operators with spaces.
SAME_LINE = [
    # shell-injection
    (
        "shell-injection",
        "app/run.php",
        '<?php\nfunction f($a, $b) {\n  system("ls " . {x});\n}\n',
        "$a",
        "$b",
    ),
    ("shell-injection", "app/run.rb", 'def f(a, b)\n  system("ls #{{{x}}}")\nend\n', "a", "b"),
    (
        "shell-injection",
        "lib/run.pl",
        'sub f {\n  my ($a, $b) = @_;\n  system("ls " . {x});\n}\n',
        "$a",
        "$b",
    ),
    (
        "shell-injection",
        "src/run.lua",
        'local function f(a, b)\n  os.execute("ls " .. {x})\nend\n',
        "a",
        "b",
    ),
    (
        "shell-injection",
        "R/run.R",
        'f <- function(a, b) {\n  system(paste("ls", {x}))\n}\n',
        "a",
        "b",
    ),
    (
        "shell-injection",
        "lib/run.ex",
        'def f(a, b) do\n  System.shell("ls " <> {x})\nend\n',
        "a",
        "b",
    ),
    ("shell-injection", "src/run.c", "void f(char *a, char *b) {\n  system({x});\n}\n", "a", "b"),
    (
        "shell-injection",
        "src/Run.cs",
        "class R {\n  void F(string a, string b) {\n"
        '    Process.Start("cmd.exe", "/c dir " + {x});\n  }\n}\n',
        "a",
        "b",
    ),
    (
        "shell-injection",
        "src/Run.groovy",
        'def f(a, b) {\n  ["sh", "-c", "ls " + {x}].execute()\n}\n',
        "a",
        "b",
    ),
    (
        "shell-injection",
        "scripts/run.ps1",
        'function F($a, $b) {\n  cmd /c "dir {x}"\n}\n',
        "$a",
        "$b",
    ),
    ("shell-injection", "app/run.rb", "def f(a, b)\n  out = `ls #{{{x}}}`\nend\n", "a", "b"),
    # eval
    (
        "eval",
        "app/calc.php",
        '<?php\nfunction f($a, $b) {\n  eval("return " . {x} . ";");\n}\n',
        "$a",
        "$b",
    ),
    ("eval", "app/calc.rb", 'def f(a, b)\n  eval("1 + #{{{x}}}")\nend\n', "a", "b"),
    ("eval", "lib/calc.pl", 'sub f {\n  my ($a, $b) = @_;\n  eval("1 + " . {x});\n}\n', "$a", "$b"),
    ("eval", "src/calc.lua", 'local function f(a, b)\n  load("return " .. {x})()\nend\n', "a", "b"),
    ("eval", "lib/calc.ex", 'def f(a, b) do\n  Code.eval_string("1 + " <> {x})\nend\n', "a", "b"),
    ("eval", "src/Calc.groovy", 'def f(a, b) {\n  Eval.me("1 + " + {x})\n}\n', "a", "b"),
    # xss-sink
    ("xss-sink", "app/helpers/a.rb", 'def f(a, b)\n  "<b>#{{{x}}}</b>".html_safe\nend\n', "a", "b"),
    ("xss-sink", "app/helpers/a.rb", "def f(a, b)\n  raw({x})\nend\n", "a", "b"),
    ("xss-sink", "public/a.php", "<?php\nif ($ok) {\n  echo $_GET[{x}];\n}\n", "'a'", "'b'"),
    (
        "xss-sink",
        "src/A.cs",
        "class A {\n  object F(string a, string b) {\n    return Html.Raw({x});\n  }\n}\n",
        "a",
        "b",
    ),
    ("xss-sink", "lib/a.ex", "def f(a, b) do\n  raw({x})\nend\n", "a", "b"),
    # sql-interpolation
    (
        "sql-interpolation",
        "app/models/a.rb",
        "def f(a, b)\n  User.where(\"name = '#{{{x}}}'\")\nend\n",
        "a",
        "b",
    ),
    (
        "sql-interpolation",
        "src/A.cs",
        "class A {\n  void F(string a, string b) {\n"
        '    var c = new SqlCommand("SELECT * FROM t WHERE id = " + {x}, conn);\n  }\n}\n',
        "a",
        "b",
    ),
    (
        "sql-interpolation",
        "app/a.php",
        "<?php\nfunction f($c, $a, $b) {\n"
        '  mysqli_query($c, "SELECT * FROM t WHERE id = " . {x});\n}\n',
        "$a",
        "$b",
    ),
    (
        "sql-interpolation",
        "src/a.lua",
        'local function f(a, b)\n  db:exec("DELETE FROM t WHERE id = " .. {x})\nend\n',
        "a",
        "b",
    ),
    # request-path-traversal
    (
        "request-path-traversal",
        "public/a.php",
        "<?php\nif ($ok) {\n  $x = file_get_contents($_GET[{x}]);\n}\n",
        "'a'",
        "'b'",
    ),
    ("request-path-traversal", "app/a.rb", "def show\n  File.read(params[{x}])\nend\n", ":a", ":b"),
    (
        "request-path-traversal",
        "src/A.cs",
        "class A {\n  string F() {\n    return File.ReadAllText(Request.Query[{x}]);\n  }\n}\n",
        '"a"',
        '"b"',
    ),
    # world-writable (the JS and Go sinks share the same reader)
    ("world-writable", "app/a.rb", "def f(a, b)\n  File.chmod(0777, {x})\nend\n", "a", "b"),
    ("world-writable", "src/a.c", "void f(char *a, char *b) {\n  chmod({x}, 0777);\n}\n", "a", "b"),
    (
        "world-writable",
        "app/a.php",
        "<?php\nfunction f($a, $b) {\n  chmod({x}, 0777);\n}\n",
        "$a",
        "$b",
    ),
    ("world-writable", "lib/a.ex", "def f(a, b) do\n  File.chmod({x}, 0o777)\nend\n", "a", "b"),
    (
        "world-writable",
        "lib/a.pl",
        "sub f {\n  my ($a, $b) = @_;\n  chmod 0777, {x};\n}\n",
        "$a",
        "$b",
    ),
    (
        "world-writable",
        "lib/a.pl",
        "sub f {\n  my ($a, $b) = @_;\n  chmod(0777, {x}) or die;\n}\n",
        "$a",
        "$b",
    ),
    (
        "world-writable",
        "src/a.js",
        "function f(a, b) {\n  fs.chmodSync({x}, 0o777);\n}\n",
        "a",
        "b",
    ),
]


def _reformat(text: str, line: int) -> str:
    """Re-indent line ``line`` and widen every space outside string literals."""
    lines = text.split("\n")
    out: list[str] = []
    quote = ""
    for c in lines[line - 1]:
        if quote:
            quote = "" if c == quote else quote
        elif c in "\"'`":
            quote = c
        out.append("  " if c == " " and not quote else c)
    lines[line - 1] = "    " + "".join(out)
    return "\n".join(lines)


def _sink_line(text: str) -> int:
    return next(i for i, line in enumerate(text.split("\n"), 1) if "{x}" in line)


@pytest.mark.parametrize(("rule", "path", "text", "old", "new"), SAME_LINE)
def test_rewritten_argument_on_an_existing_sink_line_is_reported_again(
    rule: str, path: str, text: str, old: str, new: str
) -> None:
    line = _sink_line(text)
    before = text.replace("{x}", old).replace("{{", "{").replace("}}", "}")
    after = text.replace("{x}", new).replace("{{", "{").replace("}}", "}")
    assert _lines(rule, path, before) == [line], "the sink is not reported when added"
    assert _lines(rule, path, after, before) == [line]


@pytest.mark.parametrize(("rule", "path", "text", "old", "new"), SAME_LINE)
def test_reformatted_sink_line_is_not_reported_again(
    rule: str, path: str, text: str, old: str, new: str
) -> None:
    line = _sink_line(text)
    before = text.replace("{x}", old).replace("{{", "{").replace("}}", "}")
    after = _reformat(before, line)
    assert after != before
    assert _lines(rule, path, after, before) == []


def _pad_brackets(text: str, line: int) -> str:
    """Pad every bracket on line ``line`` outside string literals with a space inside."""
    lines = text.split("\n")
    out: list[str] = []
    quote = ""
    for c in lines[line - 1]:
        if quote:
            quote = "" if c == quote else quote
            out.append(c)
        elif c in "\"'`":
            quote = c
            out.append(c)
        elif c in "([{":
            out.append(c + " ")
        elif c in ")]}":
            out.append(" " + c)
        else:
            out.append(c)
    lines[line - 1] = "".join(out)
    return "\n".join(lines)


def _filled(text: str, value: str) -> str:
    return text.replace("{x}", value).replace("{{", "{").replace("}}", "}")


PADDED = [
    case
    for case in SAME_LINE
    if _pad_brackets(_filled(case[2], case[3]), _sink_line(case[2])) != _filled(case[2], case[3])
]
"""The cases whose sink line has a bracket outside string literals."""


@pytest.mark.parametrize(("rule", "path", "text", "old", "new"), PADDED)
def test_brackets_padded_by_a_formatter_are_not_reported_again(
    rule: str, path: str, text: str, old: str, new: str
) -> None:
    line = _sink_line(text)
    before = _filled(text, old)
    assert _lines(rule, path, _pad_brackets(before, line), before) == []


@pytest.mark.parametrize(("rule", "path", "text", "old", "new"), PADDED)
def test_padded_brackets_with_a_changed_argument_are_reported(
    rule: str, path: str, text: str, old: str, new: str
) -> None:
    line = _sink_line(text)
    after = _pad_brackets(_filled(text, new), line)
    assert _lines(rule, path, after, _filled(text, old)) == [line]


# (rule, path, old, new, binding line, sink line)
BINDING = [
    (
        "shell-injection",
        "app/run.php",
        "<?php\nfunction f($dir) {\n  $cmd = 'ls';\n  system($cmd);\n}\n",
        "<?php\nfunction f($dir) {\n  $cmd = 'ls ' . $dir;\n  system($cmd);\n}\n",
        3,
        4,
    ),
    (
        "shell-injection",
        "app/run.rb",
        "def f(d)\n  cmd = 'ls'\n  system(cmd)\nend\n",
        'def f(d)\n  cmd = "ls #{d}"\n  system(cmd)\nend\n',
        2,
        3,
    ),
    (
        "shell-injection",
        "src/run.lua",
        "local function f(dir)\n  local cmd = 'ls'\n  os.execute(cmd)\nend\n",
        "local function f(dir)\n  local cmd = 'ls ' .. dir\n  os.execute(cmd)\nend\n",
        2,
        3,
    ),
    (
        "shell-injection",
        "src/run.c",
        'void f(char *d) {\n  char *cmd;\n  cmd = "ls";\n  system(cmd);\n}\n',
        "void f(char *d) {\n  char *cmd;\n  cmd = d;\n  system(cmd);\n}\n",
        3,
        4,
    ),
    (
        "shell-injection",
        "src/run.c",
        'void f(char *d) {\n  const char *cmd = "ls";\n  system(cmd);\n}\n',
        "void f(char *d) {\n  const char *cmd = d;\n  system(cmd);\n}\n",
        2,
        3,
    ),
    (
        "shell-injection",
        "src/run.cpp",
        'void f(const std::string &d) {\n  std::string cmd = "ls";\n  system(cmd.c_str());\n}\n',
        'void f(const std::string &d) {\n  std::string cmd = "ls " + d;\n'
        "  system(cmd.c_str());\n}\n",
        2,
        3,
    ),
    (
        "shell-injection",
        "scripts/run.ps1",
        "function F($d) {\n  $c = 'dir'\n  cmd /c $c\n}\n",
        'function F($d) {\n  $c = "dir $d"\n  cmd /c $c\n}\n',
        2,
        3,
    ),
    (
        "shell-injection",
        "app/run.rb",
        "def f(d)\n  cmd = 'ls'\n  out = `#{cmd}`\nend\n",
        'def f(d)\n  cmd = "ls #{d}"\n  out = `#{cmd}`\nend\n',
        2,
        3,
    ),
    (
        "eval",
        "app/calc.php",
        "<?php\nfunction f($x) {\n  $code = 'return 1;';\n  eval($code);\n}\n",
        "<?php\nfunction f($x) {\n  $code = 'return ' . $x . ';';\n  eval($code);\n}\n",
        3,
        4,
    ),
    (
        "eval",
        "app/calc.rb",
        "def f(x)\n  code = '1'\n  eval(code)\nend\n",
        'def f(x)\n  code = "1 + #{x}"\n  eval(code)\nend\n',
        2,
        3,
    ),
    (
        "xss-sink",
        "app/helpers/a.rb",
        "def f(a)\n  h = '<b>'\n  h.html_safe\nend\n",
        'def f(a)\n  h = "<b>#{a}</b>"\n  h.html_safe\nend\n',
        2,
        3,
    ),
    (
        "xss-sink",
        "src/A.cs",
        'class A {\n  object F(string a) {\n    var h = "<b>";\n    return Html.Raw(h);\n  }\n}\n',
        "class A {\n  object F(string a) {\n"
        '    var h = "<b>" + a;\n    return Html.Raw(h);\n  }\n}\n',
        3,
        4,
    ),
    (
        "xss-sink",
        "public/a.php",
        "<?php\nif ($ok) {\n  $q = 'all';\n  echo $q;\n}\n",
        "<?php\nif ($ok) {\n  $q = $_GET['q'];\n  echo $q;\n}\n",
        3,
        4,
    ),
    (
        "xss-sink",
        "public/a.php",
        "<?php\nif ($ok) {\n  $q = 'all';\n  echo \"Results for $q\";\n}\n",
        "<?php\nif ($ok) {\n  $q = $_GET['q'];\n  echo \"Results for $q\";\n}\n",
        3,
        4,
    ),
    (
        "sql-interpolation",
        "app/models/a.rb",
        "def f(name)\n  cond = 'active = 1'\n  User.where(cond)\nend\n",
        "def f(name)\n  cond = \"name = '#{name}'\"\n  User.where(cond)\nend\n",
        2,
        3,
    ),
    (
        "request-path-traversal",
        "public/a.php",
        "<?php\nif ($ok) {\n  $f = 'a.txt';\n  $x = file_get_contents($f);\n}\n",
        "<?php\nif ($ok) {\n  $f = $_GET['f'];\n  $x = file_get_contents($f);\n}\n",
        3,
        4,
    ),
    (
        "world-writable",
        "app/a.rb",
        "def f(p)\n  mode = 0644\n  File.chmod(mode, p)\nend\n",
        "def f(p)\n  mode = 0777\n  File.chmod(mode, p)\nend\n",
        2,
        3,
    ),
    (
        "world-writable",
        "src/a.c",
        "void f(char *p) {\n  int mode;\n  mode = 0644;\n  chmod(p, mode);\n}\n",
        "void f(char *p) {\n  int mode;\n  mode = 0777;\n  chmod(p, mode);\n}\n",
        3,
        4,
    ),
    (
        "world-writable",
        "src/a.js",
        "function f(p) {\n  const mode = 0o644;\n  fs.chmodSync(p, mode);\n}\n",
        "function f(p) {\n  const mode = 0o777;\n  fs.chmodSync(p, mode);\n}\n",
        2,
        3,
    ),
]


@pytest.mark.parametrize(("rule", "path", "old", "new", "line", "sink"), BINDING)
def test_changed_binding_of_an_unchanged_sink_is_reported_there(
    rule: str, path: str, old: str, new: str, line: int, sink: int
) -> None:
    findings = [f for f in _review(path, new, old).findings if f.rule == f"security/{rule}"]
    assert [f.line for f in findings] == [line]
    assert f"(sink on line {sink})" in findings[0].message


@pytest.mark.parametrize(
    ("rule", "path", "old", "new"),
    [
        (
            "shell-injection",
            "app/run.rb",
            "def f(d)\n  cmd = 'ls'\n  system(cmd)\nend\n",
            "def f(d)\n  cmd = 'ls -l'\n  system(cmd)\nend\n",
        ),
        (
            "shell-injection",
            "app/run.rb",
            "def f(d)\n  cmd = 'ls'\n  out = `#{cmd}`\nend\n",
            "def f(d)\n  cmd = 'ls -l'\n  out = `#{cmd}`\nend\n",
        ),
        (
            "eval",
            "app/calc.rb",
            "def f(x)\n  code = '1'\n  eval(code)\nend\n",
            "def f(x)\n  code = '2'\n  eval(code)\nend\n",
        ),
        (
            "xss-sink",
            "app/helpers/a.rb",
            "def f(a)\n  h = '<b>'\n  h.html_safe\nend\n",
            "def f(a)\n  h = '<i>'\n  h.html_safe\nend\n",
        ),
        (
            "world-writable",
            "app/a.rb",
            "def f(p)\n  mode = 0644\n  File.chmod(mode, p)\nend\n",
            "def f(p)\n  mode = 0640\n  File.chmod(mode, p)\nend\n",
        ),
        (
            "xss-sink",
            "public/a.php",
            "<?php\nif ($ok) {\n  $q = 'all';\n  echo $q;\n}\n",
            "<?php\nif ($ok) {\n  $q = htmlspecialchars($_GET['q']);\n  echo $q;\n}\n",
        ),
    ],
)
def test_binding_changed_to_another_safe_value_is_not_reported(
    rule: str, path: str, old: str, new: str
) -> None:
    assert _lines(rule, path, new, old) == []


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("app/helpers/a.rb", "def f\n  h = '<b>bold</b>'\n  h.html_safe\nend\n"),
        ("app/run.rb", "def f\n  dir = '/tmp'\n  out = `ls #{dir}`\nend\n"),
        ("lib/run.pl", "my $dir = '/tmp';\nmy $out = `ls $dir`;\n"),
    ],
)
def test_names_bound_only_to_literals_are_silent(path: str, text: str) -> None:
    findings = _review(path, text, None).findings
    assert [
        f.rule for f in findings if f.rule in ("security/xss-sink", "security/shell-injection")
    ] == []


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("app/helpers/a.rb", "def f(a)\n  h = a.to_s\n  h.html_safe\nend\n"),
        ("app/helpers/a.rb", "def f(a)\n  a.html_safe\nend\n"),
        ("app/helpers/a.rb", "def f(a)\n  render(a).html_safe\nend\n"),
        ("app/run.rb", "def f(dir)\n  out = `ls #{dir}`\nend\n"),
    ],
)
def test_names_bound_to_other_values_are_still_reported(path: str, text: str) -> None:
    findings = _review(path, text, None).findings
    assert [f.rule for f in findings if f.rule in ("security/xss-sink", "security/shell-injection")]


def test_evidence_names_the_argument_and_the_binding() -> None:
    old = "def f(d)\n  cmd = 'ls'\n  system(cmd)\nend\n"
    new = 'def f(d)\n  cmd = "ls #{d}"\n  system(cmd)\nend\n'
    findings = [
        f for f in _review("app/run.rb", new, old).findings if f.rule.startswith("security/")
    ]
    assert [f.evidence for f in findings] == [
        'system(interpolation via a variable): cmd = "ls #{d}"'
    ]
