"""Edge cases of the ruby pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
RUBY_RULES = (
    "ruby/debugger",
    "ruby/dynamic-send",
    "ruby/kernel-open",
    "ruby/permit-all",
    "ruby/rescue-exception",
)


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _findings(text: str, rule: str, path: str = "app/a.rb", old: str | None = None) -> list:
    return [f for f in _review(F(path, old, text)).findings if f.rule == rule]


def _lines(text: str, rule: str, path: str = "app/a.rb", old: str | None = None) -> list:
    return [f.line for f in _findings(text, rule, path, old)]


def test_heredocs_percent_literals_and_comments_never_match() -> None:
    text = (
        "HELP = <<~TXT\n"
        "  binding.pry; byebug; Report.send(params[:x]); open(params[:f])\n"
        "  params.permit!\n"
        "  rescue Exception => e\n"
        "TXT\n"
        "WORDS = %w[debugger byebug open send]\n"
        "=begin\n"
        "binding.irb\n"
        "params[:k].constantize\n"
        "=end\n"
        "# rescue Exception\n"
    )
    for rule in RUBY_RULES:
        assert _lines(text, rule) == [], rule


def test_interpolated_params_in_a_string_are_code() -> None:
    text = 'Report.public_send("by_#{params[:kind]}")\n'
    assert _lines(text, "ruby/dynamic-send") == [1]


@pytest.mark.parametrize(
    "line",
    [
        "x = :debugger\n",
        "opts = { byebug: true }\n",
        "tool.debugger\n",
        "debugger = Debugger.new\n",
        "def byebug; end\n",
        "alias_method :debugger, :inspect\n",
        "binding.local_variable_get(:x)\n",
        "debugger&.stop\n",
    ],
)
def test_debugger_lookalikes_are_quiet(line: str) -> None:
    assert _lines(line, "ruby/debugger") == []


def test_debugger_with_arguments_and_semicolons() -> None:
    text = "x = 1; debugger(pre: 'info')\nbinding . pry\n"
    assert _lines(text, "ruby/debugger") == [1, 2]


def test_debugger_existing_on_an_edited_line_is_not_reported_again() -> None:
    old = "def a\n  binding.pry\nend\n"
    new = "def a\n  binding.pry \n  1\nend\n"
    assert _lines(new, "ruby/debugger", old=old) == []


@pytest.mark.parametrize(
    "line",
    [
        "@params.constantize\n",
        "other.params[:x].constantize\n",
        "send(:update, params[:x])\n",
        "Foo.send :bar, params\n",
        "def send(params); end\n",
        "call(params: x).constantize\n",
        "MODELS.fetch(params[:m]).constantize\n",
        "ALLOWED[params[:t]].safe_constantize\n",
        "Item.public_send(SCOPES.fetch(params[:s]))\n",
        "x = :send\n",
    ],
)
def test_dynamic_send_lookalikes_are_quiet(line: str) -> None:
    assert _lines(line, "ruby/dynamic-send") == []


def test_dynamic_send_request_params_and_safe_navigation() -> None:
    text = "request.params[:type]&.safe_constantize\nobj&.__send__(params[:m])\n"
    assert _lines(text, "ruby/dynamic-send") == [1, 2]


def test_dynamic_send_is_quiet_in_tests() -> None:
    text = "subject.send(params[:m])\n"
    assert _lines(text, "ruby/dynamic-send", path="spec/a_spec.rb") == []


def test_dynamic_send_multiline_arguments() -> None:
    text = "Report.public_send(\n  params.fetch(:kind),\n  user\n)\n"
    assert _lines(text, "ruby/dynamic-send") == [1]


def test_kernel_open_severity_levels() -> None:
    text = (
        "open(params[:file])\n"
        "open('|date')\n"
        'open("|#{cmd}")\n'
        "open(path)\n"
        "open url do |f| f.read end\n"
    )
    got = [(f.line, f.severity.value) for f in _findings(text, "ruby/kernel-open")]
    assert got == [(1, "error"), (2, "error"), (3, "error"), (4, "warning"), (5, "warning")]


@pytest.mark.parametrize(
    "line",
    [
        "File.open(path)\n",
        "Tempfile.open('x')\n",
        "x = :open\n",
        "state = { open: true }\n",
        "open = true\n",
        "door.open?\n",
        "open('config/settings.yml')\n",
        "open(File.expand_path('../VERSION', __dir__))\n",
        "open\n",
        "::Kernel.open?\n",
    ],
)
def test_kernel_open_lookalikes_are_quiet(line: str) -> None:
    assert _lines(line, "ruby/kernel-open") == []


def test_kernel_open_explicit_kernel_ignores_own_definition() -> None:
    text = (
        "class Store\n"
        "  def open(k); end\n"
        "  def go(x)\n"
        "    Kernel.open(x)\n"
        "    open(x)\n"
        "  end\n"
        "end\n"
    )
    assert _lines(text, "ruby/kernel-open") == [4]


def test_kernel_open_reopened_file_class_is_quiet() -> None:
    text = "class File\n  def self.atomic(path)\n    open(path, 'w')\n  end\nend\n"
    assert _lines(text, "ruby/kernel-open") == []


def test_permit_all_nested_and_multiline_receivers() -> None:
    text = (
        "a = params[:user].permit!\n"
        "b = params.require(:settings).fetch(:prefs, {}).permit!\n"
        "c = params\n"
        "  .require(:x)\n"
        "  .permit!\n"
        "d = filters.permit!\n"
        "e = @params.permit!\n"
    )
    assert _lines(text, "ruby/permit-all") == [1, 2, 5]


def test_rescue_exception_one_line_and_reraise_forms() -> None:
    text = (
        "begin; work; rescue Exception => e; log(e); end\n"
        "begin; work; rescue Exception; raise; end\n"
        "def a\n"
        "  work\n"
        "rescue Exception => e\n"
        "  notify(e)\n"
        "  exit 1\n"
        "end\n"
        "def b\n"
        "  work\n"
        "rescue Exception then nil\n"
        "end\n"
        "x = work rescue nil\n"
    )
    assert _lines(text, "ruby/rescue-exception") == [1, 11]


def test_rescue_exception_body_ends_at_the_dedent() -> None:
    text = (
        "def a\n  work\nrescue Exception => e\n  log(e)\nend\n\ndef b\n  raise ArgumentError\nend\n"
    )
    assert _lines(text, "ruby/rescue-exception") == [3]


def test_rescue_exception_quiet_in_tests() -> None:
    text = "begin\n  x\nrescue Exception\n  nil\nend\n"
    assert _lines(text, "ruby/rescue-exception", path="test/a_test.rb") == []


def test_kernel_open_uri_open_is_an_error_on_params_or_a_pipe_only() -> None:
    text = (
        "URI.open(params[:feed])\n"
        "URI.open('| id')\n"
        "URI.open(feed_url)\n"
        'URI.open("https://#{host}/feed.xml")\n'
        "::URI.open params.fetch(:u) do |io| io.read end\n"
        "OpenURI.open_uri(params[:u])\n"
    )
    got = [(f.line, f.severity.value) for f in _findings(text, "ruby/kernel-open")]
    assert got == [(1, "error"), (2, "error"), (5, "error")]


def test_kernel_open_uri_open_ignores_an_own_open_definition() -> None:
    text = "class Feed\n  def open(x); end\n  def load\n    URI.open(params[:u])\n  end\nend\n"
    assert _lines(text, "ruby/kernel-open") == [4]
