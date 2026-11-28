"""Edge cases of the csharp pack beyond its examples."""

from __future__ import annotations

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _lines(text: str, rule: str, path: str = "src/App/A.cs", old: str | None = None) -> list:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


def _wrap(body: str) -> str:
    return "public sealed class A\n{\n    public void M()\n    {\n" + body + "    }\n}\n"


# --- async-void ---------------------------------------------------------------------


def test_async_void_handler_with_nullable_sender_and_split_parameters() -> None:
    text = (
        "public partial class P\n"
        "{\n"
        "    private async void OnTick(\n"
        "        object? sender,\n"
        "        ElapsedEventArgs e)\n"
        "    {\n"
        "        await RefreshAsync();\n"
        "    }\n"
        "}\n"
    )
    assert _lines(text, "csharp/async-void") == []


def test_async_void_local_function_is_reported() -> None:
    body = "        async void Fire() { await Task.Yield(); }\n        Fire();\n"
    assert _lines(_wrap(body), "csharp/async-void") == [5]


def test_async_void_modifier_after_async_and_override_before_it() -> None:
    text = (
        "public class P : Base\n"
        "{\n"
        "    public async static void Run() { await Task.Yield(); }\n"
        "    public override async void Start() { await Task.Yield(); }\n"
        "    public async Task Ok() { await Task.Yield(); }\n"
        "}\n"
    )
    assert _lines(text, "csharp/async-void") == [3]


def test_async_void_existing_debt_is_not_reported() -> None:
    old = "public class P\n{\n    public async void Run() { await A(); }\n}\n"
    new = old.replace("await A();", "await B();")
    assert _lines(new, "csharp/async-void", old=old) == []


def test_async_void_in_raw_and_verbatim_strings_is_ignored() -> None:
    body = (
        '        var a = @"public async void X() { }";\n'
        '        var b = """\n'
        "            async void Y() { }\n"
        '            """;\n'
    )
    assert _lines(_wrap(body), "csharp/async-void") == []


# --- blocking-wait ------------------------------------------------------------------


def test_blocking_wait_variants() -> None:
    body = (
        "        var a = LoadAsync().ConfigureAwait(false).GetAwaiter().GetResult();\n"
        "        var b = _client.SendAsync<Reply>(request)!.Result;\n"
        "        Task.WhenAll(work).Wait(TimeSpan.FromSeconds(5));\n"
        "        _pollTask.Wait(token);\n"
        "        var c = task.Result;\n"
        "        _gate.Wait();\n"
        "        var d = Compute().Result;\n"
        "        var e = await LoadAsync();\n"
        "        var f = LoadAsync().WaitAsync(token);\n"
    )
    assert _lines(_wrap(body), "csharp/blocking-wait") == [5, 6, 7, 8]


def test_blocking_wait_in_interpolation_hole_is_code() -> None:
    body = '        Log($"value {LoadAsync().Result}");\n'
    assert _lines(_wrap(body), "csharp/blocking-wait") == [5]


def test_blocking_wait_reported_when_only_the_call_line_changed() -> None:
    old = _wrap("        var r = Old(\n            x)\n            .Result;\n")
    new = _wrap("        var r = FetchAsync(\n            x)\n            .Result;\n")
    assert _lines(new, "csharp/blocking-wait", old=old) == [5]


def test_blocking_wait_skips_tests() -> None:
    body = "        var r = LoadAsync().Result;\n"
    assert _lines(_wrap(body), "csharp/blocking-wait", path="tests/App.Tests/ATests.cs") == []


# --- empty-catch --------------------------------------------------------------------


def test_empty_catch_removed_body_is_reported_at_the_deletion_point() -> None:
    old = _wrap(
        "        try { Run(); }\n"
        "        catch (IOException)\n"
        "        {\n"
        "            Log();\n"
        "        }\n"
    )
    new = _wrap("        try { Run(); }\n        catch (IOException)\n        {\n        }\n")
    assert _lines(new, "csharp/empty-catch", old=old) == [7]


def test_empty_catch_with_statement_or_rethrow_is_quiet() -> None:
    body = (
        "        try { Run(); } catch (Exception ex) { throw new AppException(ex); }\n"
        "        try { Run(); } catch { throw; }\n"
        "        try { Run(); } catch (Exception) { ; }\n"
    )
    assert _lines(_wrap(body), "csharp/empty-catch") == []


def test_empty_catch_escaped_identifier_is_not_a_keyword() -> None:
    body = "        @catch(x) { }\n"
    assert _lines(_wrap(body), "csharp/empty-catch") == []


# --- lock-on-this -------------------------------------------------------------------


def test_lock_on_this_member_and_interpolated_string() -> None:
    body = (
        "        lock (this.SyncRoot) { }\n"
        "        lock ( this ) { }\n"
        '        lock ($"k{id}") { }\n'
        "        lock (typeof (A)) { }\n"
    )
    assert _lines(_wrap(body), "csharp/lock-on-this") == [6, 7, 8]


def test_lock_on_this_crlf() -> None:
    text = _wrap("        lock (this) { }\n").replace("\n", "\r\n")
    assert _lines(text, "csharp/lock-on-this") == [5]


# --- not-implemented ----------------------------------------------------------------


def test_not_implemented_global_qualified_and_in_comment() -> None:
    body = (
        "        // throw new NotImplementedException();\n"
        "        throw new global::System.NotImplementedException();\n"
    )
    assert _lines(_wrap(body), "csharp/not-implemented") == [6]


def test_not_implemented_catch_of_the_type_is_quiet() -> None:
    body = "        try { Run(); } catch (NotImplementedException) { Fallback(); }\n"
    assert _lines(_wrap(body), "csharp/not-implemented") == []
