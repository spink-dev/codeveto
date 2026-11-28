"""Edge cases of the scala pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
SRC = "core/src/main/scala/shop/A.scala"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _lines(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[int]:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


# --- await-result -----------------------------------------------------------------------


def test_await_result_forms() -> None:
    text = (
        "val a = Await.result(f, 1.second)\n"
        "val b = scala.concurrent.Await.result(f, Duration.Inf)\n"
        "val c = Await\n"
        "  .result(f, 5.seconds)\n"
    )
    assert _lines(text, "scala/await-result") == [1, 2]


def test_await_result_in_text_and_other_names_is_quiet() -> None:
    text = (
        "// Await.result(f, 1.second)\n"
        'val s = "Await.result(f)"\n'
        'val t = s"never ${"Await.result"} here"\n'
        "val r = MyAwait.result(f)\n"
        "val q = Await.ready(f, 1.second)\n"
        "val p = f.result\n"
    )
    assert _lines(text, "scala/await-result") == []


@pytest.mark.parametrize(
    "path",
    [
        "core/src/test/scala/shop/ASpec.scala",
        "core/src/it/scala/shop/AIntegration.scala",
        "testkit/src/main/scala/shop/TestServer.scala",
        "shop-testkit/src/main/scala/shop/Probe.scala",
        "bench/src/main/scala/shop/Bench.scala",
        "core/src/main/scala/shop/ATest.scala",
    ],
)
def test_await_result_quiet_in_test_code(path: str) -> None:
    assert _lines("val a = Await.result(f, 1.second)\n", "scala/await-result", path) == []


def test_await_result_existing_debt_is_not_reported() -> None:
    old = "object A {\n  val a = Await.result(f, 1.second)\n}\n"
    new = "object A {\n  val a = Await.result(f, 2.seconds)\n}\n"
    assert _lines(new, "scala/await-result", old=old) == []


# --- option-get -------------------------------------------------------------------------


def test_option_get_forms() -> None:
    text = (
        "val a = opt.get\n"
        "val b = users.find(id).get.email\n"
        "val c = xs.headOption.get\n"
        "val d = Try(parse(s)).get\n"
        'val e = s"${opt.get}"\n'
    )
    assert _lines(text, "scala/option-get") == [1, 2, 3, 4, 5]


def test_option_get_near_misses_are_quiet() -> None:
    text = (
        'val a = map.get("k")\n'
        'val b = config.get[String]("app.name")\n'
        "val c = opt.getOrElse(0)\n"
        "val d = counterRef.get\n"
        "val e = new CookieSignerProvider(SecretConfiguration()).get\n"
        "val f = keys.flatMap(index.get)\n"
        "def get: Int = 1\n"
        "// opt.get\n"
        'val g = "opt.get"\n'
        "val h = opt.get()\n"
    )
    assert _lines(text, "scala/option-get") == []


def test_option_get_quiet_in_tests() -> None:
    path = "core/src/test/scala/shop/ASpec.scala"
    assert _lines("val a = opt.get\n", "scala/option-get", path) == []


def test_option_get_existing_debt_is_not_reported() -> None:
    old = "object A {\n  val a = opt.get\n}\n"
    new = "object A {\n  val a = opt.get // the value is set in init\n}\n"
    assert _lines(new, "scala/option-get", old=old) == []
