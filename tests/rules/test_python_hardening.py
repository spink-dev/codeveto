"""Recall fixes of python/debugger (2.47) and python/missing-raise (2.56)."""

from __future__ import annotations

import pytest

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


def _lines(text: str, rule: str, path: str = "app/x.py") -> list[int]:
    return [f.line for f in _review(F(path, None, text)).findings if f.rule == rule]


DEBUG = "python/debugger"
RAISE = "python/missing-raise"


@pytest.mark.parametrize(
    "text",
    [
        "import IPython\n\ndef f():\n    IPython.embed()\n",
        "from IPython.terminal.embed import embed as shell\n\ndef f():\n    shell()\n",
        "from code import interact\n\ndef f():\n    interact()\n",
        "import debugpy as dbg\n\ndef f():\n    dbg.wait_for_client()\n",
        "import pydevd_pycharm\n\ndef f():\n    pydevd_pycharm.settrace('localhost', port=1)\n",
        "import sys\n\ndef f():\n    sys.breakpointhook()\n",
        "from pdb import Pdb\n\ndef f():\n    Pdb().set_trace()\n",
        "import ipdb\n\ndef f():\n    ipdb.Pdb().set_trace()\n",
        "import os\n\ndef f():\n    if os.environ.get('DEBUG') or 1:\n        breakpoint()\n",
    ],
)
def test_more_debuggers(text: str) -> None:
    assert _lines(text, DEBUG) == [text.count("\n")]


@pytest.mark.parametrize(
    "text",
    [
        "import code\n\ndef f(src):\n    return code.compile_command(src)\n",
        "def f(code):\n    code.interact()\n",
        "import sys\n\ndef f():\n    sys.breakpointhook = None\n    return sys.exit(0)\n",
        "import debugpy\n\ndef f(args):\n    if args.debug:\n        debugpy.listen(5678)\n",
        "import os\n\ndef f():\n    if os.environ.get('DEBUG') or False:\n        breakpoint()\n",
        "class Shell:\n    def embed(self):\n        pass\n\ndef f(s):\n    s.embed()\n",
        "def f():\n    embed()\n",
    ],
)
def test_not_debuggers(text: str) -> None:
    assert _lines(text, DEBUG) == []


@pytest.mark.parametrize(
    "text",
    [
        "from django.http import Http404\n\ndef f(o):\n    if o is None:\n        Http404()\n",
        "from rest_framework.exceptions import Throttled\n\ndef f():\n    Throttled()\n",
        "import werkzeug.exceptions as wexc\n\ndef f():\n    wexc.NotFound()\n",
        "from pyramid import httpexceptions as hx\n\ndef f():\n    hx.HTTPForbidden()\n",
    ],
)
def test_framework_exceptions(text: str) -> None:
    assert _lines(text, RAISE) == [text.count("\n")]


@pytest.mark.parametrize(
    "text",
    [
        "def f(Forbidden):\n    Forbidden()\n",
        "from x import Conflict\n\ndef Conflict():\n    pass\n\ndef f():\n    Conflict()\n",
        "from django.http import Http404\n\ndef f():\n    raise Http404()\n",
        "import pytest\nfrom django.http import Http404\n\ndef test_f():\n"
        "    with pytest.raises(TypeError):\n        Http404(1, 2, 3)\n",
    ],
)
def test_framework_names_not_reported(text: str) -> None:
    assert _lines(text, RAISE) == []
