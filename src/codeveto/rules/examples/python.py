"""Examples for the python pack."""

from codeveto.rules.base import bad, good
from codeveto.rules.python import NEWEST_PYTHON as NEWEST

# Only the newest supported Python reports parse failures (SPEC 6.5); on older
# interpreters these bad examples make coverage partial and report nothing.

EXAMPLES = {
    "python/syntax-error": [
        bad(
            "src/geometry.py",
            "def area(width, height):\n    return (width * height  # expect\n",
            old="def area(width, height):\n    return width * height\n",
            note="An unclosed parenthesis on a changed line.",
            min_python=NEWEST,
        ),
        bad(
            "src/flags.py",
            "def enabled(flag):\n    if flag:  # expect\n    return False\n",
            old="def enabled(flag):\n    if flag:\n        return True\n    return False\n",
            note="Deleting the only statement of a block breaks the file; the hit sits at the "
            "deletion point.",
            min_python=NEWEST,
        ),
        bad(
            "src/setup_hooks.py",
            "def install():\n    pass\nreturn True  # expect\n",
            old="def install():\n    return True\n",
            note="The parser accepts this, the compiler rejects 'return' outside a function.",
            min_python=NEWEST,
        ),
        good(
            "src/geometry.py",
            "def area(width: float, height: float) -> float:\n    return width * height\n",
            old="def area(width, height):\n    return width * height\n",
        ),
        good(
            "src/legacy.py",
            "def broken(:\n    return 2\n",
            old="def broken(:\n    return 1\n",
            note="The old side already failed to parse: coverage is partial, nothing is reported.",
        ),
        good(
            "docs/conf.py",
            "project = 'demo'\nextensions = [\n",
            old="project = 'demo'\n",
            note="Language bug-pattern rules do not run on docs files.",
        ),
        good(
            "src/vectors.py",
            "type Vector = list[float]\n\n\ndef first[T](items: list[T]) -> T:\n"
            "    return items[0]\n",
            note="Python 3.12 syntax: older interpreters only make coverage partial.",
        ),
    ],
}
