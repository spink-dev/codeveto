"""Engine hardening against hostile changes: regressions for findings a change could hide.

Each test names the way a change slipped a finding (or a secret) past the
engine before the fix. Credential-shaped values are assembled from the
deterministic material in ``codeveto.rules.examples.secrets``; none is real.
"""

from __future__ import annotations

from codeveto.engine import DefaultPolicy, EngineResult, Verdict, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.base import LINE_WINDOW_OVERLAP, MAX_LINE_CHARS, line_windows
from codeveto.rules.examples import secrets as ex

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy())


def _visible(result: EngineResult) -> str:
    return "\n".join(
        part or "" for f in result.findings for part in (f.message, f.evidence, f.snippet)
    )


# --- Long lines: a match across a window edge ------------------------------------------


def test_every_stretch_shorter_than_the_overlap_lies_inside_a_window_away_from_cut_edges() -> None:
    size = 3 * MAX_LINE_CHARS + 123
    line = "".join(chr(0x61 + i % 26) for i in range(size))
    windows = list(line_windows(line))
    length = LINE_WINDOW_OVERLAP - 1
    starts = set(range(0, size - length + 1, 7))
    for w in windows:
        for edge in (w.offset, w.offset + len(w) - length):
            starts.update(s for s in range(edge - 2, edge + 3) if 0 <= s <= size - length)
    for start in sorted(starts):
        end = start + length
        assert any(
            w.offset <= start
            and end <= w.offset + len(w)
            and (w.at_line_start or w.offset < start)
            and (w.at_line_end or end < w.offset + len(w))
            for w in windows
        ), start


def test_url_credentials_across_a_window_edge_still_veto() -> None:
    # A 289-character URL whose password ends past a window's end and whose
    # scheme starts just before the next window: with a 256-character overlap
    # neither window held the whole match, and the review came back clear.
    password = "ya29." + ex.material("oauth", 230, ex.URLSAFE)
    url = f"https://oauth2accesstoken:{password}@us-docker.pkg.dev/proj/repo"
    assert len(url) > 256
    edges = {MAX_LINE_CHARS - 256} | {
        w.offset for w in line_windows("x" * 3 * MAX_LINE_CHARS) if w.offset
    }
    for edge in sorted(edges):
        for start in (edge - 1, edge - len(url) // 2):
            prefix = "a=1;" * ((start - len('var u="')) // 4)
            prefix += "b" * (start - len('var u="') - len(prefix))
            line = prefix + f'var u="{url}";' + "c=2;" * 1500
            assert line.index("https://") == start
            result = _review(FileChange.from_texts("web/dist/app.js", None, line + "\n"))
            rules = [f.rule for f in result.findings]
            assert result.verdict is Verdict.VETOED and "secrets/url-credentials" in rules, start
            assert password not in _visible(result)
