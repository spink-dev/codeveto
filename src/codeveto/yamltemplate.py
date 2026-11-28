"""Templated YAML (Helm chart templates) detection (SPEC 14.6).

A Helm chart's ``templates/`` files are Go templates that render to YAML, so
the YAML reader cannot read them. A file is a *YAML template* when all of
these hold (:func:`is_yaml_template`):

- its language is ``yaml``;
- its class is ``config`` (never ``workflow``, ``agent-config``,
  ``manifest``, ``lockfile`` or any other class);
- its path has a ``templates`` directory segment;
- its text holds a Go template action, ``{{`` ... ``}}`` (trim markers
  ``{{-``/``-}}`` included), outside YAML quoted scalars and comments
  (:func:`has_template_action`).

For such a file ``FileContext``'s YAML helpers return an empty reading (no
document, no syntax problem) and its coverage is ``partial`` with the benign
reason :data:`REASON_YAML_TEMPLATE`. Every rule that reads text still runs.
"""

from __future__ import annotations

__all__ = ["REASON_YAML_TEMPLATE", "has_template_action", "is_yaml_template"]

REASON_YAML_TEMPLATE = "yaml template"
"""Coverage reason of a YAML template; benign (SPEC 14.6)."""

_TEMPLATES_SEGMENT = "templates"
_BLANK = frozenset(" \t\r\n")
_INDICATORS = frozenset("-?:")
_FLOW_OPENERS = frozenset("[{,")
_PROPERTIES = frozenset("!&")


def is_yaml_template(path: str, language: str, file_class: str, text: str | None) -> bool:
    """Is this side of a file a YAML template (every condition of SPEC 14.6)?"""
    if language != "yaml" or file_class != "config" or not text:
        return False
    if _TEMPLATES_SEGMENT not in path.split("/")[:-1]:
        return False
    return has_template_action(text)


def has_template_action(text: str) -> bool:
    """Does ``text`` hold a Go template action outside YAML quoted scalars and comments?

    One forward pass, linear in the length of ``text``: comments (``#`` at
    the start of a line or after a blank) are skipped to the end of the line,
    and a ``'...'`` (``''`` escape) or ``"..."`` (backslash escape) quoted
    scalar is skipped to its closing quote, across lines. A quote opens a
    quoted scalar only where YAML starts a node (the start of a line, after
    ``-``, ``?`` or ``:`` followed by a blank, after ``[``, ``{`` or ``,``,
    after a tag or anchor), so an apostrophe inside a plain scalar
    (``it's``) is text. An unterminated quoted scalar hides the rest of the
    file. ``{{`` right after ``$`` is a GitHub-style ``${{ ... }}``
    expression, not an action. An action needs a ``}}`` somewhere after its
    ``{{``.
    """
    text = text.removeprefix("\ufeff")
    if "{{" not in text:
        return False
    n = len(text)
    i = 0
    prev = "\n"
    node_start = True  # may a quoted scalar start here?
    while i < n:
        c = text[i]
        if c == "\n":
            node_start = True
        elif c in _BLANK:
            pass
        elif c == "#" and prev in _BLANK:
            end = text.find("\n", i)
            if end < 0:
                return False
            i = end
            continue  # the line break is read next
        elif c == "{" and text.startswith("{", i + 1) and prev != "$":
            return text.find("}}", i + 2) >= 0
        elif c in "'\"" and node_start:
            end = _quote_end(text, i)
            if end < 0:
                return False
            i = end + 1
            prev = c
            node_start = False
            continue
        elif c in _FLOW_OPENERS or (c in _INDICATORS and (i + 1 == n or text[i + 1] in _BLANK)):
            node_start = True
        elif c in _PROPERTIES and node_start:
            while i < n and text[i] not in _BLANK:
                i += 1
            prev = text[i - 1]
            continue  # a quoted scalar may follow the tag or anchor
        else:
            node_start = False
        prev = c
        i += 1
    return False


def _quote_end(text: str, start: int) -> int:
    """Index of the quote closing the quoted scalar opened at ``start``, or -1."""
    n = len(text)
    if text[start] == "'":
        i = start + 1
        while True:
            i = text.find("'", i)
            if i < 0:
                return -1
            if i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            return i
    i = start + 1
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i
        else:
            i += 1
    return -1
