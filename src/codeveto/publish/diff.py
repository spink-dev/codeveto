"""Changed lines of a pull request, from the forge's own diff (SPEC 10.4).

``publish`` keeps only findings on lines the pull request changes, as the
forge sees the change: added lines (new side) and removed lines (old side)
per file. A file the forge lists without a patch (binary, or too large for
the API) is ``known = False``: its findings stay in the summary and the
annotations but never become inline comments, since no line of it can be
checked. A file the forge does not list at all drops every finding on it.

Two sources: the ``patch`` field of GitHub's ``GET /pulls/{n}/files``
entries (:func:`from_github_files`), and a whole unified diff such as
Forgejo's ``GET /pulls/{n}.diff`` (:func:`parse_unified`). Hunks are read by
their line counts, so a removed line that starts with ``--`` is never taken
for a file header.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

__all__ = ["FileLines", "from_github_files", "parse_hunks", "parse_unified", "placement"]

_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


@dataclass(slots=True)
class FileLines:
    """The changed lines of one file of a pull request."""

    path: str
    added: set[int] = field(default_factory=set)
    deleted: set[int] = field(default_factory=set)
    known: bool = True


def _hunk_lines(lines: list[str], start: int, header: re.Match[str], out: FileLines) -> int:
    old, new = int(header.group(1)), int(header.group(3))
    old_left = int(header.group(2)) if header.group(2) is not None else 1
    new_left = int(header.group(4)) if header.group(4) is not None else 1
    i = start
    while i < len(lines) and (old_left > 0 or new_left > 0):
        line = lines[i]
        i += 1
        if line.startswith("\\"):
            continue  # "\ No newline at end of file"
        tag = line[:1]
        if tag == "+":
            out.added.add(new)
            new += 1
            new_left -= 1
        elif tag == "-":
            out.deleted.add(old)
            old += 1
            old_left -= 1
        else:  # context (" " or an empty line some tools strip to "")
            old += 1
            new += 1
            old_left -= 1
            new_left -= 1
    while i < len(lines) and lines[i].startswith("\\"):
        i += 1
    return i


def parse_hunks(patch: str, path: str = "") -> FileLines:
    """The changed lines of one file's hunks (a GitHub ``patch`` field)."""
    out = FileLines(path)
    lines = patch.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        match = _HUNK.match(lines[i])
        if match is None:
            i += 1
            continue
        i = _hunk_lines(lines, i + 1, match, out)
    return out


def from_github_files(entries: Iterable[Any]) -> dict[str, FileLines]:
    """``path -> FileLines`` from ``GET /pulls/{n}/files`` entries (bad entries are skipped)."""
    files: dict[str, FileLines] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        path = entry.get("filename")
        if not isinstance(path, str) or not path:
            continue
        patch = entry.get("patch")
        if isinstance(patch, str) and patch:
            files[path] = parse_hunks(patch, path)
        else:
            files[path] = FileLines(path, known=False)
    return files


def _unquote(raw: str) -> str:
    """A path as Git prints it: C-quoted (``"a\\303\\251"``) or plain."""
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        return raw
    body = raw[1:-1]
    out = bytearray()
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 == len(body):
            out += ch.encode("utf-8", "surrogateescape")
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in _ESCAPES:
            out.append(_ESCAPES[nxt])
            i += 2
        elif re.fullmatch(r"[0-7]{3}", body[i + 1 : i + 4]):
            out.append(int(body[i + 1 : i + 4], 8) & 0xFF)
            i += 4
        else:
            out += nxt.encode("utf-8", "surrogateescape")
            i += 2
    return out.decode("utf-8", "surrogateescape")


def _strip_prefix(raw: str) -> str | None:
    path = _unquote(raw.split("\t", 1)[0] if not raw.startswith('"') else raw)
    if path == "/dev/null":
        return None
    return path[2:] if path[:2] in ("a/", "b/") else path


def _header_path(header: str) -> str | None:
    rest = header[len("diff --git ") :]
    if rest.startswith('"'):
        end = rest.find('" ', 1)
        while end != -1 and rest[end - 1] == "\\":
            end = rest.find('" ', end + 1)
        new = rest[end + 2 :] if end != -1 else ""
        return _strip_prefix(new) if new else None
    # "a/<p> b/<p>": the two halves are equal for anything but a rename.
    half = (len(rest) - 1) // 2
    if len(rest) % 2 == 1 and rest[half] == " " and rest[:half][2:] == rest[half + 1 :][2:]:
        return rest[half + 1 :][2:]
    return None


def parse_unified(text: str) -> dict[str, FileLines]:
    """``path -> FileLines`` from a whole unified Git diff (``diff --git`` sections)."""
    files: dict[str, FileLines] = {}
    lines = text.replace("\r\n", "\n").split("\n")
    current: FileLines | None = None
    old_path: str | None = None
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("diff --git "):
            path = _header_path(line)
            current = FileLines(path or "", known=False)
            if path:
                files[path] = current
            old_path = None
            i += 1
            continue
        if current is None:
            i += 1
            continue
        if line.startswith("rename to "):
            path = _unquote(line[len("rename to ") :])
            files.pop(current.path, None)
            current.path = path
            files[path] = current
        elif line.startswith("--- "):
            old_path = _strip_prefix(line[4:])
        elif line.startswith("+++ "):
            path = _strip_prefix(line[4:]) or old_path
            if path and path != current.path:
                files.pop(current.path, None)
                current.path = path
                files[path] = current
            current.known = True
        else:
            match = _HUNK.match(line)
            if match is not None:
                current.known = True
                i = _hunk_lines(lines, i + 1, match, current)
                continue
        i += 1
    files.pop("", None)
    return files


def placement(finding: Mapping[str, Any], files: Mapping[str, FileLines]) -> str | None:
    """Where a finding may be published: ``"inline"``, ``"summary"`` or ``None`` (dropped).

    ``inline``: on a changed line of a file whose patch is known; ``summary``:
    a whole-file finding on a listed file, or any finding on a listed file
    without a patch; ``None``: the file is not in the pull request, or the
    line is not one it changes.
    """
    entry = files.get(finding["path"])
    if entry is None:
        return None
    line = finding["line"]
    if line is None or not entry.known:
        return "summary"
    lines = entry.deleted if finding["side"] == "old" else entry.added
    return "inline" if line in lines else None
