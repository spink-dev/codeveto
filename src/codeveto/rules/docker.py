"""Docker pack (SPEC 6.1, 6.5): Dockerfile and Containerfile patterns.

Instructions come from ``FileContext.statements()`` (continuation-joined,
heredoc bodies inside their ``RUN``), so a heredoc line that looks like an
instruction is never read as one. Arguments are split into words by
:func:`_words`, which follows Docker's quoting and drops the escape
character at line ends and comment lines inside a continuation. The ``RUN``
commands themselves are read by the shell pack (``shell/rm-rf-variable``).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from codeveto import jsonsafe, lexers, statements
from codeveto.rules.base import FileContext, Hit, rule
from codeveto.statements import Statement

_KEYWORD = re.compile(r"[ \t]*([A-Za-z]{1,20})")


@dataclass(frozen=True, slots=True)
class _Word:
    start: int  # offset in the statement's text
    end: int
    value: str  # quotes removed


@dataclass(frozen=True, slots=True)
class _Instruction:
    keyword: str
    words: tuple[_Word, ...]
    args: str  # the argument text, lines joined with spaces
    statement: Statement


def _words(text: str, start: int, esc: str) -> tuple[list[_Word], str]:
    """Words of ``text[start:]`` and the joined argument text.

    Lines after the first that are comments are dropped; an ``esc`` at the
    end of a line joins it with the next as whitespace.
    """
    words: list[_Word] = []
    joined: list[str] = []
    pos = start
    first = True
    while pos <= len(text):
        nl = text.find("\n", pos)
        line_end = len(text) if nl < 0 else nl
        line = text[pos:line_end].rstrip("\r")
        content_end = pos + len(line.rstrip(" \t"))
        if not first and line.lstrip(" \t").startswith("#"):
            pos = line_end + 1
            if nl < 0:
                break
            continue
        if content_end > pos and text[content_end - 1] == esc:
            content_end -= 1
        joined.append(text[pos:content_end])
        _split_line(text, pos, content_end, esc, words)
        first = False
        if nl < 0:
            break
        pos = nl + 1
    return words, " ".join(joined).strip()


def _split_line(text: str, i: int, end: int, esc: str, out: list[_Word]) -> None:
    while i < end:
        if text[i] in " \t":
            i += 1
            continue
        start = i
        value: list[str] = []
        while i < end and text[i] not in " \t":
            c = text[i]
            if c in "\"'":
                j = i + 1
                while j < end and text[j] != c:
                    if text[j] == esc and c == '"' and j + 1 < end:
                        j += 1
                    value.append(text[j])
                    j += 1
                i = min(j + 1, end)
                continue
            if c == esc and i + 1 < end:
                value.append(text[i + 1])
                i += 2
                continue
            value.append(c)
            i += 1
        out.append(_Word(start, i, "".join(value)))


def _instructions(stmts: tuple[Statement, ...], esc: str) -> list[_Instruction]:
    out: list[_Instruction] = []
    for stmt in stmts:
        m = _KEYWORD.match(stmt.text)
        if m is None:
            continue
        keyword = m.group(1).upper()
        words, args = _words(stmt.text, m.end(), esc)
        if keyword == "ONBUILD" and words:
            continue  # runs in a child image's build, not this one
        out.append(_Instruction(keyword, tuple(words), args, stmt))
    return out


def _parse(ctx: FileContext) -> list[_Instruction]:
    text = ctx.new_text
    if not text:
        return []
    return _instructions(ctx.statements(), lexers.docker_escape(text))


def _parse_text(text: str | None, path: str) -> list[_Instruction]:
    if not text:
        return []
    result = lexers.lex(text, "dockerfile", path=path)
    stmts = statements.split(text, "dockerfile", result, lexers.mask(text, result), path=path)
    return _instructions(stmts, lexers.docker_escape(text))


def _position(ins: _Instruction, offset: int, ctx: FileContext) -> tuple[int, int]:
    return ctx.line_index.position(ins.statement.start + offset)


# --- docker/secret-in-env -----------------------------------------------------------

_SECRET_LAST = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pass",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
        "privatekey",
        "secretkey",
        "accesskey",
    }
)
_SECRET_PAIRS = frozenset(
    {
        ("api", "key"),
        ("private", "key"),
        ("secret", "key"),
        ("access", "key"),
        ("auth", "key"),
        ("signing", "key"),
        ("encryption", "key"),
        ("master", "key"),
        ("client", "secret"),
    }
)
_PLACEHOLDERS = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "replaceme",
        "replace_me",
        "replace-me",
        "placeholder",
        "dummy",
        "example",
        "todo",
        "none",
        "null",
        "nil",
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "unset",
        "disabled",
        "redacted",
    }
)
_NAME_SPLIT = re.compile(r"[^A-Za-z0-9]+")


def secret_name(name: str) -> bool:
    """Does an ENV/ARG name say it holds a secret (``DB_PASSWORD``, ``NPM_TOKEN``)?"""
    tokens = [t for t in _NAME_SPLIT.split(name.lower()) if t]
    if not tokens:
        return False
    if tokens[-1] in _SECRET_LAST:
        return True
    return len(tokens) >= 2 and (tokens[-2], tokens[-1]) in _SECRET_PAIRS


def literal_secret(value: str) -> bool:
    """Is ``value`` a literal that could be a real secret (not a reference or placeholder)?"""
    v = value.strip()
    lower = v.lower()
    if not v or "$" in v or lower in _PLACEHOLDERS:
        return False
    if v.startswith(("/", "./", "~/")):
        return False  # a path to a mounted secret, not the secret
    if v.startswith("<") and v.endswith(">"):
        return False
    if lower.startswith(("your_", "your-", "<your")):
        return False
    if len(set(v)) == 1:
        return False  # xxxx, ****
    return not (v.isdigit() and len(v) <= 4)


def _env_pairs(ins: _Instruction) -> Iterator[tuple[str, _Word | None, int, int, str]]:
    """``(name, word, value start, value end, value)`` of each ENV/ARG definition."""
    words = ins.words
    if not words:
        return
    if ins.keyword == "ENV" and "=" not in words[0].value:
        # Legacy form: ENV NAME the rest of the line.
        if len(words) >= 2:
            value = " ".join(w.value for w in words[1:])
            yield words[0].value, words[0], words[1].start, words[-1].end, value
        return
    for word in words:
        name, eq, value = word.value.partition("=")
        if not eq:
            continue
        start = ins.statement.text.find("=", word.start, word.end) + 1
        end = word.end
        quote = ins.statement.text[start : start + 1]
        if quote in ("'", '"') and end - start >= 2 and ins.statement.text[end - 1] == quote:
            start, end = start + 1, end - 1
        yield name, word, start, end, value


def _redact(
    ctx: FileContext, ins: _Instruction, start: int, end: int
) -> tuple[tuple[int, int, int | None], ...]:
    spans: list[tuple[int, int, int | None]] = []
    abs_start = ins.statement.start + start
    abs_end = ins.statement.start + end
    index = ctx.line_index
    line, col = index.position(abs_start)
    last_line, last_col = index.position(max(abs_end - 1, abs_start))
    if line == last_line:
        return ((line, col, last_col + 1),)
    spans.append((line, col, None))
    for mid in range(line + 1, last_line):
        spans.append((mid, 1, None))
    spans.append((last_line, 1, last_col + 1))
    return tuple(spans)


@rule(
    id="docker/secret-in-env",
    severity="error",
    title="Secret written into the image with ENV or ARG",
    languages={"dockerfile"},
    rationale=(
        "ENV values are stored in the image config and ARG values in its build history, "
        "so anyone who can pull the image can read them. Reported when the name ends in "
        "a secret word (PASSWORD, TOKEN, SECRET, API_KEY, PRIVATE_KEY...) and the value "
        "is a literal; `${VAR}` references, empty values, paths to mounted secrets and "
        "placeholders such as `changeme` are not reported."
    ),
    hint="Pass secrets at build time with RUN --mount=type=secret, or at run time.",
    tags={"docker", "security", "secrets", "cwe-798"},
)
def secret_in_env(ctx: FileContext) -> Iterator[Hit]:
    """``ENV DB_PASSWORD=literal`` and ``ARG NPM_TOKEN=literal``."""
    for ins in _parse(ctx):
        if ins.keyword not in ("ENV", "ARG"):
            continue
        for name, _, start, end, value in _env_pairs(ins):
            if not secret_name(name) or not literal_secret(value) or end <= start:
                continue
            line, column = _position(ins, start, ctx)
            yield Hit(
                line,
                column=column,
                message=f"{ins.keyword} {name[:80]} holds a literal secret",
                evidence=f"{ins.keyword} {name[:80]}={value[:200]}",
                redact=_redact(ctx, ins, start, end),
            )


# --- docker/latest-tag --------------------------------------------------------------


def _from_parts(ins: _Instruction) -> tuple[_Word | None, str | None]:
    """The image word of a FROM and its ``AS`` stage name."""
    words = [w for w in ins.words if not w.value.startswith("--")]
    image = words[0] if words else None
    stage = None
    if len(words) >= 3 and words[1].value.lower() == "as":
        stage = words[2].value.lower()
    return image, stage


def _tag(image: str) -> str | None:
    """The tag of an image reference (``None`` without one); digests return ``@``."""
    if "@" in image:
        return "@"
    last = image.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else None


@rule(
    id="docker/latest-tag",
    severity="warning",
    title="Base image not pinned to a version",
    languages={"dockerfile"},
    rationale=(
        "FROM without a tag, or with `:latest`, builds on whatever the registry serves "
        "that day, so builds are not reproducible and a compromised or breaking upstream "
        "image flows in unreviewed. Digests (`@sha256:...`), earlier build stages, "
        "`scratch` and image names built from ARG variables are not reported."
    ),
    hint="Pin a version tag, ideally with its digest: image:1.2.3@sha256:...",
    tags={"docker", "supply-chain", "reproducibility"},
)
def latest_tag(ctx: FileContext) -> Iterator[Hit]:
    """``FROM image`` and ``FROM image:latest``."""
    stages: set[str] = set()
    for ins in _parse(ctx):
        if ins.keyword != "FROM":
            continue
        image, stage = _from_parts(ins)
        if image is not None:
            ref = image.value
            lower = ref.lower()
            tag = _tag(ref)
            if not (lower in stages or lower == "scratch" or "$" in ref or tag == "@") and (
                tag is None or tag == "latest"
            ):
                line, column = _position(ins, image.start, ctx)
                what = "uses :latest" if tag else "has no tag (defaults to :latest)"
                yield Hit(
                    line,
                    column=column,
                    message=f"Base image {ref[:120]} {what}",
                    evidence=f"FROM {ref[:200]}",
                )
        if stage is not None:
            stages.add(stage)


# --- docker/root-user ---------------------------------------------------------------

_ROOT = frozenset({"root", "0"})
_NONROOT_TAG = re.compile(r"non-?root|rootless", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class _Final:
    root: bool
    from_line: int
    end_line: int
    user_line: int | None  # the USER root line that decides it, if any


def _final_stage(instructions: list[_Instruction]) -> _Final | None:
    """Whether the last stage runs as root, following ``FROM <earlier stage>``."""
    users: dict[str, bool] = {}  # stage name -> runs as root
    current: tuple[bool, int, int | None] | None = None
    from_line = end_line = 0
    last_stage: str | None = None
    for ins in instructions:
        end_line = ins.statement.end_line
        if ins.keyword == "FROM":
            image, stage = _from_parts(ins)
            ref = image.value if image is not None else ""
            tag = _tag(ref) or ""
            root = users[ref.lower()] if ref.lower() in users else not _NONROOT_TAG.search(tag)
            current = (root, ins.statement.start_line, None)
            from_line = ins.statement.start_line
            if stage is not None:
                users[stage] = root
            last_stage = stage
        elif ins.keyword == "USER" and current is not None and ins.words:
            user = ins.words[0].value.split(":", 1)[0].lower()
            # A user chosen at build time ($APP_USER) is not reported.
            root = "$" not in user and user in _ROOT
            current = (root, current[1], ins.statement.start_line if root else None)
            if last_stage is not None:
                users[last_stage] = root
    if current is None:
        return None
    return _Final(current[0], from_line, end_line, current[2])


@rule(
    id="docker/root-user",
    severity="warning",
    title="Image runs as root",
    languages={"dockerfile"},
    scope="file",
    rationale=(
        "Without a USER instruction (or with USER root/0) in the final stage, the "
        "container's process runs as root, so a compromise of it starts with full "
        "rights inside the container. Reported only when the change makes the final "
        "stage run as root; a stage built FROM an earlier one inherits its USER, and "
        "base images tagged nonroot or rootless count as non-root."
    ),
    hint="Create an unprivileged user and switch to it with USER before CMD/ENTRYPOINT.",
    tags={"docker", "security", "least-privilege"},
)
def root_user(ctx: FileContext) -> Iterator[Hit]:
    """The final stage runs as root and did not before the change."""
    new = _final_stage(_parse(ctx))
    if new is None or not new.root:
        return
    if ctx.old_text is not None:
        old = _final_stage(_parse_text(ctx.old_text, ctx.old_path or ctx.path))
        if old is not None and old.root:
            return
    if new.user_line is not None:
        yield Hit(new.user_line, message="USER switches the final stage to root")
        return
    yield Hit(
        new.from_line,
        end_line=new.end_line,
        message="The final stage has no USER instruction, so it runs as root",
    )


# --- docker/add-remote-url ----------------------------------------------------------


def _add_sources(ins: _Instruction) -> tuple[list[tuple[str, int]], bool]:
    """``([(source, offset)], has --checksum)`` of an ADD instruction."""
    checksum = any(w.value.startswith("--checksum=") for w in ins.words)
    args = ins.args
    while args.startswith("--"):
        _, _, args = args.partition(" ")
        args = args.lstrip()
    if args.startswith("["):
        try:
            items = jsonsafe.loads(args)
        except ValueError:
            items = None
        if isinstance(items, list) and all(isinstance(x, str) for x in items):
            text = ins.statement.text
            offset = next((w.start for w in ins.words if text[w.start] == "["), 0)
            return [(x, offset) for x in items[:-1]], checksum
    words = [w for w in ins.words if not w.value.startswith("--")]
    return [(w.value, w.start) for w in words[:-1]], checksum


@rule(
    id="docker/add-remote-url",
    severity="warning",
    title="ADD downloads a URL without a checksum",
    languages={"dockerfile"},
    rationale=(
        "ADD with an http(s) URL fetches whatever the server returns at build time, "
        "unverified. `ADD --checksum=sha256:...` pins the content and is not reported; "
        "COPY never fetches."
    ),
    hint="Add --checksum=sha256:<digest>, or download in RUN and verify the checksum.",
    tags={"docker", "supply-chain"},
)
def add_remote_url(ctx: FileContext) -> Iterator[Hit]:
    """``ADD https://...`` without ``--checksum``."""
    for ins in _parse(ctx):
        if ins.keyword != "ADD":
            continue
        sources, checksum = _add_sources(ins)
        if checksum:
            continue
        for source, offset in sources:
            if source.lower().startswith(("http://", "https://")):
                line, column = _position(ins, offset, ctx)
                yield Hit(line, column=column, evidence=f"ADD {source[:300]}")
                break
