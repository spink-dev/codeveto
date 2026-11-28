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
_URL_PASSWORD = re.compile(r"://[^/@\s:]{0,200}:[^/@\s]{1,200}@")


# A last word that ends in one of these names a secret too (PGPASSWORD, NPM_AUTHTOKEN).
_SECRET_ENDINGS = ("password", "passwd", "passphrase", "token", "secret", "apikey", "pwd")
# A qualifier after the secret word (GITHUB_TOKEN_RO, SECRET_KEY_BASE) is skipped once.
_QUALIFIERS = frozenset({"ro", "rw", "readonly", "b64", "base64", "base", "raw", "value", "live"})
_NOT_SECRET = frozenset({"pwd", "oldpwd"})  # the shell's working directories


def _secret_tokens(tokens: list[str]) -> bool:
    last = tokens[-1]
    if last in _SECRET_LAST or last.endswith(_SECRET_ENDINGS):
        return True
    return len(tokens) >= 2 and (tokens[-2], last) in _SECRET_PAIRS


def secret_name(name: str) -> bool:
    """Does an ENV/ARG name say it holds a secret (``DB_PASSWORD``, ``NPM_TOKEN``)?"""
    tokens = [t for t in _NAME_SPLIT.split(name.lower()) if t]
    if not tokens or "".join(tokens) in _NOT_SECRET or "public" in tokens:
        return False
    if _secret_tokens(tokens):
        return True
    return len(tokens) >= 2 and tokens[-1] in _QUALIFIERS and _secret_tokens(tokens[:-1])


def literal_secret(value: str) -> bool:
    """Is ``value`` a literal that could be a real secret (not a reference or placeholder)?"""
    v = value.strip()
    lower = v.lower()
    if not v or "$" in v or lower in _PLACEHOLDERS:
        return False
    if v.startswith(("/", "./", "~/")):
        return False  # a path to a mounted secret, not the secret
    if "://" in v and not _URL_PASSWORD.search(v):
        return False  # an endpoint (OAUTH_TOKEN=https://.../token), not a credential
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


# ``.npmrc`` keys written by a RUN command: ``//registry/:_authToken=<literal>``.
_NPMRC_AUTH = re.compile(
    r"[/:]_(?:authToken|auth|password)[ \t]{0,4}=[ \t]{0,4}([^\s\"'`;|&>]{1,400})"
)
_SECRET_MOUNT = re.compile(r"--mount=[^ \t]{0,400}type=secret[^ \t]{0,400}", re.IGNORECASE)
_MOUNT_NAME = re.compile(r"(?:^|,)(?:id|env)=([A-Za-z_][\w.-]{0,100})")
# ``$NAME``, ``${NAME}`` or ``${NAME:-...}`` as the whole value.
_REFERENCE = re.compile(
    r"\$(?:\{([A-Za-z_]\w{0,100})(?::?[-=][^}]{0,200})?\}|([A-Za-z_]\w{0,100}))"
)


def _secret_mounts(instructions: list[_Instruction]) -> set[str]:
    """Names given to ``RUN --mount=type=secret,id=...,env=...`` (lower case)."""
    names: set[str] = set()
    for ins in instructions:
        if ins.keyword != "RUN":
            continue
        for word in ins.words:
            m = _SECRET_MOUNT.match(word.value)
            if m is not None:
                names.update(n.lower() for n in _MOUNT_NAME.findall(word.value[8:]))
    return names


def _build_arg_hits(ctx: FileContext, instructions: list[_Instruction]) -> Iterator[Hit]:
    """Secret-named ``ARG NAME`` without a value, and ``ENV NAME=$ARG`` copies (warnings)."""
    mounted = _secret_mounts(instructions)
    args: set[str] = set()
    for ins in instructions:
        if ins.keyword == "ARG":
            for word in ins.words:
                name, eq, value = word.value.partition("=")
                args.add(name)
                if (eq and value) or not secret_name(name) or name.lower() in mounted:
                    continue
                line, column = _position(ins, word.start, ctx)
                yield Hit(
                    line,
                    column=column,
                    message=(
                        f"ARG {name[:80]} takes a secret as a build argument, which stays in "
                        "the image history"
                    ),
                    evidence=f"ARG {name[:80]}",
                    severity="warning",
                )
        elif ins.keyword == "ENV":
            for name, word, _start, _, value in _env_pairs(ins):
                m = _REFERENCE.fullmatch(value.strip())
                if m is None or word is None or not secret_name(name):
                    continue
                ref = m.group(1) or m.group(2)
                if ref not in args:
                    continue
                line, column = _position(ins, word.start, ctx)
                yield Hit(
                    line,
                    column=column,
                    message=(
                        f"ENV {name[:80]} copies the build argument {ref[:80]} into the image "
                        "config"
                    ),
                    evidence=f"ENV {name[:80]}={value[:200]}",
                    severity="warning",
                )


def _npmrc_hits(ctx: FileContext, ins: _Instruction) -> Iterator[Hit]:
    """A RUN command that writes a literal registry token (``.npmrc`` ``_authToken=``)."""
    text = ins.statement.text
    for m in _NPMRC_AUTH.finditer(text[:16000]):
        value = m.group(1)
        if not literal_secret(value) or len(value) < 8:
            continue
        line, column = _position(ins, m.start(1), ctx)
        yield Hit(
            line,
            column=column,
            message="RUN writes a literal registry token into an image layer",
            evidence=f"RUN _authToken={value[:200]}",
            redact=_redact(ctx, ins, m.start(1), m.end(1)),
        )


@rule(
    id="docker/secret-in-env",
    severity="error",
    title="Secret written into the image with ENV or ARG",
    languages={"dockerfile"},
    rationale=(
        "ENV values are stored in the image config and ARG values in its build history, "
        "so anyone who can pull the image can read them. An error when a secret-named "
        "variable (PASSWORD, TOKEN, SECRET, API_KEY, PRIVATE_KEY, PGPASSWORD, ...) gets a "
        "literal value, or when RUN writes a literal `_authToken=` into an `.npmrc`; "
        "`${VAR}` references, empty values, paths to mounted secrets, URLs without a "
        "password and placeholders such as `changeme` are not. A warning when a "
        "secret-named ARG has no value (it is passed with --build-arg and still recorded) "
        "or an ENV copies one; ARGs also named by a `RUN --mount=type=secret` are not "
        "reported."
    ),
    hint="Pass secrets at build time with RUN --mount=type=secret, or at run time.",
    tags={"docker", "security", "secrets", "cwe-798"},
)
def secret_in_env(ctx: FileContext) -> Iterator[Hit]:
    """``ENV DB_PASSWORD=literal`` and ``ARG NPM_TOKEN=literal``."""
    instructions = _parse(ctx)
    for ins in instructions:
        if ins.keyword == "RUN":
            yield from _npmrc_hits(ctx, ins)
            continue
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
    yield from _build_arg_hits(ctx, instructions)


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


# Tags that move to a new release by design (node:lts, debian:stable, alpine:edge).
_FLOATING = frozenset({"latest", "lts", "current", "stable", "rolling", "edge"})
_ARG_REF = re.compile(r"\$\{?([A-Za-z_]\w{0,100})\}?")


def _floating(tag: str | None) -> bool:
    """No tag, or a floating one (``latest``, ``lts-alpine``) without a date or version."""
    if tag is None:
        return True
    segments = tag.lower().split("-")
    return segments[0] in _FLOATING and not any(s.isdigit() for s in segments[1:])


def _global_args(instructions: list[_Instruction]) -> dict[str, tuple[str, _Instruction, _Word]]:
    """ARG defaults declared before the first FROM: the only ones a FROM can use."""
    out: dict[str, tuple[str, _Instruction, _Word]] = {}
    for ins in instructions:
        if ins.keyword == "FROM":
            break
        if ins.keyword != "ARG":
            continue
        for word in ins.words:
            name, eq, value = word.value.partition("=")
            if eq:
                out[name] = (value, ins, word)
    return out


@rule(
    id="docker/latest-tag",
    severity="warning",
    title="Base image not pinned to a version",
    languages={"dockerfile"},
    rationale=(
        "FROM without a tag, or with a floating tag (`:latest`, `:lts`, `:stable`, "
        "`:current`, `:rolling`, `:edge`), builds on whatever the registry serves that "
        "day, so builds are not reproducible and a compromised or breaking upstream image "
        "flows in unreviewed. A FROM built from a global ARG is read through the ARG's "
        "default and reported at the ARG when it changed there. Digests (`@sha256:...`), "
        "earlier build stages, `scratch` and ARG names without a default are not reported."
    ),
    hint="Pin a version tag, ideally with its digest: image:1.2.3@sha256:...",
    tags={"docker", "supply-chain", "reproducibility"},
)
def latest_tag(ctx: FileContext) -> Iterator[Hit]:
    """``FROM image``, ``FROM image:latest`` and other floating tags."""
    stages: set[str] = set()
    instructions = _parse(ctx)
    defaults = _global_args(instructions)
    for ins in instructions:
        if ins.keyword != "FROM":
            continue
        image, stage = _from_parts(ins)
        if image is not None:
            yield from _latest_hit(ctx, ins, image, stages, defaults)
        if stage is not None:
            stages.add(stage)


def _latest_hit(
    ctx: FileContext,
    ins: _Instruction,
    image: _Word,
    stages: set[str],
    defaults: dict[str, tuple[str, _Instruction, _Word]],
) -> Iterator[Hit]:
    ref = image.value
    at: tuple[_Instruction, _Word] = (ins, image)
    if "$" in ref:
        m = _ARG_REF.fullmatch(ref)
        if m is None or m.group(1) not in defaults:
            return  # chosen at build time, or built from several parts
        ref, arg_ins, arg_word = defaults[m.group(1)]
        if "$" in ref or not ref:
            return
        if arg_ins.statement.start_line in ctx.added_lines:
            at = (arg_ins, arg_word)
    lower = ref.lower()
    tag = _tag(ref)
    if lower in stages or lower == "scratch" or tag == "@" or not _floating(tag):
        return
    line, column = _position(at[0], at[1].start, ctx)
    what = f"uses :{tag[:40]}" if tag else "has no tag (defaults to :latest)"
    yield Hit(
        line,
        column=column,
        message=f"Base image {ref[:120]} {what}",
        evidence=f"FROM {ref[:200]}",
    )


# --- docker/root-user ---------------------------------------------------------------

_NONROOT_TAG = re.compile(r"(?:^|[-_.])(?:non-?root|rootless)$|^(?:non-?root|rootless)[-_.]")


def _root_user(user: str) -> bool:
    """``root``, ``0`` and other spellings of UID 0 (``00``)."""
    return user == "root" or (user.isdigit() and int(user) == 0)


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
            root = (
                users[ref.lower()] if ref.lower() in users else not _NONROOT_TAG.search(tag.lower())
            )
            current = (root, ins.statement.start_line, None)
            from_line = ins.statement.start_line
            if stage is not None:
                users[stage] = root
            last_stage = stage
        elif ins.keyword == "USER" and current is not None and ins.words:
            user = ins.words[0].value.split(":", 1)[0].lower()
            # A user chosen at build time ($APP_USER) is not reported.
            root = "$" not in user and _root_user(user)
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


_REMOTE = ("http://", "https://", "git://", "ssh://", "git@")
# RUN that downloads a file, makes it executable and checks nothing on the way.
_DOWNLOAD = re.compile(r"\b(?:curl|wget)\b[^|;&\n]{0,400}?[ \t](?:-[A-Za-z]{0,8}[oO]|--output)\b")
_MAKE_EXEC = re.compile(
    r"\bchmod[ \t]+(?:-[A-Za-z]+[ \t]+)?(?:[ugoa]*\+[rwX]*x|[0-7]?[1357][0-7]{2})\b"
)
_VERIFY = re.compile(
    r"sha(?:1|224|256|384|512)sum|shasum|md5sum|b2sum|gpg[ \t]|gpgv|cosign|minisign|"
    r"--checksum|openssl[ \t]+dgst|sha256|signify|slsa-verifier",
    re.IGNORECASE,
)


@rule(
    id="docker/add-remote-url",
    severity="warning",
    title="ADD downloads a URL without a checksum",
    languages={"dockerfile"},
    rationale=(
        "ADD with an http(s), git or ssh source fetches whatever the server returns at "
        "build time, unverified. `ADD --checksum=...` pins the content and is not "
        "reported; COPY never fetches. A RUN command that downloads a file with curl or "
        "wget and makes it executable without any checksum or signature check "
        "(sha256sum, gpg, cosign...) in the same RUN is reported too."
    ),
    hint="Add --checksum=sha256:<digest>, or download in RUN and verify the checksum.",
    tags={"docker", "supply-chain"},
)
def add_remote_url(ctx: FileContext) -> Iterator[Hit]:
    """``ADD https://...`` without ``--checksum``, and unverified RUN downloads."""
    for ins in _parse(ctx):
        if ins.keyword == "RUN":
            yield from _run_download(ctx, ins)
            continue
        if ins.keyword != "ADD":
            continue
        sources, checksum = _add_sources(ins)
        if checksum:
            continue
        for source, offset in sources:
            if source.lower().startswith(_REMOTE):
                line, column = _position(ins, offset, ctx)
                yield Hit(line, column=column, evidence=f"ADD {source[:300]}")
                break


def _run_download(ctx: FileContext, ins: _Instruction) -> Iterator[Hit]:
    text = ins.statement.text[:16000]
    m = _DOWNLOAD.search(text)
    if m is None or _MAKE_EXEC.search(text) is None or _VERIFY.search(text) is not None:
        return
    line, column = _position(ins, m.start(), ctx)
    yield Hit(
        line,
        column=column,
        message="RUN downloads a file and makes it executable without verifying a checksum",
        evidence=f"RUN {ins.args[:300]}",
    )


# --- docker/copy-secret-file --------------------------------------------------------

_SECRET_FILES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        "kubeconfig",
        "credentials.json",
        ".htpasswd",
    }
)
_SECRET_SUFFIXES = (".key", ".p12", ".pfx", ".jks", ".keystore")
_SECRET_DIRS = frozenset({".ssh", ".aws", ".gnupg"})
_SECRET_PATHS = (".aws/credentials", ".docker/config.json", ".kube/config")
_ENV_TEMPLATES = frozenset({"example", "sample", "template", "dist", "defaults", "tmpl", "tpl"})


def _secret_file(source: str) -> bool:
    """Does a COPY/ADD source name a credential file or directory?"""
    path = source.replace("\\", "/").rstrip("/").lower()
    if not path or "$" in path or "*" in path or "://" in path or path.startswith("<<"):
        return False
    base = path.rsplit("/", 1)[-1]
    if base in _SECRET_FILES or base in _SECRET_DIRS or path.endswith(_SECRET_PATHS):
        return True
    if base.startswith(".env.") or base.endswith(".env"):
        rest = base.removeprefix(".env.").removesuffix(".env").split(".")
        return not _ENV_TEMPLATES & set(rest)
    if base.startswith("service-account") and base.endswith(".json"):
        return True
    return base.endswith(_SECRET_SUFFIXES) and not base.endswith((".pub.key", "public.key"))


def _copy_sources(ins: _Instruction) -> list[tuple[str, int]]:
    if any(w.value.lower().startswith("--from=") for w in ins.words):
        return []  # copies a build stage's output, not the build context
    sources, _ = _add_sources(ins)
    return sources


@rule(
    id="docker/copy-secret-file",
    severity="warning",
    title="COPY or ADD puts a credential file into the image",
    languages={"dockerfile"},
    rationale=(
        "A file copied into an image layer stays readable by anyone who can pull the "
        "image, even when a later step deletes it. Reported for `.env` files (not "
        "`.env.example` and other templates), SSH private keys (`id_rsa`...), `*.key`, "
        "`*.p12`, `*.pfx`, `*.jks` and `*.keystore` files, `.netrc`, `.pypirc`, "
        "`.git-credentials`, `.htpasswd`, `kubeconfig`, `credentials.json`, "
        "`service-account*.json`, `.aws/credentials`, `.docker/config.json` and the "
        "`.ssh`, `.aws` and `.gnupg` directories. `COPY --from=<stage>` is not reported. "
        "`.npmrc` is left out: it usually holds only a `${NPM_TOKEN}` reference."
    ),
    hint="Mount the file only for the step that needs it: RUN --mount=type=secret,id=...",
    tags={"docker", "security", "secrets", "cwe-538"},
)
def copy_secret_file(ctx: FileContext) -> Iterator[Hit]:
    """``COPY .env /app/.env``, ``COPY id_rsa /root/.ssh/id_rsa``."""
    for ins in _parse(ctx):
        if ins.keyword not in ("COPY", "ADD"):
            continue
        for source, offset in _copy_sources(ins):
            if _secret_file(source):
                line, column = _position(ins, offset, ctx)
                yield Hit(
                    line,
                    column=column,
                    message=f"{ins.keyword} copies the credential file {source[:120]} into a layer",
                    evidence=f"{ins.keyword} {source[:300]}",
                )
