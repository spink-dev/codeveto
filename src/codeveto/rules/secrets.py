"""Secrets pack (SPEC 6.1): credentials in the change.

Provider tokens are matched by their documented formats (prefixes, lengths,
alphabets and, for GitHub's classic tokens, the CRC32 checksum), private
keys by their PEM blocks, and the rest by context: credentials in URLs,
secret-named assignments, ``.env`` and credential files.

Every hit marks the secret with ``Hit.redact`` on each line it occupies, so
the engine replaces it in every snippet, message and evidence. Messages never
quote the value and ``evidence`` carries only a short SHA-256 fingerprint of
it, which is still the hit's identity for the introduced-only filter (a moved
or re-indented secret is not new; a changed one is).

Placeholders (``<your-token>``, ``xxxx``, ``changeme``, ``${VAR}``,
``$(cmd)``, ``os.environ[...]``, ``process.env.X``, template syntax) and
obviously fake values (long runs of one character, ``0123456789``-style
sequences, too few distinct characters) never fire. Known documentation dummy
values (canaries: the AWS ``EXAMPLE`` key ID and secret, GitHub's and Stripe's
documentation tokens, the jwt.io sample) are reported by their provider rule
as notes.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import itertools
import math
import re
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from codeveto import jsonsafe
from codeveto.rules.base import FileContext, Hit, LineText, rule

# --- Shared value checks ----------------------------------------------------------


def _words(text: str) -> tuple[str, ...]:
    return tuple(text.split())


def fingerprint(value: str) -> str:
    """Short SHA-256 of ``value``: identifies a secret without revealing it."""
    data = value.encode("utf-8", "surrogatepass")
    return "sha256:" + hashlib.sha256(data).hexdigest()[:12]


_FAKE_WORDS = _words(
    "example xxxx placeholder your fake dummy sample redacted insert replace token secret"
)


def _longest_run(value: str) -> int:
    best = run = 1 if value else 0
    for a, b in itertools.pairwise(value):
        run = run + 1 if a == b else 1
        best = max(best, run)
    return best


def _longest_sequence(value: str) -> int:
    """Longest run of consecutive code points (``0123``, ``abcd``, ``DCBA``)."""
    best = 1 if value else 0
    up = down = 1
    for a, b in itertools.pairwise(value):
        up = up + 1 if ord(b) == ord(a) + 1 and b.isalnum() else 1
        down = down + 1 if ord(b) == ord(a) - 1 and b.isalnum() else 1
        best = max(best, up, down)
    return best


def is_fake_token(body: str) -> bool:
    """Is a provider token body an obvious stand-in rather than random material?"""
    lowered = body.lower()
    if any(word in lowered for word in _FAKE_WORDS):
        return True
    if _longest_run(body) >= 6 or _longest_sequence(body) >= 6:
        return True
    if len(body) >= 20:
        kinds = any(c.islower() for c in body) + any(c.isupper() for c in body)
        if kinds + any(c.isdigit() for c in body) < 2:
            return True  # one character class: a word, a slug or a number
    return len(set(body)) < min(10, len(body) // 3)


def _mixed(body: str) -> bool:
    """Random base62/base64url material of this length has all three classes."""
    return (
        any(c.islower() for c in body)
        and any(c.isupper() for c in body)
        and any(c.isdigit() for c in body)
        and not is_fake_token(body)
    )


_REFERENCE_MARKERS = _words(
    "${ $( {{ }} <% %> #{ %( os.environ process.env getenv environ[ env( env. secrets. vault: "
    "ssm: arn:aws: op:// keyring encrypted: enc["
)

_PLACEHOLDER_WORDS = frozenset(
    _words(
        "example examples sample placeholder changeme changeit replace your insert dummy fake "
        "redacted fixme todo notreal mock test"
    )
)
"""Words that make a value a placeholder when one is a whole word of it (``my-test-key``)."""

_PLACEHOLDER_STARTS = ("your", "insert", "replace", "enter")
"""Word beginnings of instructions to the reader (``yourpassword``, ``insertkeyhere``)."""

_PLACEHOLDER_MARKS = _words("change_me change-me not_real not-a- xxx *** ...")
"""Placeholder text found anywhere in a value."""

_DOLLAR_REFERENCE = re.compile(r"\$(?:[{(]|(?P<name>[A-Za-z_][A-Za-z0-9_]{0,80})$)")
_BRACE_GROUP = re.compile(r"\{\{?[ \t]{0,3}[A-Za-z0-9_.\[\]'\"|: -]{0,80}[ \t]{0,3}\}?\}")


def _has_placeholder_word(value: str) -> bool:
    for word in name_segments(value):
        if word in _PLACEHOLDER_WORDS or word.startswith(_PLACEHOLDER_STARTS):
            return True
    return False


def _without(pattern: re.Pattern[str], value: str) -> str | None:
    """``value`` without the matches of ``pattern``, or ``None`` if it has none."""
    rest, count = pattern.subn("", value)
    return rest if count else None


DEFAULT_WORDS = frozenset(
    _words(
        "password passwd pass pwd secret token admin administrator root guest user username dev "
        "development local localhost postgres postgresql mysql mariadb mongo redis rabbitmq minio "
        "minioadmin none null nil undefined true false default demo foo bar baz foobar qwerty "
        "letmein hunter2 123456 12345678 123456789 password1 password123 secret123 tbd hidden "
        "masked empty unset required optional string"
    )
)
"""Values that are documentation defaults or local-development stand-ins, not secrets."""

_UNLEET = str.maketrans("@0$3", "aose")

_FORMAT_SPEC = re.compile(r"%[-+ #0]{0,3}[0-9]{0,3}[sdvqrx]")


def is_placeholder(value: str) -> bool:
    """Is ``value`` empty, a placeholder, a default word or a reference to a secret?"""
    stripped = value.strip()
    if not stripped:
        return True
    lowered = stripped.lower()
    if stripped[0] in "<[" and stripped[-1] in ">]":
        return True
    dollar = _DOLLAR_REFERENCE.match(stripped)
    if dollar is not None and not looks_random(dollar.group("name") or ""):
        return True  # ${VAR}, $(cmd), $VAR; "$x9fQ2xLm7Zr4" is a password that starts with $
    if any(marker in lowered for marker in _REFERENCE_MARKERS):
        return True
    if any(marker in lowered for marker in _PLACEHOLDER_MARKS) or _has_placeholder_word(stripped):
        return True
    if lowered in DEFAULT_WORDS:
        return True
    stem = lowered.rstrip("0123456789!.#*_-")
    if stem.translate(_UNLEET) != stem and stem.translate(_UNLEET) in DEFAULT_WORDS:
        return True  # "p@ssw0rd", "s3cr3t123": a default word dressed up, not a secret
    # str.format, Go and Jinja fields and printf verbs fill a template, unless what is
    # left around them is random material ("k9{Q2x}Lm7Zr4", "k9Q2x%40s7Zr4": a password).
    for pattern in (_BRACE_GROUP, _FORMAT_SPEC):
        rest = _without(pattern, stripped)
        if rest is not None and not looks_random(rest, minimum=8):
            return True
    core = stripped.strip("-_.*#=")
    return len(set(core)) <= 2


def shannon(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    size = len(value)
    return -sum(c / size * math.log2(c / size) for c in counts.values())


def _classes(value: str) -> int:
    lower = any(c.islower() for c in value)
    upper = any(c.isupper() for c in value)
    digit = any(c.isdigit() for c in value)
    other = any(not c.isalnum() for c in value)
    return lower + upper + digit + other


_KNOWN_HASH = re.compile(
    r"\$2[abxy]?\$[0-9]{2}\$|\$argon2(?:id|i|d)\$|\$[156]\$|\$scrypt\$|\$pbkdf2"
    r"|pbkdf2[_:]sha|scrypt:|\{s?sha[0-9]{0,3}\}|(?:sha1|sha224|sha256|sha384|sha512|md5)[:$-]",
    re.IGNORECASE,
)


def is_known_hash(value: str) -> bool:
    """Is ``value`` a password hash or digest in a known algorithm's notation?"""
    return _KNOWN_HASH.match(value) is not None


_WORD = re.compile(r"[a-z]{4,}|[A-Z][a-z]{3,}|[A-Z]{4,}")


def looks_random(value: str, minimum: int = 12) -> bool:
    """Has ``value`` the length, variety and entropy of generated secret material?

    Words and identifiers (``user_password``, ``AcmeCheckoutService2``,
    ``checkout-v2,search-beta``) and anything with whitespace are not: at
    most half the value may be letter runs that read like words. A value in
    one letter case must also be at least 20 alphanumeric characters (``-``
    and ``_`` allowed) with a fifth of them digits and 3.5 bits of entropy
    per character, which long hex and base32 tokens have.
    """
    if len(value) < minimum or len(value) > 512 or any(c.isspace() for c in value):
        return False
    if "://" in value or value.startswith(("/", "./", "../", "~/")) or is_known_hash(value):
        return False
    if is_fake_token(value):
        return False
    if sum(len(w) for w in _WORD.findall(value)) * 2 > len(value):
        return False
    entropy = shannon(value)
    mixed_case = any(c.islower() for c in value) and any(c.isupper() for c in value)
    if mixed_case and _classes(value) >= 3:
        return entropy >= 3.0
    core = value.replace("-", "").replace("_", "")
    digits = sum(c.isdigit() for c in core)
    return len(core) >= 20 and core.isalnum() and digits * 5 >= len(core) and entropy >= 3.5


# --- Secret-looking names ---------------------------------------------------------

_NAME_KEYWORDS = _words(
    "password passwd passphrase secret token apikey accesskey privatekey authkey signingkey "
    "encryptionkey masterkey credential"
)

_NAME_EXCLUDED = frozenset(
    _words(
        "hash hashed digest checksum fingerprint sha sha1 sha256 sha512 md5 salt url uri path "
        "file filename dir name names field label type types header prefix suffix length len "
        "count max min size regex re pattern format fmt env var id ids endpoint param expiry "
        "expires expiration ttl timeout policy mode kind placeholder example tokenizer tokens "
        "public pub limit usage budget input output validator rule error message msg text help "
        "hint prompt description desc class ref key_id provider store manager source version "
        "location arn slot sentinel reset confirm confirmation strength complexity rotation "
        "refresh_url lifetime enabled required scope scopes permission permissions algorithm "
        "alg issuer audience host port domain region bucket"
    )
)

_CAMEL = re.compile(r"[A-Z]{2,}(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def name_segments(name: str) -> list[str]:
    """Lower-case words of an identifier (snake, kebab, dotted and camel case)."""
    words: list[str] = []
    for part in re.split(r"[^A-Za-z0-9]", name):
        words.extend(w.lower() for w in _CAMEL.findall(part))
    return words


_NAME_QUALIFIERS = frozenset(
    _words(
        "hash hashed digest checksum fingerprint sha sha1 sha256 sha512 md5 salt salted public "
        "pub publishable placeholder example"
    )
)
"""Words that make any name about a secret rather than one, wherever they stand."""


def is_secret_name(name: str) -> bool:
    """Does ``name`` say its value is a secret (and not about one, like ``token_url``)?

    The secret word must be the name's last subject: an excluded word after it
    (``token_url``, ``password_reset_template``, ``api_key_id``) makes the name
    about the secret, an excluded word before it does not
    (``PAYMENT_PROVIDER_API_KEY``, ``S3_BUCKET_SECRET``). Hash, salt and
    public words veto the name wherever they stand (``hashed_password``).
    """
    segments = name_segments(name)
    if not segments or any(s in _NAME_QUALIFIERS for s in segments):
        return False
    ends: list[int] = []  # end offset in the joined name of each segment
    for segment in segments:
        ends.append((ends[-1] if ends else 0) + len(segment))
    joined = "".join(segments)
    last = -1  # end offset of the last secret word
    for keyword in _NAME_KEYWORDS:
        at = joined.rfind(keyword)
        if at >= 0:
            last = max(last, at + len(keyword))
    for index, segment in enumerate(segments):
        if segment == "pwd":
            last = max(last, ends[index])
    if last < 0:
        return False
    first_after = next(i for i, end in enumerate(ends) if end >= last)
    return not any(s in _NAME_EXCLUDED for s in segments[first_after:])


_PUBLIC_PREFIXES = _words(
    "VITE_ NEXT_PUBLIC_ REACT_APP_ EXPO_PUBLIC_ NUXT_PUBLIC_ GATSBY_ PUBLIC_ STORYBOOK_"
)


def is_public_name(name: str) -> bool:
    """Framework prefixes for variables that are shipped to the browser by design."""
    return name.upper().startswith(_PUBLIC_PREFIXES)


# --- Line scanning ----------------------------------------------------------------


def _line_matches(
    ctx: FileContext,
    pattern: re.Pattern[str],
    needles: tuple[str, ...],
    *,
    folded: bool = False,
) -> Iterator[tuple[int, str, re.Match[str]]]:
    """``(line, full line, match)`` for each match on a changed line, once per start.

    A line is searched only when it contains one of ``needles`` (compared in
    lower case when ``folded``). Windows of long lines are searched, and each
    match is redone on the full line at its start, so a token that crosses a
    window edge is matched whole and a match that a window edge cut out of a
    longer token (the lookbehind sees the real line) is dropped.
    """
    seen: set[tuple[int, int]] = set()
    for number, text in ctx.changed_lines():
        probe = text.lower() if folded else text
        if needles and not any(n in probe for n in needles):
            continue
        yield from _window_matches(ctx, number, text, pattern, seen)


def _window_matches(
    ctx: FileContext,
    number: int,
    text: LineText,
    pattern: re.Pattern[str],
    seen: set[tuple[int, int]],
) -> Iterator[tuple[int, str, re.Match[str]]]:
    """The matches of :func:`_line_matches` in one window ``text`` of line ``number``."""
    whole = text.at_line_start and text.at_line_end
    full = ctx.lines[number - 1]
    for window_match in pattern.finditer(text):
        start = text.offset + window_match.start()
        if (number, start) in seen:
            continue
        seen.add((number, start))
        match = window_match if whole else pattern.match(full, start)
        if match is not None:
            yield number, full, match


def _provider_matches(
    ctx: FileContext, providers: tuple[Provider, ...]
) -> Iterator[tuple[Provider, int, str, re.Match[str]]]:
    """:func:`_line_matches` for several providers in one pass over the changed lines."""
    seen: list[set[tuple[int, int]]] = [set() for _ in providers]
    for number, text in ctx.changed_lines():
        for index, provider in enumerate(providers):
            if not provider.needles or any(n in text for n in provider.needles):
                for _, full, match in _window_matches(
                    ctx, number, text, provider.pattern, seen[index]
                ):
                    yield provider, number, full, match


@dataclass(frozen=True, slots=True)
class Token:
    """A provider token found on a changed line (0-based ``start``/``end`` in the line)."""

    line: int
    start: int
    end: int
    value: str
    full_line: str

    def hit(self, label: str, *, canary: bool = False, severity: str | None = None) -> Hit:
        """The hit for this token; a known documentation dummy value is only a note."""
        return Hit(
            self.line,
            column=self.start + 1,
            message=f"Documentation dummy {label}" if canary else f"{label} in the change",
            evidence=f"{label} {fingerprint(self.value)}",
            redact=((self.line, self.start + 1, self.end + 1),),
            severity="note" if canary else severity,
        )


@dataclass(frozen=True, slots=True)
class Provider:
    """One provider token format: how to find it and how to tell a real one."""

    label: str
    pattern: re.Pattern[str]
    needles: tuple[str, ...]
    group: str | int = 0
    """Group of the match that is the secret (redacted and fingerprinted)."""
    valid: Callable[[re.Match[str], str, FileContext, int], bool] = lambda m, line, ctx, n: True
    canary: Callable[[str], bool] = lambda value: False
    severity: str | None = None
    """Per-hit severity below the rule's (``None``: the rule's own)."""
    claims_shape: bool = True
    """Every match of ``pattern`` is this provider's, valid or not, so the heuristic rules
    leave it alone. ``False`` for patterns that only context makes a token."""

    def tokens(self, ctx: FileContext) -> Iterator[tuple[Token, bool]]:
        """``(token, is_canary)`` for every match that is real or a known canary."""
        for _, token, canary in _provider_tokens(ctx, (self,)):
            yield token, canary


def _provider_tokens(
    ctx: FileContext, providers: tuple[Provider, ...]
) -> Iterator[tuple[Provider, Token, bool]]:
    """``(provider, token, is_canary)`` for every real or canary token of ``providers``."""
    for provider, number, full, match in _provider_matches(ctx, providers):
        group = provider.group
        value = match.group(group)
        token = Token(number, match.start(group), match.end(group), value, full)
        if provider.canary(value):
            yield provider, token, True
        elif provider.valid(match, full, ctx, number):
            yield provider, token, False


# --- Token formats ----------------------------------------------------------------

_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def base62(value: int, width: int) -> str:
    digits = ""
    while value:
        value, rest = divmod(value, 62)
        digits = _BASE62[rest] + digits
    return digits.rjust(width, "0")


def github_checksum_ok(body: str) -> bool:
    """GitHub classic token body: 30 random characters, then base62(CRC32) in 6."""
    return base62(zlib.crc32(body[:30].encode("ascii")), 6) == body[30:]


def _body_not_fake(group: str | int) -> Callable[[re.Match[str], str, FileContext, int], bool]:
    def check(match: re.Match[str], line: str, ctx: FileContext, number: int) -> bool:
        return not is_fake_token(match.group(group))

    return check


AWS_ACCESS_KEY = Provider(
    label="AWS access key ID",
    pattern=re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
    needles=("AKIA", "ASIA", "ABIA", "ACCA"),
    valid=lambda m, line, ctx, n: not is_fake_token(m.group(0)[4:]),
    canary=lambda value: value.endswith("EXAMPLE"),
)

AWS_SECRET_KEY = Provider(
    label="AWS secret access key",
    pattern=re.compile(
        r"(?i)(?:aws[A-Za-z0-9_.-]{0,20}secret[A-Za-z0-9_.-]{0,20}|secret_?access_?key)"
        r"[\"'\]]{0,2}[ \t]{0,5}(?::=|=>|:|=)[ \t]{0,5}[\"']?"
        r"(?P<value>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"
    ),
    needles=("ecret", "ECRET"),
    group="value",
    valid=lambda m, line, ctx, n: (
        _classes(m.group("value")) >= 3 and not is_fake_token(m.group("value"))
    ),
    canary=lambda value: value.endswith("EXAMPLEKEY"),
)

# Lines before an AWS secret literal that may hold its key ID: positional credentials in
# one call (boto3.Session, BasicAWSCredentials) or the next attribute of one block.
_AWS_PAIR_LINES = 3


def _after_aws_key_id(match: re.Match[str], line: str, ctx: FileContext, number: int) -> bool:
    """Is a 40-character literal the secret that follows an AWS key ID literal?"""
    value = match.group("value")
    if _classes(value) < 3 or is_fake_token(value):
        return False
    if AWS_ACCESS_KEY.pattern.search(line, 0, match.start()) is not None:
        return True
    lines = ctx.lines
    for before in lines[max(0, number - 1 - _AWS_PAIR_LINES) : number - 1]:
        if AWS_ACCESS_KEY.pattern.search(before[:4000]) is not None:
            return True
    return False


AWS_SECRET_AFTER_ID = Provider(
    label="AWS secret access key",
    pattern=re.compile(r"(?<![A-Za-z0-9/+=])(?P<q>[\"'])(?P<value>[A-Za-z0-9/+]{40})(?P=q)"),
    needles=('"', "'"),
    group="value",
    valid=_after_aws_key_id,
    canary=lambda value: value.endswith("EXAMPLEKEY"),
    claims_shape=False,
)


def _lower_aws_id(pattern: str, needles: tuple[str, ...]) -> Provider:
    return Provider(
        label="AWS access key ID",
        pattern=re.compile(pattern),
        needles=needles,
        group="value",
        valid=lambda m, line, ctx, n: not is_fake_token(m.group("value").upper()[4:]),
        canary=lambda value: value.endswith("example"),
    )


_LOWER_AWS_ID = r"(?P<q>[\"'`])(?P<value>(?:akia|asia)[a-z0-9]{16})(?P=q)"
AWS_ACCESS_KEY_LOWER = (
    _lower_aws_id(
        _LOWER_AWS_ID + r"[ \t]{0,3}\)?\.(?:upper\(\)|toUpperCase\(\)|upcase\b)",
        ("upper", "UpperCase", "upcase"),
    ),
    _lower_aws_id(r"ToUpper\([ \t]{0,3}" + _LOWER_AWS_ID, ("ToUpper",)),
)
"""A key ID written in lower case and upper-cased when the program runs."""


_GITHUB_DOC_BODIES = frozenset({"16C7e42F292c6912E7710c838347Ae178B4a"})

GITHUB_CLASSIC = Provider(
    label="GitHub token",
    pattern=re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_(?P<body>[A-Za-z0-9]{36})(?![A-Za-z0-9_])"),
    needles=("gh",),
    valid=lambda m, line, ctx, n: github_checksum_ok(m.group("body")),
    canary=lambda value: value[4:] in _GITHUB_DOC_BODIES,
)

GITHUB_FINE_GRAINED = Provider(
    label="GitHub fine-grained token",
    pattern=re.compile(
        r"(?<![A-Za-z0-9_])github_pat_(?P<a>[A-Za-z0-9]{22})_(?P<b>[A-Za-z0-9]{59})(?![A-Za-z0-9_])"
    ),
    needles=("github_pat_",),
    valid=lambda m, line, ctx, n: (
        not is_fake_token(m.group("a")) and not is_fake_token(m.group("b"))
    ),
)

GITLAB = Provider(
    label="GitLab token",
    pattern=re.compile(
        r"(?<![A-Za-z0-9_-])(?:(?:glpat|gldt|glrt|glcbt|glft|glimt|glsoat|glffct|glagent|gloas|glptt)-"
        r"|GR1348941)(?P<body>[0-9A-Za-z_-]{20,64})(?:\.[0-9a-z]{2}\.[0-9a-z]{7,9})?(?![0-9A-Za-z_-])"
    ),
    needles=("gl", "GR1348941"),
    valid=_body_not_fake("body"),
)

SLACK_TOKEN = Provider(
    label="Slack token",
    pattern=re.compile(
        r"(?<![A-Za-z0-9.-])(?:"
        r"xox[abposr]-(?:[0-9]-)?(?:[0-9]{8,15}-){1,3}(?P<a>[A-Za-z0-9]{20,64})"
        r"|xox[er](?:\.xox[bp])?-[0-9]-(?P<b>[A-Za-z0-9-]{60,250})"
        r"|xapp-[0-9]-[A-Z0-9]{8,14}-[0-9]{8,15}-(?P<c>[a-f0-9]{32,80})"
        r")(?![A-Za-z0-9-])"
    ),
    needles=("xox", "xapp-"),
    valid=lambda m, line, ctx, n: not is_fake_token(m.group("a") or m.group("b") or m.group("c")),
)

SLACK_WEBHOOK = Provider(
    label="Slack webhook URL",
    pattern=re.compile(
        r"https?://hooks\.slack\.com/(?P<path>"
        r"services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/(?P<a>[A-Za-z0-9]{24})"
        r"|(?:workflows|triggers)/T[A-Z0-9]{8,12}/A[A-Z0-9]{8,12}/[0-9]{6,20}/(?P<b>[A-Za-z0-9]{32})"
        r")(?![A-Za-z0-9])"
    ),
    needles=("hooks.slack.com",),
    group="path",
    valid=lambda m, line, ctx, n: not is_fake_token(m.group("a") or m.group("b")),
)

_STRIPE_DOC_BODIES = frozenset({"4eC39HqLyjWDarjtT1zdp7dc", "BQokikJOvBiI2HlWgH4olfQ2"})

STRIPE_LIVE = Provider(
    label="Stripe live secret key",
    pattern=re.compile(
        r"(?<![A-Za-z0-9_])(?:sk|rk)_live_(?P<body>[0-9A-Za-z]{24,247})(?![0-9A-Za-z_])"
    ),
    needles=("_live_",),
    valid=_body_not_fake("body"),
    canary=lambda value: value[8:] in _STRIPE_DOC_BODIES,
)


# The name a value is given just before it: ``NAME = "``, ``NAME: '``, ``"NAME": "``,
# ``setdefault("NAME", "``, ``NAME=``.
_NAME_BEFORE = re.compile(
    r"(?P<name>[A-Za-z_][A-Za-z0-9_.-]{0,80})[\"'\]]?[ \t]{0,3}(?::=|=>|[:=,(])?[ \t]{0,3}"
    r"[\"'`]?[ \t]{0,3}$"
)
_FIREBASE_FILES = frozenset({"google-services.json", "googleservice-info.plist"})
_FIREBASE_WINDOW = 20


def _not_firebase(match: re.Match[str], line: str, ctx: FileContext, number: int) -> bool:
    """Firebase and other browser API keys are public identifiers by Google's design.

    A key is public when it is the value of a browser-exposed name (``VITE_``,
    ``NEXT_PUBLIC_`` and the like) or of a Firebase name, sits in a Firebase
    configuration file, or is the ``apiKey`` of a configuration with Firebase
    nearby. A server key next to an unrelated ``firebase_admin`` import is not.
    """
    if is_fake_token(match.group("body")):
        return False
    if _basename(ctx.path).lower() in _FIREBASE_FILES:
        return False
    named = _NAME_BEFORE.search(line, max(0, match.start() - 120), match.start())
    name = named.group("name") if named is not None else ""
    if is_public_name(name) or "firebase" in name.lower():
        return False
    if "".join(name_segments(name)) not in ("apikey", "currentkey"):
        return True
    lines = ctx.lines
    nearby = lines[max(0, number - 1 - _FIREBASE_WINDOW) : number + _FIREBASE_WINDOW]
    return not any("firebase" in item[:2000].lower() for item in nearby)


GOOGLE_API_KEY = Provider(
    label="Google API key",
    pattern=re.compile(r"(?<![A-Za-z0-9_-])AIza(?P<body>[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"),
    needles=("AIza",),
    valid=_not_firebase,
)

OPENAI_KEY = Provider(
    label="OpenAI API key",
    pattern=re.compile(
        r"(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin|None)-(?P<a>[A-Za-z0-9_-]{40,250})"
        r"|(?P<b>[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}))(?![A-Za-z0-9_-])"
    ),
    needles=("sk-",),
    valid=lambda m, line, ctx, n: _mixed(m.group("a") or m.group("b")),
)

ANTHROPIC_KEY = Provider(
    label="Anthropic API key",
    pattern=re.compile(
        r"(?<![A-Za-z0-9_-])sk-ant-(?:api|admin|oat|ort)[0-9]{2}-(?P<body>[A-Za-z0-9_-]{80,120})"
        r"(?![A-Za-z0-9_-])"
    ),
    needles=("sk-ant-",),
    valid=lambda m, line, ctx, n: _mixed(m.group("body")),
)

NPM_TOKEN = Provider(
    label="npm access token",
    pattern=re.compile(r"(?<![A-Za-z0-9_])npm_(?P<body>[A-Za-z0-9]{36})(?![A-Za-z0-9_])"),
    needles=("npm_",),
    valid=_body_not_fake("body"),
)

PYPI_TOKEN = Provider(
    label="PyPI API token",
    pattern=re.compile(
        r"(?<![A-Za-z0-9_-])pypi-AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw)(?P<body>[A-Za-z0-9_-]{50,400})"
        r"(?![A-Za-z0-9_-])"
    ),
    needles=("pypi-AgE",),
    valid=_body_not_fake("body"),
)


def _b64json(segment: str) -> object:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        return jsonsafe.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError, RecursionError):
        return None


def _signed_jwt_payload(match: re.Match[str]) -> dict[str, object] | None:
    """The payload of a JWT match with a JSON header that names a signing algorithm."""
    header = _b64json(match.group("header"))
    payload = _b64json(match.group("payload"))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    alg = header.get("alg")
    if not isinstance(alg, str) or alg.lower() == "none" or is_fake_token(match.group("sig")):
        return None
    return payload


def _is_service_role(payload: dict[str, object]) -> bool:
    return payload.get("role") == "service_role"


def _jwt_valid(match: re.Match[str], line: str, ctx: FileContext, number: int) -> bool:
    payload = _signed_jwt_payload(match)
    # A Supabase service_role key is secrets/supabase-service-key's (an error, not a warning).
    return payload is not None and not _is_service_role(payload)


def _jwt_canary(value: str) -> bool:
    """The jwt.io sample token (``sub`` 1234567890, ``name`` John Doe)."""
    parts = value.split(".")
    payload = _b64json(parts[1]) if len(parts) == 3 else None
    return (
        isinstance(payload, dict)
        and payload.get("sub") == "1234567890"
        and payload.get("name") == "John Doe"
    )


JWT = Provider(
    label="JSON Web Token",
    pattern=re.compile(
        r"(?<![A-Za-z0-9_-])(?P<header>eyJ[A-Za-z0-9_-]{8,1000})\.(?P<payload>eyJ[A-Za-z0-9_-]{4,4000})"
        r"\.(?P<sig>[A-Za-z0-9_-]{16,1000})(?![A-Za-z0-9_.-])"
    ),
    needles=("eyJ",),
    valid=_jwt_valid,
    canary=_jwt_canary,
)

# --- Supabase -----------------------------------------------------------------------


def _supabase_service_jwt(match: re.Match[str], line: str, ctx: FileContext, number: int) -> bool:
    payload = _signed_jwt_payload(match)
    return payload is not None and _is_service_role(payload)


def _supabase_demo(value: str) -> bool:
    """The keys of a local ``supabase start`` stack (issuer ``supabase-demo``), published."""
    parts = value.split(".")
    payload = _b64json(parts[1]) if len(parts) == 3 else None
    return isinstance(payload, dict) and payload.get("iss") == "supabase-demo"


SUPABASE_SERVICE_JWT = Provider(
    label="Supabase service_role key",
    pattern=JWT.pattern,
    needles=JWT.needles,
    valid=_supabase_service_jwt,
    canary=_supabase_demo,
)

# sb_secret_<22 random>_<8 checksum> (Supabase's self-hosting guide); the length range
# leaves room for the hosted platform, which does not document one.
SUPABASE_SECRET = Provider(
    label="Supabase secret key",
    pattern=re.compile(
        r"(?<![A-Za-z0-9_-])sb_secret_(?P<body>[A-Za-z0-9_-]{28,64})(?![A-Za-z0-9_-])"
    ),
    needles=("sb_secret_",),
    valid=_body_not_fake("body"),
)


# --- Other providers (secrets/provider-token) -----------------------------------------

_BEFORE_PREFIX = r"(?<![A-Za-z0-9_.+/-])"
_AFTER_BODY = r"(?![A-Za-z0-9_+/=-])"


def _token(label: str, prefix: str, body: str, needle: str, **extra: object) -> Provider:
    """A provider token: a fixed ``prefix`` and a ``body`` pattern, whole-token anchored."""
    return Provider(
        label=label,
        pattern=re.compile(_BEFORE_PREFIX + prefix + "(?P<body>" + body + ")" + _AFTER_BODY),
        needles=(needle,),
        valid=_body_not_fake("body"),
        **extra,  # type: ignore[arg-type]
    )


# Formats as in the gitleaks default rule set (config/gitleaks.toml), each with a fixed
# prefix. Formats documented by neither the provider nor gitleaks are left out (Docker
# Hub dckr_pat_, Google GOCSPX-, Groq, OpenRouter, Replicate, xAI, Stripe whsec_).
PROVIDER_TOKENS: tuple[Provider, ...] = (
    _token("Hugging Face token", r"hf_", r"[A-Za-z0-9]{34}", "hf_"),
    _token("SendGrid API key", r"SG\.", r"[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}", "SG."),
    _token("Shopify access token", r"shp(?:at|ca|pa)_", r"[a-fA-F0-9]{32}", "shp"),
    _token("Shopify shared secret", r"shpss_", r"[a-fA-F0-9]{32}", "shpss_"),
    _token("DigitalOcean token", r"do[opr]_v1_", r"[a-f0-9]{64}", "_v1_"),
    _token("Databricks token", r"dapi", r"[a-f0-9]{32}(?:-[0-9])?", "dapi"),
    _token("HashiCorp Vault token", r"hvs\.", r"[A-Za-z0-9_-]{90,120}", "hvs."),
    _token(
        "Terraform Cloud token",
        r"",
        r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}",
        ".atlasv1.",
    ),
    _token("Doppler token", r"dp\.pt\.", r"[A-Za-z0-9]{43}", "dp.pt."),
    _token("Grafana service account token", r"glsa_", r"[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}", "glsa_"),
    _token("Linear API key", r"lin_api_", r"[A-Za-z0-9]{40}", "lin_api_"),
    _token("Postman API key", r"PMAK-", r"[A-Fa-f0-9]{24}-[A-Fa-f0-9]{34}", "PMAK-"),
    _token("PlanetScale token", r"pscale_tkn_", r"[A-Za-z0-9_=.-]{32,64}", "pscale_tkn_"),
    _token("Pulumi access token", r"pul-", r"[a-f0-9]{40}", "pul-"),
    _token("RubyGems API key", r"rubygems_", r"[a-f0-9]{48}", "rubygems_"),
    _token("Heroku API key", r"HRKU-AA", r"[0-9A-Za-z_-]{58}", "HRKU-AA"),
    _token("Fly.io token", r"fo1_", r"[A-Za-z0-9_-]{43}", "fo1_"),
    _token("Perplexity API key", r"pplx-", r"[A-Za-z0-9]{48}", "pplx-"),
    Provider(
        label="Azure AD client secret",
        pattern=re.compile(
            r"(?:^|(?<=[\\'\"`\s>=:(,)]))(?P<body>[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34})"
            r"(?=$|[\\'\"`\s<),])"
        ),
        needles=("Q~",),
        valid=_body_not_fake("body"),
        severity="warning",  # a shorter, less distinctive shape than the prefixed tokens
    ),
)


PROVIDERS: dict[str, tuple[Provider, ...]] = {
    "secrets/aws-access-key": (AWS_ACCESS_KEY, *AWS_ACCESS_KEY_LOWER),
    "secrets/aws-secret-key": (AWS_SECRET_KEY, AWS_SECRET_AFTER_ID),
    "secrets/github-token": (GITHUB_CLASSIC, GITHUB_FINE_GRAINED),
    "secrets/gitlab-token": (GITLAB,),
    "secrets/slack-token": (SLACK_TOKEN,),
    "secrets/slack-webhook": (SLACK_WEBHOOK,),
    "secrets/stripe-live-key": (STRIPE_LIVE,),
    "secrets/google-api-key": (GOOGLE_API_KEY,),
    "secrets/openai-key": (OPENAI_KEY,),
    "secrets/anthropic-key": (ANTHROPIC_KEY,),
    "secrets/npm-token": (NPM_TOKEN,),
    "secrets/pypi-token": (PYPI_TOKEN,),
    "secrets/jwt": (JWT,),
    "secrets/supabase-service-key": (SUPABASE_SERVICE_JWT, SUPABASE_SECRET),
    "secrets/provider-token": PROVIDER_TOKENS,
}
"""Each provider rule and the token formats it reports."""


def _provider_hits(ctx: FileContext, rule_id: str) -> Iterator[Hit]:
    for provider, token, canary in _provider_tokens(ctx, PROVIDERS[rule_id]):
        yield token.hit(provider.label, canary=canary, severity=provider.severity)


def _provider_spans(ctx: FileContext) -> dict[int, list[tuple[int, int]]]:
    """Changed-line spans that a provider rule already reports (canaries included)."""
    spans: dict[int, list[tuple[int, int]]] = {}
    providers = tuple(p for group in PROVIDERS.values() for p in group)
    shapes = tuple(p for p in providers if p.claims_shape)
    for _, number, _, match in _provider_matches(ctx, shapes):
        spans.setdefault(number, []).append(match.span())
    contextual = tuple(p for p in providers if not p.claims_shape)
    for _, token, _ in _provider_tokens(ctx, contextual):
        spans.setdefault(token.line, []).append((token.start, token.end))
    return spans


# --- Private keys -----------------------------------------------------------------

_PEM_BEGIN = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9]{2,12} ){0,3}PRIVATE KEY(?: BLOCK)?)-----"
)
_PEM_HEADER = re.compile(r"[A-Za-z][A-Za-z-]{1,30}: ")
_BASE64_LINE = re.compile(r"=?[A-Za-z0-9+/]{1,16384}={0,3}")  # PGP checksums start with =
_BASE64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_PEM_MAX_LINES = 400
_PEM_MIN_BODY = 64
_DECORATION = " \t\"'`+,;()\\"
# Comment leaders a key pasted into a comment block carries on every line: none of
# them is base64 except "//", which therefore needs whitespace (or nothing) after it.
_COMMENT_LEADERS = ("<!--", "/*", "--", "#", ";", "*")
_COMMENT_CLOSERS = ("*/", "-->")


def _content_span(line: str) -> tuple[int, int]:
    """Span of a body line without string syntax and comment leaders around it.

    Removed: quotes, ``\\n`` escapes, ``+`` concatenation, a trailing comma or
    backslash, and one comment leader (``#``, ``//``, ``/*``, ``*``, ``;``,
    ``--``, ``<!--``) with a closing ``*/`` or ``-->``.
    """
    lo, hi = 0, len(line)
    changed = True
    while changed and lo < hi:
        changed = False
        for suffix in ("\\n", "\\r", "\n", "\r", *_COMMENT_CLOSERS):
            if line.endswith(suffix, lo, hi):
                hi -= len(suffix)
                changed = True
        while hi > lo and line[hi - 1] in _DECORATION:
            hi -= 1
            changed = True
    while lo < hi and line[lo] in " \t":
        lo += 1
    if line.startswith("//", lo, hi) and (lo + 2 == hi or line[lo + 2] in " \t"):
        lo += 2
    else:
        for leader in _COMMENT_LEADERS:
            if line.startswith(leader, lo, hi):
                lo += len(leader)
                break
    while lo < hi and line[lo] in _DECORATION:
        lo += 1
    return lo, hi


def _body_core(line: str) -> tuple[int, int] | None:
    """Span of the base64 content of a key body line, or ``None`` if it is not one.

    The content may be wrapped in string syntax or a comment (see
    :func:`_content_span`).
    """
    lo, hi = _content_span(line)
    if lo < hi and line[lo] == "b" and hi - lo > 1 and line[lo + 1] in "\"'":
        lo += 2
    if lo >= hi:
        return None
    if _BASE64_LINE.fullmatch(line, lo, hi) is None:
        return None
    return lo, hi


def _plausible_key(body: str) -> bool:
    if len(body) < _PEM_MIN_BODY or len(set(body)) < 20:
        return False
    lowered = body.lower()
    return not any(w in lowered for w in ("example", "placeholder", "yourkey", "redacted"))


@dataclass(frozen=True, slots=True)
class KeyBlock:
    """A private key block: BEGIN line, last line and the redact span of each body line."""

    label: str
    begin: int
    column: int
    end: int
    spans: tuple[tuple[int, int, int], ...]
    body: str

    def hit(self, message: str) -> Hit:
        return Hit(
            self.begin,
            end_line=self.end if self.end > self.begin else None,
            column=self.column,
            message=message,
            evidence=f"{self.label} {fingerprint(self.body)}",
            redact=self.spans,
        )


def _single_line_key(number: int, line: str, match: re.Match[str], end_at: int) -> KeyBlock | None:
    raw = line[match.end() : end_at]
    body = raw
    for escape in ("\\n", "\\r", "\\"):
        body = body.replace(escape, "")
    body = "".join(body.split())
    if not body or not set(body) <= _BASE64_CHARS or not _plausible_key(body):
        return None
    return KeyBlock(
        match.group("label"),
        number,
        match.start() + 1,
        number,
        ((number, match.end() + 1, end_at + 1),),
        body,
    )


def _multi_line_key(
    lines: tuple[str, ...], number: int, match: re.Match[str], end_marker: str
) -> KeyBlock | None:
    spans: list[tuple[int, int, int]] = []
    parts: list[str] = []
    last = number
    ended = False
    for index in range(number, min(len(lines), number + _PEM_MAX_LINES)):
        line = lines[index]
        current = index + 1
        if end_marker in line:
            last, ended = current, True
            break
        if "-----BEGIN " in line:
            break
        lo, hi = _content_span(line)
        if lo >= hi:
            continue  # a blank line, or a bare comment leader
        if not parts and _PEM_HEADER.match(line, lo, hi):
            continue  # Proc-Type, DEK-Info, Version, Comment
        core = _body_core(line)
        if core is None:
            return None
        lo, hi = core
        spans.append((current, lo + 1, hi + 1))
        parts.append(line[lo:hi])
        last = current
    body = "".join(parts)
    if not _plausible_key(body) or (not ended and len(body) < 4 * _PEM_MIN_BODY):
        return None
    return KeyBlock(match.group("label"), number, match.start() + 1, last, tuple(spans), body)


def private_key_blocks(lines: tuple[str, ...]) -> Iterator[KeyBlock]:
    """Every PEM or PGP private key block with real key material in ``lines``.

    A block's body is base64 lines (optionally wrapped in string syntax), or
    the text between the markers on one line with ``\\n`` escapes (JSON
    service-account files). Headers alone, ``...`` bodies and placeholders are
    not keys.
    """
    for index, line in enumerate(lines):
        if "PRIVATE KEY" not in line:
            continue
        number = index + 1
        pos = line.find("-----BEGIN ")
        while pos >= 0:
            match = _PEM_BEGIN.match(line, pos)
            if match is not None:
                end_marker = f"-----END {match.group('label')}-----"
                end_at = line.find(end_marker, match.end())
                if end_at >= 0:
                    block = _single_line_key(number, line, match, end_at)
                else:
                    block = _multi_line_key(lines, number, match, end_marker)
                if block is not None:
                    yield block
            pos = line.find("-----BEGIN ", pos + 1)
        pos = line.find("---- BEGIN SSH2 ")
        while pos >= 0:
            match = _SSH2_BEGIN.match(line, pos)
            if match is not None:
                end_marker = f"---- END {match.group('label')} ----"
                end_at = line.find(end_marker, match.end())
                if end_at >= 0:
                    block = _single_line_key(number, line, match, end_at)
                else:
                    block = _multi_line_key(lines, number, match, end_marker)
                if block is not None:
                    yield block
            pos = line.find("---- BEGIN SSH2 ", pos + 1)


# --- Keys in other forms ----------------------------------------------------------

# The SSH.com / RFC 4716 form PuTTYgen exports: four dashes and spaces.
_SSH2_BEGIN = re.compile(r"---- BEGIN (?P<label>SSH2 (?:ENCRYPTED )?PRIVATE KEY) ----")

_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,16384}={0,2}")
_B64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
_ENCODED_MAX_CHARS = 400_000


def _encoded(*markers: bytes) -> tuple[str, ...]:
    """The base64 text that encodes each marker, at each of the three byte alignments.

    Only characters whose six bits all come from the marker are kept, so the
    text appears in any base64 stream that holds the marker, wherever it sits
    (the approach of the AI packet layer's backstop).
    """
    needles = []
    for marker in markers:
        for skew in range(3):
            encoded = base64.b64encode(b"\0" * skew + marker).decode("ascii")
            first = -(-8 * skew // 6)
            last = (8 * (skew + len(marker)) - 6) // 6
            needles.append(encoded[first : last + 1])
    return tuple(needles)


_ENCODED_KEY = _encoded(b"PRIVATE KEY", b"Private-Lines")


def _decoded_texts(blob: str) -> Iterator[str]:
    """``blob`` decoded from each of the four character offsets of a base64 group."""
    core = blob.rstrip("=")
    for skip in range(4):
        chunk = core[skip:]
        if len(chunk) % 4 == 1:
            chunk = chunk[:-1]  # a lone character holds no whole byte
        chunk += "=" * (-len(chunk) % 4)
        try:
            yield base64.b64decode(chunk, validate=True).decode("latin-1")
        except (binascii.Error, ValueError):
            continue


def _decoded_key(blob: str) -> KeyBlock | None:
    """The first private key block in the text that ``blob`` encodes."""
    for text in _decoded_texts(blob):
        if "PRIVATE KEY" not in text and "Private-Lines" not in text:
            continue
        inner = tuple(text.replace("\r\n", "\n").split("\n"))
        for block in (*private_key_blocks(inner), *_putty_blocks(inner, require_header=True)):
            return block
    return None


def encoded_key_blocks(lines: tuple[str, ...]) -> Iterator[KeyBlock]:
    """Private keys held as base64 (a Kubernetes ``tls.key``, Helm values, a constant).

    A blob is a base64 run that holds the encoding of ``PRIVATE KEY`` or
    ``Private-Lines`` at any byte alignment, with the lines after it that
    hold nothing but base64 when the run ends its line (a value wrapped at
    76 columns). It is a key only if its decoded text holds a private key
    block that :func:`private_key_blocks` or a PuTTY body check accepts, so
    the precision is that of the plain forms. Every base64 line of the blob
    is redacted.
    """
    index = 0
    while index < len(lines):
        line = lines[index]
        if not any(needle in line for needle in _ENCODED_KEY):
            index += 1
            continue
        stop = index
        for run in _B64_RUN.finditer(line):
            if not any(needle in run.group() for needle in _ENCODED_KEY):
                continue
            spans = [(index + 1, run.start() + 1, run.end() + 1)]
            parts = [run.group()]
            last = index
            if run.end() == _content_span(line)[1]:
                while last + 1 < len(lines) and last - index < _PEM_MAX_LINES:
                    if parts[-1].endswith("=") or sum(map(len, parts)) > _ENCODED_MAX_CHARS:
                        break  # padding ends one encoded value
                    following = lines[last + 1]
                    lo, hi = _content_span(following)
                    if hi - lo < 4 or not set(following[lo:hi].rstrip("=")) <= _B64_ALPHABET:
                        break
                    last += 1
                    spans.append((last + 1, lo + 1, hi + 1))
                    parts.append(following[lo:hi])
            inner = _decoded_key("".join(parts))
            if inner is not None:
                yield KeyBlock(
                    f"base64-encoded {inner.label}",
                    index + 1,
                    run.start() + 1,
                    last + 1,
                    tuple(spans),
                    "".join(parts),
                )
                stop = max(stop, last)
        index = stop + 1


_PUTTY_PRIVATE = re.compile(r"Private-Lines:[ \t]{0,5}(?P<count>[0-9]{1,3})[ \t]{0,5}$")
_PUTTY_HEADER = "PuTTY-User-Key-File-"
_PUTTY_HEADER_LINES = 40


def _putty_blocks(lines: tuple[str, ...], *, require_header: bool = False) -> Iterator[KeyBlock]:
    """PuTTY ``.ppk`` private bodies: ``Private-Lines: N`` and the N base64 lines after it.

    Outside key files the ``PuTTY-User-Key-File-`` header must come first
    (``require_header``). Lines may carry string syntax or comment leaders,
    as PEM body lines may.
    """
    for index, line in enumerate(lines):
        if "Private-Lines:" not in line:
            continue
        lo, hi = _content_span(line)
        match = _PUTTY_PRIVATE.match(line, lo, hi)
        if match is None:
            continue
        if require_header:
            before = lines[max(0, index - _PUTTY_HEADER_LINES) : index]
            if not any(_PUTTY_HEADER in item for item in before):
                continue
        count = int(match.group("count"))
        spans: list[tuple[int, int, int]] = []
        parts: list[str] = []
        for k in range(index + 1, min(len(lines), index + 1 + count)):
            core = _body_core(lines[k])
            if core is None:
                break
            spans.append((k + 1, core[0] + 1, core[1] + 1))
            parts.append(lines[k][core[0] : core[1]])
        body = "".join(parts)
        if count and len(parts) == count and _plausible_key(body):
            yield KeyBlock(
                "PuTTY private key", index + 1, lo + 1, index + 1 + count, tuple(spans), body
            )


# age (age-encryption.org) identities: Bech32 with the human-readable part
# "age-secret-key-", upper-cased, so the checksum tells a real key from a typed one.
_AGE_KEY = re.compile(
    r"(?<![A-Za-z0-9-])AGE-SECRET-KEY-1(?P<data>[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})"
    r"(?![A-Za-z0-9])"
)
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def bech32_polymod(hrp: str, values: list[int]) -> int:
    """The Bech32 checksum state of ``values`` (5-bit groups) after ``hrp``."""
    check = 1
    for value in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for bit, gen in enumerate(_BECH32_GEN):
            if top >> bit & 1:
                check ^= gen
    return check


def bech32_ok(hrp: str, data: str) -> bool:
    """Does Bech32 ``data`` (lower case, checksum included) verify for ``hrp``?"""
    return bech32_polymod(hrp, [_BECH32.index(c) for c in data]) == 1


def _age_keys(ctx: FileContext) -> Iterator[Token]:
    for number, full, match in _line_matches(ctx, _AGE_KEY, ("AGE-SECRET-KEY-1",)):
        if bech32_ok("age-secret-key-", match.group("data").lower()):
            yield Token(number, match.start(), match.end(), match.group(), full)


# JSON Web Keys: the private members of an RSA, EC or OKP key ("d" for all three).
_JWK_MEMBER = re.compile(
    r"(?<![A-Za-z0-9_])[\"']?(?P<member>d|p|q|dp|dq|qi)[\"']?[ \t]{0,3}[:=][ \t]{0,3}"
    r"[\"'](?P<value>[A-Za-z0-9_-]{20,4096})[\"']"
)
_JWK_TYPE = re.compile(r"[\"']?kty[\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"'](?:RSA|EC|OKP)[\"']")
_JWK_LINES = 15
_JWK_MIN_D = 32


def _same_object_kty(lines: tuple[str, ...], index: int, column: int, lo: int, hi: int) -> bool:
    """Is there a ``kty`` of RSA, EC or OKP in the object that holds ``d`` at ``index``?

    The object is approximated as the text between ``kty`` and ``d`` without a
    closing brace, within ``lines[lo:hi]``.
    """
    for k in range(lo, hi):
        for kty in _JWK_TYPE.finditer(lines[k][:8000]):
            if (k, kty.start()) < (index, column):
                between = [lines[k][kty.end() :], *lines[k + 1 : index], lines[index][:column]]
                if k == index:
                    between = [lines[k][kty.end() : column]]
            else:
                between = [lines[index][column:], *lines[index + 1 : k], lines[k][: kty.start()]]
                if k == index:
                    between = [lines[k][column : kty.start()]]
            if not any("}" in part for part in between):
                return True
    return False


def _jwk_keys(ctx: FileContext) -> Iterator[Hit]:
    lines = ctx.lines
    needles = ('"d"', "'d'", "d:", "d=", "d =")
    for number, _, match in _line_matches(ctx, _JWK_MEMBER, needles):
        value = match.group("value")
        if match.group("member") != "d" or len(value) < _JWK_MIN_D:
            continue
        if is_fake_token(value) or len(set(value)) < 16:
            continue
        lo, hi = max(0, number - 1 - _JWK_LINES), min(len(lines), number + _JWK_LINES)
        if not _same_object_kty(lines, number - 1, match.start(), lo, hi):
            continue
        spans = {(number, match.start("value") + 1, match.end("value") + 1)}
        spans.update(
            (k + 1, member.start("value") + 1, member.end("value") + 1)
            for k in range(lo, hi)
            for member in _JWK_MEMBER.finditer(lines[k])
        )
        end = max(span[0] for span in spans)
        yield Hit(
            number,
            end_line=end if end > number else None,
            column=match.start() + 1,
            message="Private key (JSON Web Key) in the change",
            evidence=f"JWK private key {fingerprint(value)}",
            redact=tuple(sorted(spans)),
        )


# --- URL credentials --------------------------------------------------------------

URL_CREDENTIALS = re.compile(
    r"(?<![A-Za-z0-9+.-])(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{1,20})://"
    r"(?P<user>[^\s:/@?#\"'`<>]{0,128}):(?P<password>[^\s/?#\"'`<>]{1,256})"
    r"@(?P<host>\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9._~-]{1,253})"
)

_LOCAL_HOSTS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",  # noqa: S104 (a host name to recognise, not a bind)
        "[::1]",
        "host.docker.internal",
    }
)
_EXAMPLE_SUFFIXES = (".local", ".localhost", ".test", ".example", ".invalid")
_EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")


def _local_or_example(host: str) -> bool:
    host = host.lower().rstrip(".")
    if host in _LOCAL_HOSTS or host.startswith("127."):
        return True
    if host.endswith(_EXAMPLE_SUFFIXES):
        return True
    return any(host == d or host.endswith("." + d) for d in _EXAMPLE_DOMAINS)


def real_url_password(match: re.Match[str], strict_hosts: bool = True) -> bool:
    """Is the password of a ``scheme://user:password@host`` match a real literal?

    The password runs to the last ``@`` before the host, so an unencoded ``@``
    in it does not cut it short.
    """
    user, password, host = match.group("user"), match.group("password"), match.group("host")
    return _real_password(user, password, host, strict_hosts)


def _real_password(user: str, password: str, host: str, strict_hosts: bool = True) -> bool:
    if is_placeholder(password) or password == user or user.lower() == "anonymous":
        return False  # anonymous FTP-style logins take an e-mail address, not a secret
    if password.isdigit() and len(password) <= 5:
        return False  # host:port, not a password
    if not strict_hosts:
        return True
    if _local_or_example(host):
        return False
    if "." not in host and not host.startswith("["):
        # A single-label host is a compose or cluster service name: local
        # development defaults are common there, real secrets are strong.
        return looks_random(password)
    return True


# A password in a URL's query (JDBC, ODBC-style URLs): scheme://host...?password=value.
_QUERY_PASSWORD = re.compile(
    r"(?<![A-Za-z0-9+.:-])[A-Za-z][A-Za-z0-9+.:-]{1,30}://"
    r"(?P<host>\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9._~-]{1,253})"
    r"[^\s\"'`<>]{0,512}?[?&;](?i:password|passwd|pwd)="
    r"(?P<password>[^&;\s\"'`<>#]{1,256})"
)
_QUERY_USER = re.compile(r"[?&;](?i:user|username|uid)=(?P<user>[^&;\s\"'`<>#]{1,128})")

# ADO.NET, ODBC, libpq and Azure connection strings: Key=Value pairs.
_CONN_SECRET = re.compile(
    r"(?:^|(?<=[;\"'`\s]))(?P<key>(?i:password|pwd|accountkey|sharedaccesskey))"
    r"[ \t]{0,3}=[ \t]{0,3}(?P<value>\{[^}\r\n]{1,256}\}|[^;\"'`\s{][^;\"'`\s]{0,255})"
)
_CONN_KEY = re.compile(
    r"(?:^|[;\"'`\s])(?i:server|data source|host|hostname|address|addr|user id|uid|user|"
    r"accountname|endpoint|database|initial catalog|dbname|defaultendpointsprotocol|"
    r"sharedaccesskeyname)[ \t]{0,3}="
)
_CONN_HOST = re.compile(
    r"(?:^|[;\"'`\s])(?i:server|data source|host|hostname|address|addr)[ \t]{0,3}=[ \t]{0,3}"
    r"(?:tcp:)?(?P<host>[^;,\\\"'`\s]{1,253})"
)
_DEV_STORAGE = ("devstoreaccount1", "usedevelopmentstorage")


def _query_passwords(line: str, match: re.Match[str]) -> tuple[int, int] | None:
    """The span of a real password in a URL's query (``?user=app&password=...``)."""
    password, host = match.group("password"), match.group("host")
    user = _QUERY_USER.search(line, match.start(), match.end())
    name = user.group("user") if user is not None else ""
    if not _real_password(name, password, host):
        return None
    return match.span("password")


def _connection_secret(line: str, match: re.Match[str]) -> bool:
    """Is a ``Password=...`` match a literal secret in a real connection string?"""
    if _CONN_KEY.search(line) is None or ";" not in line:
        return False
    lowered = line.lower()
    if any(marker in lowered for marker in _DEV_STORAGE):
        return False  # the Azurite and storage-emulator account, published by Microsoft
    value = match.group("value").strip("{}")
    if is_placeholder(value) or (value.isdigit() and len(value) <= 5):
        return False
    host = _CONN_HOST.search(line)
    if host is None:
        return True
    name = host.group("host").lower()
    if name.startswith("(localdb)") or name in (".", "(local)"):
        return False
    return _real_password("", value, name.split(":", 1)[0])


# --- Assignments ------------------------------------------------------------------

_ASSIGNMENT = re.compile(
    r"(?<![A-Za-z0-9_])[\"']?(?P<name>[A-Za-z_][A-Za-z0-9_.-]{0,80})[\"']?\]?"
    r"[ \t]{0,3}(?::[ \t]{0,3}[A-Za-z_&*\[(][A-Za-z0-9_\[\]., |&<>'*()]{0,40}?[ \t]{0,3}(?==))?"
    r"(?::=|=>|=|:)[ \t]{0,5}"
    r"(?:(?P<q>[\"'`])(?P<quoted>[^\"'`\r\n]{1,512})(?P=q)|(?P<bare>[^\s\"'`,;#]{1,512})(?=[\s,;#]|$))"
)
_NAME_NEEDLES = ("pass", "pwd", "secret", "token", "key", "credential")

# An Authorization header value after its scheme: "Authorization": "Bearer <token>",
# -H "Authorization: Basic <base64>".
_AUTHORIZATION = re.compile(
    r"(?i:authorization)[\"']?[ \t]{0,3}[:=,][ \t]{0,3}[\"'`]?[ \t]{0,3}"
    r"(?i:bearer|basic|token)[ \t]{1,3}(?P<value>[A-Za-z0-9._~+/=-]{12,512})(?![A-Za-z0-9._~+/=-])"
)
_UNQUOTED_LANGUAGES = frozenset({"yaml", "text", "shell", "dockerfile"})


def _assignment_value(match: re.Match[str], language: str) -> tuple[str, int, int] | None:
    if match.group("quoted") is not None:
        return match.group("quoted"), match.start("quoted"), match.end("quoted")
    if language not in _UNQUOTED_LANGUAGES:
        return None  # a bare word in code is a reference, not a literal
    return match.group("bare"), match.start("bare"), match.end("bare")


# --- Credential and .env files ----------------------------------------------------

_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def is_template_path(path: str) -> bool:
    return _basename(path).lower().endswith(_TEMPLATE_SUFFIXES)


def is_env_file(path: str) -> bool:
    """``.env``, ``.env.*``, ``*.env`` and direnv's ``.envrc``, but not templates or vaults."""
    name = _basename(path)
    if is_template_path(path) or name == ".env.vault":
        return False
    if name in (".env", ".envrc") or name.startswith(".env."):
        return True
    return name.endswith(".env")


_CREDENTIAL_NAMES = frozenset(
    {
        ".netrc",
        "_netrc",
        ".pypirc",
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".git-credentials",
        "credentials",
        ".credentials",
        "credentials.json",
        "credentials.yml",
        "credentials.yaml",
        "credentials.toml",
        "credentials.ini",
    }
)
_KEY_NAMES = frozenset(
    {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
)
_KEY_SUFFIXES = (".pem", ".key", ".ppk")


def credential_kind(path: str) -> str | None:
    """Which credential file format ``path`` is (``None`` for any other file)."""
    if is_template_path(path):
        return None
    name = _basename(path)
    lowered = name.lower()
    if lowered in _CREDENTIAL_NAMES:
        return lowered.lstrip("_").lstrip(".") if lowered != "_netrc" else "netrc"
    if lowered.startswith("client_secret") and lowered.endswith(".json"):
        return "credentials.json"
    if lowered in _KEY_NAMES or lowered.endswith(_KEY_SUFFIXES):
        return "key"
    if lowered == "gradle.properties":
        return "gradle.properties"  # ~/.gradle: ossrhPassword, signing.password
    if lowered == "settings.xml" and "/res/" not in "/" + path:  # not an Android resource
        return "maven-settings"  # ~/.m2: <server><password>
    if lowered in _KUBECONFIG_NAMES or lowered.endswith(".kubeconfig") or _parent_is(path, ".kube"):
        return "kubeconfig" if lowered != "config.json" else None
    if lowered == "config.json" and _parent_is(path, ".docker"):
        return "docker-config"
    return None


_KUBECONFIG_NAMES = frozenset({"kubeconfig", "kubeconfig.yaml", "kubeconfig.yml"})


def _parent_is(path: str, directory: str) -> bool:
    parts = path.rsplit("/", 2)
    return (
        len(parts) >= 2
        and parts[-2] == directory
        and (directory != ".kube" or parts[-1] == "config")
    )


_ENV_LINE = re.compile(
    r"[ \t]{0,20}(?:export[ \t]{1,5})?(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,100})"
    r"[ \t]{0,5}[=:][ \t]{0,5}"
)
_INI_LINE = re.compile(
    r"[ \t]{0,20}(?P<key>[A-Za-z_][A-Za-z0-9_. -]{0,100}?)[ \t]{0,5}[=:][ \t]{0,5}"
)
_NETRC_PASSWORD = re.compile(r"(?:^|[ \t])(?:password|passwd)[ \t]{1,20}(?P<value>[^\s]{1,512})")
_NPM_AUTH = re.compile(
    r"(?:^|[ \t:])(?P<key>_authToken|_auth|_password|npmAuthToken|npmAuthIdent)"
    r"[ \t]{0,5}[=:][ \t]{0,5}"
)
_JSON_PAIR = re.compile(
    r"[\"'](?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,80})[\"'][ \t]{0,5}:[ \t]{0,5}"
    r"\"(?P<value>(?:[^\"\\\r\n]|\\.){1,8000})\""
)


def _value_span(line: str, start: int) -> tuple[int, int] | None:
    """Span of the value starting at ``start``: quoted, or bare up to an inline comment."""
    rest = line[start:]
    if not rest.strip():
        return None
    if rest[0] in "\"'":
        close = rest.find(rest[0], 1)
        end = len(line.rstrip("\r")) if close < 0 else start + close
        return (start + 1, end) if end > start + 1 else None
    hi = len(line.rstrip("\r\n"))
    for marker in (" #", "\t#", " ;"):
        cut = line.find(marker, start)
        if cut >= 0:
            hi = min(hi, cut)
    while hi > start and line[hi - 1] in " \t":
        hi -= 1
    return (start, hi) if hi > start else None


def _env_secret(key: str, value: str) -> bool:
    """Does a ``.env`` entry hold a real secret (and not a setting or a placeholder)?"""
    if is_placeholder(value) or is_public_name(key) or is_fake_token(value):
        return False
    url = URL_CREDENTIALS.search(value)
    if url is not None:
        return real_url_password(url, strict_hosts=False)
    if "://" in value:
        return False
    if is_secret_name(key):
        short_number = value.isdigit() and len(value) < 8
        return len(value) >= 6 and not short_number and not is_known_hash(value)
    if any(s in _NAME_EXCLUDED or s in _REVISION_WORDS for s in name_segments(key)):
        return False  # BUILD_ID, GIT_SHA, RELEASE_COMMITISH: not secrets however random
    return looks_random(value, minimum=20)


# Names of Git revisions and releases, whose values (commit IDs) look random but are public.
# Only for keys that are not secret names: GIT_COMMIT_TOKEN is still a token.
_REVISION_WORDS = frozenset({"commit", "commitish", "committish", "rev", "revision", "tag"})


_MAVEN_SECRET = re.compile(r"<(?P<key>password|passphrase)>(?P<value>[^<\r\n]{1,512})</(?P=key)>")


def _docker_auth(value: str) -> bool:
    """Does a Docker ``auth`` value (base64 of ``user:secret``) hold a literal secret?"""
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    user, colon, secret = decoded.partition(":")
    return bool(colon) and secret != user and not is_placeholder(secret)


def _credential_secret(key: str, value: str) -> bool:
    """Does a credential-file entry hold a literal secret?"""
    if key.lower() == "auth":
        return _docker_auth(value)
    if is_placeholder(value) or is_fake_token(value):
        return False
    lowered = key.lower().strip()
    if lowered in (
        "aws_secret_access_key",
        "aws_session_token",
        "_authtoken",
        "_auth",
        "_password",
    ):
        return True
    if lowered in (
        "npmauthtoken",
        "npmauthident",
        "client_secret",
        "refresh_token",
        "private_key",
        "client-key-data",
    ):
        return True
    return is_secret_name(key)


# --- Rules ------------------------------------------------------------------------

_PROVIDER_HINT = (
    "Revoke the credential at the provider now (it is in the Git history), then load it "
    "from a secret store or an environment variable."
)


@rule(
    id="secrets/private-key",
    severity="error",
    title="Private key",
    rationale=(
        "A committed private key is compromised for good: anyone with the history can "
        "impersonate its owner, decrypt traffic or sign as them. PEM, PGP and SSH.com "
        "blocks are found in clear or base64-encoded (a Kubernetes tls.key), and so are "
        "PuTTY key bodies, age identities (by their checksum) and JSON Web Keys with private "
        "members. A header alone or a placeholder body is not reported."
    ),
    hint=(
        "Remove the key, rotate it, and load keys from a secret store or a file outside "
        "the repository."
    ),
    tags={"secrets", "cwe-798"},
)
def private_key(ctx: FileContext) -> Iterator[Hit]:
    """A private key: PEM (RSA, EC, DSA, OpenSSH, PKCS#8, encrypted), PGP or SSH.com
    blocks, plain or base64-encoded; PuTTY bodies; age identities; private JWKs.

    The hit spans the block from its BEGIN line; every body line is redacted.
    """
    if not ctx.added_lines:
        return
    lines = ctx.lines
    blocks = (
        *private_key_blocks(lines),
        *encoded_key_blocks(lines),
        *_putty_blocks(lines, require_header=True),
    )
    for block in blocks:
        yield block.hit(f"Private key ({block.label}) in the change")
    for token in _age_keys(ctx):
        yield Hit(
            token.line,
            column=token.start + 1,
            message="Private key (age secret key) in the change",
            evidence=f"age secret key {fingerprint(token.value)}",
            redact=((token.line, token.start + 1, token.end + 1),),
        )
    yield from _jwk_keys(ctx)


def _provider_rule(rule_id: str, title: str, rationale: str, severity: str = "error") -> None:
    def check(ctx: FileContext) -> Iterator[Hit]:
        return _provider_hits(ctx, rule_id)

    check.__name__ = rule_id.split("/", 1)[1].replace("-", "_")
    check.__doc__ = rationale
    rule(
        id=rule_id,
        severity=severity,  # type: ignore[arg-type]
        title=title,
        rationale=rationale,
        hint=_PROVIDER_HINT,
        tags={"secrets", "cwe-798"},
    )(check)


_provider_rule(
    "secrets/aws-access-key",
    "AWS access key ID",
    "An AKIA/ASIA access key ID names a live AWS credential and is usually committed next to "
    "its secret. The documentation IDs ending in EXAMPLE are canaries and only a note.",
)
_provider_rule(
    "secrets/aws-secret-key",
    "AWS secret access key",
    "A 40-character secret assigned to an AWS secret access key name grants the key's AWS "
    "permissions. The documentation secret ending in EXAMPLEKEY is a canary and only a note.",
)
_provider_rule(
    "secrets/github-token",
    "GitHub token",
    "A GitHub personal access, OAuth, app or refresh token gives repository and API access. "
    "Classic tokens (ghp_, gho_, ghu_, ghs_, ghr_) must carry a valid CRC32 checksum, so "
    "hand-typed fakes are not reported; fine-grained github_pat_ tokens are checked by shape. "
    "GitHub's documentation token is a canary and only a note.",
)
_provider_rule(
    "secrets/gitlab-token",
    "GitLab token",
    "A GitLab personal, deploy, runner, CI job, feed, OAuth or trigger token gives access to "
    "projects, registries or runners.",
)
_provider_rule(
    "secrets/slack-token",
    "Slack token",
    "A Slack bot, user, app-level or refresh token can read and post as the workspace app.",
)
_provider_rule(
    "secrets/slack-webhook",
    "Slack webhook URL",
    "Anyone with an incoming-webhook URL can post into its channel; the path is the secret.",
)
_provider_rule(
    "secrets/stripe-live-key",
    "Stripe live secret key",
    "A live secret or restricted Stripe key moves real money. Test keys (sk_test_) and "
    "publishable keys (pk_) are not reported; Stripe's documentation sample bodies are "
    "canaries and only a note.",
)
_provider_rule(
    "secrets/google-api-key",
    "Google API key",
    "A Google API key bills its project and may unlock restricted APIs. Keys in Firebase "
    "configuration or browser-exposed variables (VITE_, NEXT_PUBLIC_ and the like) are public "
    "by design and are not reported.",
)
_provider_rule(
    "secrets/openai-key",
    "OpenAI API key",
    "An OpenAI project, service-account, admin or legacy key bills the organisation and "
    "exposes its data.",
)
_provider_rule(
    "secrets/anthropic-key",
    "Anthropic API key",
    "An Anthropic API, admin or OAuth key bills the organisation and exposes its workspaces.",
)
_provider_rule(
    "secrets/npm-token",
    "npm access token",
    "An npm token can publish packages under the owner's name: a supply-chain compromise.",
)
_provider_rule(
    "secrets/pypi-token",
    "PyPI API token",
    "A PyPI (or TestPyPI) macaroon token can upload releases of the owner's projects.",
)
_provider_rule(
    "secrets/provider-token",
    "Provider access token",
    "A token in a provider's documented format (Hugging Face, SendGrid, Shopify, "
    "DigitalOcean, Databricks, Vault, Terraform Cloud, Doppler, Grafana, Linear, Postman, "
    "PlanetScale, Pulumi, RubyGems, Heroku, Fly.io, Perplexity) acts as its owner at that "
    "provider; the message names the provider. An Azure AD client secret has a less "
    "distinctive shape and is a warning.",
)
_provider_rule(
    "secrets/supabase-service-key",
    "Supabase service key",
    "A Supabase service_role JWT or sb_secret_ key bypasses row-level security and reads and "
    "writes every table. Anon JWTs and sb_publishable_ keys are public by design and are not "
    "reported here; the keys of a local supabase start stack (issuer supabase-demo) are "
    "canaries and only a note.",
)
_provider_rule(
    "secrets/jwt",
    "JSON Web Token",
    "A signed JWT is a bearer credential until it expires, and expiry is often far away or "
    "absent. It may also be a harmless fixture, so this is a warning; the jwt.io sample is a "
    "canary and only a note.",
    severity="warning",
)


_NOTE_CLASSES = frozenset({"test", "docs"})
"""Classes where fixtures and samples are common: heuristic rules report less there."""


@rule(
    id="secrets/url-credentials",
    severity="error",
    title="Credentials in a URL",
    rationale=(
        "A password or token in a URL's user-info part travels into logs, shell history and "
        "error reports. Placeholders, references (${VAR}, $VAR, {password}, %s), a password equal "
        "to the user name, anonymous logins, documentation defaults and loopback or example hosts "
        "are not reported; on a single-label service host (a compose or cluster name) only a "
        "strong password is. The same holds for a password in a URL's query (JDBC "
        "?password=) and in a Key=Value connection string (ADO.NET, ODBC, libpq, Azure "
        "AccountKey). In test and documentation files, where URL fixtures and samples are "
        "common, a hit is a warning."
    ),
    hint="Pass the password separately (an environment variable, a secret store, a .netrc).",
    tags={"secrets", "cwe-798"},
)
def url_credentials(ctx: FileContext) -> Iterator[Hit]:
    """``scheme://user:password@host``, a query or a connection-string password, literal."""
    covered: dict[int, list[tuple[int, int]]] | None = None
    found: list[tuple[int, int, int, int, str]] = []  # line, column, start, end, message
    for number, _, match in _line_matches(ctx, URL_CREDENTIALS, ("@",)):
        if real_url_password(match):
            start, end = match.span("password")
            message = f"Password in a {match.group('scheme')} URL"
            found.append((number, match.start() + 1, start, end, message))
    for number, full, match in _line_matches(ctx, _QUERY_PASSWORD, ("pass", "pwd"), folded=True):
        span = _query_passwords(full, match)
        if span is not None:
            found.append((number, span[0] + 1, *span, "Password in a URL query"))
    needles = ("password", "pwd", "accountkey", "sharedaccesskey")
    for number, full, match in _line_matches(ctx, _CONN_SECRET, needles, folded=True):
        if _connection_secret(full, match):
            start, end = match.span("value")
            if full[start] == "{":
                start, end = start + 1, end - 1
            message = f"{match.group('key')} in a connection string"
            found.append((number, match.start() + 1, start, end, message))
    reported: dict[int, list[tuple[int, int]]] = {}
    for number, column, start, end, message in found:
        if covered is None:
            covered = _provider_spans(ctx)
        spans = (*covered.get(number, ()), *reported.get(number, ()))
        if any(lo < end and start < hi for lo, hi in spans):
            continue  # a provider token, or a password another form already reports
        reported.setdefault(number, []).append((start, end))
        value = ctx.lines[number - 1][start:end]
        yield Hit(
            number,
            column=column,
            message=message,
            evidence=f"url-password {fingerprint(value)}",
            redact=((number, start + 1, end + 1),),
            severity="warning" if ctx.file_class in _NOTE_CLASSES else None,
        )


@rule(
    id="secrets/generic-assignment",
    severity="warning",
    title="Secret-looking value assigned to a secret name",
    rationale=(
        "A literal with the length and entropy of generated key material, assigned to a name "
        "like password, secret, token or api_key, or sent as an Authorization header, is most "
        "likely a real credential. Empty "
        "strings, placeholders, references, password hashes, words and identifiers are not "
        "reported, nor are values a provider rule, .env or credential-file rule already "
        "reports. In test and documentation files and in-file test regions, where fixtures are "
        "common, a hit is only a note."
    ),
    hint="Load the value from the environment or a secret store, and rotate it if it was real.",
    tags={"secrets", "cwe-798"},
)
def generic_assignment(ctx: FileContext) -> Iterator[Hit]:
    """``name = "value"`` (``name: value`` in YAML, INI and shell) with a random literal."""
    if is_env_file(ctx.path) or credential_kind(ctx.path) is not None:
        return
    covered: dict[int, list[tuple[int, int]]] | None = None
    candidates: list[tuple[int, str, int, int]] = []
    for number, _, match in _line_matches(ctx, _ASSIGNMENT, _NAME_NEEDLES, folded=True):
        if not is_secret_name(match.group("name")):
            continue
        found = _assignment_value(match, ctx.language)
        if found is not None:
            candidates.append((number, *found))
    for number, _, match in _line_matches(ctx, _AUTHORIZATION, ("authorization",), folded=True):
        candidates.append((number, match.group("value"), *match.span("value")))
    seen: set[tuple[int, int]] = set()
    for number, value, start, end in candidates:
        if (number, start) in seen or is_placeholder(value) or not looks_random(value):
            continue
        seen.add((number, start))
        if covered is None:
            covered = _provider_spans(ctx)
        if any(lo < end and start < hi for lo, hi in covered.get(number, ())):
            continue
        fixture = ctx.file_class in _NOTE_CLASSES or ctx.in_test_region(number)
        yield Hit(
            number,
            column=start + 1,
            message="Secret-looking literal assigned to a secret name",
            evidence=f"assignment {fingerprint(value)}",
            redact=((number, start + 1, end + 1),),
            severity="note" if fixture else None,
        )


@rule(
    id="secrets/env-file",
    severity="error",
    title=".env file with real secrets",
    scope="file",
    rationale=(
        "A committed .env file is meant to stay on one machine; a real secret in it is leaked "
        "to everyone with the history. Templates (*.example, *.sample, *.template, *.dist) are "
        "not checked, and settings, placeholders, references and browser-exposed variables "
        "(VITE_, NEXT_PUBLIC_ and the like) are fine: only a secret-named key with a literal "
        "value, a random-looking value or a URL with a password is reported."
    ),
    hint=(
        "Remove the file from Git (add it to .gitignore), rotate the values and commit a "
        ".env.example instead."
    ),
    tags={"secrets", "cwe-798"},
)
def env_file(ctx: FileContext) -> Iterator[Hit]:
    """Each changed ``KEY=value`` line of a ``.env`` file whose value is a real secret."""
    if not is_env_file(ctx.path) or not ctx.new_text or not ctx.added_lines:
        return
    lines = ctx.lines
    keys: set[int] | None = None
    for number in sorted(ctx.added_lines):
        if number > len(lines):
            continue
        line = lines[number - 1]
        if line.lstrip().startswith("#"):
            continue
        match = _ENV_LINE.match(line[:4000])
        if match is None:
            continue
        span = _value_span(line, match.end())
        if span is None:
            continue
        lo, hi = span
        key, value = match.group("key"), line[lo:hi]
        if "-----BEGIN " in value:
            if keys is None:
                keys = {block.begin for block in private_key_blocks(lines)}
            if number not in keys:
                continue  # a key header with a placeholder body
        elif not _env_secret(key, value):
            continue
        yield Hit(
            number,
            column=lo + 1,
            message=f"Secret value for {key} in a .env file",
            evidence=f"env {fingerprint(value)}",
            redact=((number, lo + 1, hi + 1),),
        )


def _credential_values(
    kind: str, lines: tuple[str, ...], number: int
) -> Iterator[tuple[int, int, str]]:
    """``(start, end, key)`` of the literal secret values on line ``number``."""
    line = lines[number - 1][:8000]
    if kind == "netrc":
        for match in _NETRC_PASSWORD.finditer(line):
            yield match.start("value"), match.end("value"), "password"
        return
    if kind == "git-credentials":
        for match in URL_CREDENTIALS.finditer(line):
            if real_url_password(match, strict_hosts=False):
                yield match.start("password"), match.end("password"), "password"
        return
    if kind in ("npmrc", "yarnrc", "yarnrc.yml"):
        for match in _NPM_AUTH.finditer(line):
            span = _value_span(line, match.end())
            if span is not None:
                yield span[0], span[1], match.group("key")
        return
    if kind in ("credentials.json", "docker-config"):
        for match in _JSON_PAIR.finditer(line):
            yield match.start("value"), match.end("value"), match.group("key")
        return
    if kind == "maven-settings":
        for match in _MAVEN_SECRET.finditer(line):
            value = match.group("value")
            if not (value.startswith("{") and value.endswith("}")):  # Maven-encrypted
                yield match.start("value"), match.end("value"), match.group("key")
        return
    if line.lstrip().startswith(("#", ";", "[")):
        return
    match = _INI_LINE.match(line)
    if match is not None:
        span = _value_span(line, match.end())
        if span is not None:
            yield span[0], span[1], match.group("key")


@rule(
    id="secrets/credentials-file",
    severity="error",
    title="Credential file with real secrets",
    scope="file",
    rationale=(
        "Files like .netrc, .pypirc, .npmrc, .git-credentials, AWS credentials, Google "
        "credentials.json, Docker config.json, kubeconfig, Gradle gradle.properties, Maven "
        "settings.xml and private key files exist to hold secrets; committed with literal "
        "values they leak them. Templates (*.example, *.sample, *.template, *.dist) and files "
        "with only placeholders or references (${NPM_TOKEN}) are fine; a .pem holding only "
        "certificates is not a key file."
    ),
    hint=(
        "Remove the file from Git, rotate what it held, and keep it in the home directory "
        "or a secret store."
    ),
    tags={"secrets", "cwe-798"},
)
def credentials_file(ctx: FileContext) -> Iterator[Hit]:
    """Each changed line of a credential file that holds a literal secret value."""
    kind = credential_kind(ctx.path)
    if kind is None or not ctx.new_text or not ctx.added_lines:
        return
    lines = ctx.lines
    name = _basename(ctx.path)
    if kind == "key":
        for block in (*private_key_blocks(lines), *_putty_blocks(lines)):
            yield block.hit(f"Private key in {name}")
        return
    for number in sorted(ctx.added_lines):
        if number > len(lines):
            continue
        for lo, hi, key in _credential_values(kind, lines, number):
            value = lines[number - 1][lo:hi]
            if kind in ("netrc", "git-credentials"):
                if is_placeholder(value):
                    continue
            elif not _credential_secret(key, value):
                continue
            if "-----BEGIN " in value and not any(True for _ in private_key_blocks((value,))):
                continue  # a private_key field with a placeholder body
            yield Hit(
                number,
                column=lo + 1,
                message=f"Secret value for {key.strip()} in {name}",
                evidence=f"credential {fingerprint(value)}",
                redact=((number, lo + 1, hi + 1),),
            )
