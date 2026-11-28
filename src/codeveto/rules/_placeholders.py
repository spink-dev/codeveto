"""Placeholder and randomness checks for literal values (no rules here).

Shared by the secrets pack and other packs that judge whether a literal is a
real credential: :func:`is_placeholder` (empty values, references, template
fields, documentation stand-ins, defaults), :func:`looks_random` (the
length, variety and entropy of generated material), :func:`is_fake_token`
and :func:`name_segments`. A private module, so loading it registers no rule.
"""

from __future__ import annotations

import itertools
import math
import re


def _words(text: str) -> tuple[str, ...]:
    return tuple(text.split())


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

# Characters of a password or token, without code syntax (brackets, quotes, ; and ,).
_MATERIAL = re.compile(r"[A-Za-z0-9+/=_.~!@#$%^&*:?-]{1,512}")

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
        if rest is not None and not (_MATERIAL.fullmatch(rest) and looks_random(rest, minimum=8)):
            return True  # what is left is code or words, not key material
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


_CAMEL = re.compile(r"[A-Z]{2,}(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def name_segments(name: str) -> list[str]:
    """Lower-case words of an identifier (snake, kebab, dotted and camel case)."""
    words: list[str] = []
    for part in re.split(r"[^A-Za-z0-9]", name):
        words.extend(w.lower() for w in _CAMEL.findall(part))
    return words
