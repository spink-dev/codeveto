"""Linear rewrites of rule regexes match exactly what the old forms matched.

Each rule regex that let two adjacent unbounded repeats split one run between
them (``\\s*\\(?\\s*``) was rewritten into a linear form (``\\s*(?:\\(\\s*)?``).
For every string made of up to ``LENGTH`` tokens from a small alphabet that
covers the pattern's literals and the characters around the rewrite, the old
and the shipped pattern must agree on ``match``, ``fullmatch``, ``search`` and
``finditer``: the same spans and the same groups.
"""

from __future__ import annotations

import importlib
import itertools
import re

import pytest

LENGTH = 5
"""Tokens per string in the suite; the rewrites were also run once at 7."""


def _resolve(name: str) -> re.Pattern[str]:
    """``security._WW_NEW[0].regex`` -> that compiled pattern.

    A core module is named in full before a colon: ``codeveto.engine:_IGNORE``.
    """
    if ":" in name:
        module_name, _, path = name.partition(":")
    else:
        module_name, _, path = name.partition(".")
        module_name = f"codeveto.rules.{module_name}"
    value: object = importlib.import_module(module_name)
    for part in re.findall(r"\.?(\w+)|\[(\d+)\]", "." + path):
        attr, index = part
        value = getattr(value, attr) if attr else value[int(index)]  # type: ignore[index]
    assert isinstance(value, re.Pattern)
    return value


def _results(pattern: re.Pattern[str], text: str) -> tuple[object, ...]:
    def one(m: re.Match[str] | None) -> object:
        return None if m is None else (m.span(), m.groups())

    return (
        one(pattern.match(text)),
        one(pattern.fullmatch(text)),
        one(pattern.search(text)),
        tuple(one(m) for m in pattern.finditer(text)),
    )


def _runtime(name: str, sample: str) -> re.Pattern[str]:
    """A pattern a rule builds at run time: the template ``name`` with its placeholder filled."""
    module_name, _, attr = name.partition(".")
    template = getattr(importlib.import_module(f"codeveto.rules.{module_name}"), attr)
    assert isinstance(template, str)
    return re.compile(re.sub(r"\{\w+\}", lambda _: sample, template))


def differences(old: str, name: str | re.Pattern[str], tokens: list[str], length: int) -> list[str]:
    """Strings of up to ``length`` tokens on which old and new disagree."""
    new = name if isinstance(name, re.Pattern) else _resolve(name)
    is_bytes = isinstance(new.pattern, bytes)  # a bytes pattern runs on Latin-1 bytes
    old_pattern = re.compile(old.encode("latin-1") if is_bytes else old, new.flags)
    seen: set[str] = set()
    bad = []
    for size in range(length + 1):
        for parts in itertools.product(tokens, repeat=size):
            text = "".join(parts)
            if text in seen:
                continue
            seen.add(text)
            subject = text.encode("latin-1") if is_bytes else text
            if _results(old_pattern, subject) != _results(new, subject):  # type: ignore[arg-type]
                bad.append(text)
    return bad


CASES = [
    (
        "agent._BARE_BASH",
        r"(?<![\w(])Bash(?:\(\s*\*?\s*\))?(?=[\s,\"'\]]|$)",
        ["Bash", "(", ")", "*", " ", "\n", "x"],
    ),
    (
        "agent._CLAUDE_ALL_BASH",
        r"Bash(?:\(\s*(?::?\*|\*:\*|\*\*)?\s*\))?",
        ["Bash", "(", ")", "*", ":", " ", "\t"],
    ),
    (
        "rust._ALLOW",
        r"#[ \t]*!?[ \t]*\[[ \t]*allow[ \t]*\(",
        ["#", "!", "[", " ", "\t", "allow", "("],
    ),
    (
        "security._C_DECL",
        r"\A\s*(?:let|var|String|string)\s+([A-Za-z_$][\w$]{0,63})\s*;?\s*\Z",
        ["let", " ", "x", ";", "\n", "$", "="],
    ),
    (
        "security._FUNC_HEAD",
        r"\b(?:function|func|fun)\b|=>\s*\{\s*\Z|\)\s*(?::\s*[\w$.<>\[\]?, ]{1,80})?\s*"
        r"(?:throws\s+[\w$., ]{1,200})?\{\s*\Z",
        [")", " ", ":", "T", ",", "throws E", "{", "\n"],
    ),
    (
        "security._TLS_PATS[9].regex",
        r"\b(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier)\s*(?:\(\s*)?"
        r"(?:\(\s*\w+\s*,\s*\w+\s*\)\s*->|\{\s*_?\w*\s*,\s*_?\w*\s*->)\s*(?:\{\s*return\s+)?true\b",
        ["hostnameVerifier", "{", "(", "_", "h", ",", " ", "->", "true"],
    ),
    (
        "security._TLS_NEW[0].regex",
        r"\b(?:ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback|"
        r"RemoteCertificateValidationCallback)\s*\+?=\s*(?:delegate\s*)?(?:\([^()]{0,300}\)|"
        r"_|\w{1,32})?\s*(?:=>)?\s*(?:\{\s*)?(?:return\s+)?true\b",
        ["ServerCertificateValidationCallback=", " ", "delegate", "(a)", "x", "=>", "{", "true"],
    ),
    (
        "security._TLS_NEW[2].regex",
        r"\b(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier)\s*\(\s*"
        r"\(\s*_?\w*\s*(?::\s*\w{1,32}\s*)?,\s*_?\w*\s*(?::\s*\w{1,32}\s*)?\)\s*=>\s*true\b",
        ["hostnameVerifier(", "(", "_", "h", ":", ",", " ", ")=>true"],
    ),
    (
        "security._TLS_NEW[15].regex",
        r"\b(?:badCertificateCallback\s*=|onBadCertificate\s*:)\s*\(?\s*\([^()]{0,200}\)\s*"
        r"(?:=>\s*true\b|\{\s*return\s+true\s*;)",
        ["badCertificateCallback=", "(", ")", "c", " ", "=>true", "{return true;"],
    ),
    (
        "security._JWT_NEW[2].requires",
        r"algorithms?[\"']?\s*(?::|=>|,|\()\s*\[?\s*[\"']none[\"']",
        ["algorithms", '"', ":", "[", " ", "'none'", "=>", "NONE'"],
    ),
    (
        "security._WW_NEW[0].regex",
        r"(?<![\w$>:&])chmod\s*\(?\s*(0[0-7]{3,4}|0o[0-7]{3,4}|[1-9]\d{0,3})\b",
        ["chmod", " ", "(", "0755", "7", "\t", "x"],
    ),
    (
        "security._WW_NEW[4].regex",
        r"\bicacls(?:\.exe)?\b[^|;\n]{0,300}?/grant(?::r)?\s+[\"']?(?:Everyone|\*S-1-1-0)\s*:"
        r"\s*(?:\([A-Z]{1,4}\)){0,3}\(?(?:F|M|W)\b|\bFileSystemAccessRule\b\s*(?:\(|-ArgumentList)?"
        r"\s*\(?\s*[\"']Everyone[\"']\s*,\s*[\"']?(?:FullControl|Modify|Write)\b",
        ["FileSystemAccessRule", " ", "(", "-argumentlist", "'Everyone'", ",", "Write"],
    ),
    (
        "security._CSRF_NEW[0].regex",
        r"\bskip_(?:before|around)_action\s*\(?\s*:verify_authenticity_token\b|"
        r"\bskip_forgery_protection\b",
        ["skip_before_action", "(", " ", "\t", ":verify_authenticity_token", "x"],
    ),
    (
        "security._CORS_PATS[5].requires",
        r"\borigin\s*:\s*(?:true|[\"'`]\*[\"'`]|\(\s*\w{0,32}\s*,\s*(\w{1,32})\s*\)\s*=>\s*\1"
        r"\s*\(\s*null\s*,\s*true\s*\))",
        ["origin:", "(", " ", "a", ",", "cb", ")=>cb(null,true)"],
    ),
    (
        "security._CORS_PATS[11].regex",
        r"\baddAllowedOrigin(?:Pattern)?\s*\(\s*\"\*\"\s*\)|"
        r"\bsetAllowedOrigin(?:Pattern)?s\s*\(\s*(?:List\s*\.\s*of|Arrays\s*\.\s*asList|listOf|"
        r"mutableListOf|Collections\s*\.\s*singletonList|Seq|List)\s*\(\s*\"\*\"\s*\)\s*\)|"
        r"\ballowedOrigin(?:Pattern)?s\s*=\s*(?:listOf|mutableListOf|List\s*\.\s*of|Seq|List|\[)"
        r"\s*\(?\s*\"\*\"\s*[)\]]",
        ["allowedOrigins=", "listOf", "[", "(", " ", '"*"', ")"],
    ),
    (
        "security._CORS_NEW[1].regex",
        r"\.\s*SetIsOriginAllowed\s*\(\s*(?:\(\s*\w{0,32}\s*\)|\w{1,32}|_)\s*=>\s*true\b|"
        r"\.\s*AllowAnyOrigin\s*\(\s*\)",
        [".SetIsOriginAllowed", "(", ")", "o", "_", " ", "=>true"],
    ),
    (
        "security._CALLBACK",
        r"\s*(?:(?:async\b\s*)?(?:function\b[^(){};]{0,80}\([^()]{0,400}\)|\([^()]{0,400}\)|"
        r"[A-Za-z_$][\w$]{0,63}|func\s*\([^()]{0,400}\)\s*(?:\([^()]{0,400}\))?)"
        r"\s*(?::\s*[^(){};=]{1,80}?\s*)?(?:=>|->)?\s*[^(){};=]{0,80}|"
        r"(?:\[\d{0,8}\]|map\[[\w.*\[\]]{1,64}\])[\w.*\[\]]{1,64})\{\s*\Z",
        ["func()", "(x)", " ", ":", "T", "=>", "->", "{", "\n"],
    ),
    (
        "security._JS_NOT_SQL_FIRST",
        r"\s*(?:\{|\[|(?:async\s+)?function\b|\(?\s*[\w$]{1,64}\s*=>|\([^()]{0,400}\)\s*=>)",
        ["(", " ", "x", "=>", "{", ")", "\t"],
    ),
    (
        "security._URL_LEAD",
        r"\A\s*(?:fmt\s*\.\s*Sprintf\s*\(|String\s*\.\s*format\s*\(|new\s+URL\s*\(|URL\s*\(|"
        r"\()?\s*\Z",
        ["URL(", "(", " ", "\n", "x", "fmt.Sprintf("],
    ),
    (
        "security._TLS_PATS[4].regex",
        r"\bcheckServerIdentity\s*:\s*(?:(?:async\s+)?(?:\(\s*[\w$\s,]{0,80}\)|[\w$]{1,40})"
        r"\s*=>\s*(?:undefined\b|null\b|void\s+0\b|\{\s*(?:return\s*(?:undefined|null)"
        r"?\s*;?\s*)?\})|"
        r"function\s*[\w$]{0,40}\s*\([\w$\s,]{0,80}\)\s*\{\s*(?:return\s*(?:undefined|null)"
        r"?\s*;?\s*)?\})",
        ["checkServerIdentity:", "function", "f", "()", "{", "return", " ", "null", ";", "}"],
    ),
    (
        "security._CSRF_PATS[0].regex",
        r"@\s*csrf_exempt\b|@\s*csrf\s*\.\s*exempt\b|\bcsrf\s*\.\s*exempt\s*\(|"
        r"\bmethod_decorator\s*\(\s*\[?\s*csrf_exempt\b",
        ["method_decorator", "(", "[", " ", "\t", "csrf_exempt", "x"],
    ),
    (
        "security._HOSTKEY_PATS[1].regex",
        r"\bssh\s*\.\s*InsecureIgnoreHostKey\s*\(|\bHostKeyCallback\s*:\s*func\s*"
        r"\([^)]{0,200}\)\s*error\s*\{\s*return\s+nil\s*;?\s*\}",
        ["HostKeyCallback:func()error", "{", "return", " ", "nil", ";", "}"],
    ),
    (
        "security._HOSTKEY_PATS[4].regex",
        r"\bhostVerifier\s*:\s*(?:(?:async\s+)?(?:\([^)]{0,80}\)|[\w$]{1,40})"
        r"\s*=>\s*(?:true\b|\{\s*return\s+true\s*;?\s*\})|"
        r"function\s*[\w$]{0,40}\s*\([^)]{0,80}\)\s*\{\s*return\s+true\s*;?\s*\})",
        ["hostVerifier:", "function", "f", "()", "{", "return", " ", "true", ";", "}"],
    ),
]


CORE_CASES = [
    (
        "codeveto.engine:_IGNORE",
        r"codeveto-ignore(?P<colon>:?)[ \t]*(?P<rule>[^\s]{0,200})"
        r"(?:[ \t]+--(?:[ \t]+(?P<reason>[^\r\n]{0,500}))?)?",
        ["codeveto-ignore", ":", " ", "\t", "r/x", "--", "why", "\n", "\xa0"],
    ),
    (
        "codeveto.publish.http:_PATH",
        r"(?:/[A-Za-z0-9._~-]+)*/?",
        ["/", "a", ".", "~", "-", "%", "//"],
    ),
    (
        "codeveto.anchor:_REF",
        r"refs/(?:[^\x00-\x20\x7f/.][^\x00-\x20\x7f/]*/)*[^\x00-\x20\x7f/.][^\x00-\x20\x7f/]*",
        ["refs/", "/", "a", ".", " ", "\x7f", "\xe9", "heads"],
    ),
    (
        "codeveto.ai.verify:_URL",
        r"://"
        r"|(?<![a-z0-9])www\."
        r"|(?<![a-z0-9])javascript:"
        r"|(?<![a-z0-9])(?:data|mailto|vbscript):\S"
        r"|(?<![a-z0-9:/])//[a-z0-9\-]+(?:\.[a-z0-9\-]+)+"
        r"|!\["
        r"|\]\(\s*(?:[a-z][a-z0-9+.\-]{0,30}:|/|#|\.{1,2}/)"
        r"|<\s*(?:a\s+href|img\s)",
        ["//", "a", "B", "-", ".", ":", " ", "/"],
    ),
]
"""Core-module rewrites; the old forms are the ones the scan of SPEC 5.3 flagged."""


@pytest.mark.parametrize(
    ("name", "old", "tokens"), CASES + CORE_CASES, ids=[case[0] for case in CASES + CORE_CASES]
)
def test_rewrite_matches_like_the_old_pattern(name: str, old: str, tokens: list[str]) -> None:
    assert differences(old, name, tokens, LENGTH) == []


# Patterns built at run time from a template: (template, sample filling its placeholder,
# the old pattern with the same sample, tokens).
RUNTIME_CASES = [
    (
        "security._CSRF_ALIAS_DECORATOR",
        "no_csrf",
        r"@\s*(?:no_csrf)\b|\bmethod_decorator\s*\(\s*\[?\s*(?:no_csrf)\b",
        ["method_decorator", "(", "[", " ", "\t", "no_csrf", "@", "x"],
    ),
    (
        "security._LITERAL_DECL",
        "src",
        r"\A\s*(?:(?:const|var|val|let|final|static|private|public)\s+){0,4}src"
        r"\s*(?::?\s*[\w.\[\]]{1,40}\s*)?:?=\s*[\"'`]",
        ["const ", "src", " ", ":", "str", "=", "'", "\t"],
    ),
]


@pytest.mark.parametrize(
    ("name", "sample", "old", "tokens"), RUNTIME_CASES, ids=[case[0] for case in RUNTIME_CASES]
)
def test_runtime_rewrite_matches_like_the_old_pattern(
    name: str, sample: str, old: str, tokens: list[str]
) -> None:
    assert differences(old, _runtime(name, sample), tokens, LENGTH) == []
