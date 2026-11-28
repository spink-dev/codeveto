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
    """``security._WW_NEW[0].regex`` -> that compiled pattern."""
    module_name, _, path = name.partition(".")
    value: object = importlib.import_module(f"codeveto.rules.{module_name}")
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


def differences(old: str, name: str, tokens: list[str], length: int) -> list[str]:
    """Strings of up to ``length`` tokens on which old and new disagree."""
    new = _resolve(name)
    old_pattern = re.compile(old, new.flags)
    seen: set[str] = set()
    bad = []
    for size in range(length + 1):
        for parts in itertools.product(tokens, repeat=size):
            text = "".join(parts)
            if text in seen:
                continue
            seen.add(text)
            if _results(old_pattern, text) != _results(new, text):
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
        "security._TLS_PATS[8].regex",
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
        "security._CORS_PATS[4].requires",
        r"\borigin\s*:\s*(?:true|[\"'`]\*[\"'`]|\(\s*\w{0,32}\s*,\s*(\w{1,32})\s*\)\s*=>\s*\1"
        r"\s*\(\s*null\s*,\s*true\s*\))",
        ["origin:", "(", " ", "a", ",", "cb", ")=>cb(null,true)"],
    ),
    (
        "security._CORS_PATS[10].regex",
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
]


@pytest.mark.parametrize(("name", "old", "tokens"), CASES, ids=[case[0] for case in CASES])
def test_rewrite_matches_like_the_old_pattern(name: str, old: str, tokens: list[str]) -> None:
    assert differences(old, name, tokens, LENGTH) == []
