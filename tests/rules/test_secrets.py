"""Edge cases of the secrets pack beyond its examples.

Every credential-shaped value is assembled from fragments and deterministic
pseudo-random material (``codeveto.rules.examples.secrets``); none is real.
"""

from __future__ import annotations

import pytest

from codeveto import languages, redact
from codeveto.engine import DefaultPolicy, EngineResult, Finding, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules import secrets as pack
from codeveto.rules.base import FileContext, Severity
from codeveto.rules.examples import example_changeset, load_examples
from codeveto.rules.examples import secrets as ex

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _added(path: str, text: str, old: str | None = None) -> EngineResult:
    return _review(FileChange.from_texts(path, old, text))


def _secret_findings(result: EngineResult) -> list[Finding]:
    return [f for f in result.findings if f.rule.startswith("secrets/")]


def _rules(result: EngineResult) -> list[tuple[str, int | None]]:
    return sorted((f.rule, f.line) for f in _secret_findings(result))


def _context(path: str, text: str) -> FileContext:
    change = FileChange.from_texts(path, None, text)
    changeset = Changeset("range", None, None, None, None, "base", files=(change,))
    info = languages.classify(path, text=text)
    return FileContext(change, info.language, info.file_class, changeset)


def _visible(finding: Finding) -> str:
    return "\n".join(
        part or "" for part in (finding.title, finding.message, finding.evidence, finding.snippet)
    )


# --- Formats ------------------------------------------------------------------------


def test_github_checksum_accepts_generated_and_rejects_altered_tokens() -> None:
    body = ex.GHP[4:]
    assert pack.github_checksum_ok(body)
    altered = body[:-1] + ("A" if body[-1] != "A" else "B")
    assert not pack.github_checksum_ok(altered)
    assert pack.base62(0, 6) == "000000"
    assert pack.base62(61, 2) == "0z"


@pytest.mark.parametrize(
    "token",
    [ex.GHP, ex.GHO, ex.GITHUB_PAT, ex.GLPAT, ex.XOXB, ex.XOXP, ex.STRIPE_SK, ex.GOOGLE],
)
def test_token_inside_a_comment_or_doc_is_still_reported(token: str) -> None:
    result = _added("docs/notes.md", f"Do not use `{token}` again.\n")
    assert [f.severity for f in _secret_findings(result)] == [Severity.ERROR]


def test_aws_secret_needs_its_name() -> None:
    assert _rules(_added("src/a.py", f'BLOB = "{ex.AWS_SECRET}"\n')) == []
    found = _added("src/a.py", f'aws_secret_access_key = "{ex.AWS_SECRET}"\n')
    assert _rules(found) == [("secrets/aws-secret-key", 1)]


def test_jwt_needs_a_json_header_and_a_signing_algorithm() -> None:
    unsigned = ex.jwt("none", {"alg": "none"}, {"sub": "1"})
    not_json = "eyJ" + ex.material("hdr", 20, ex.URLSAFE) + ".eyJ" + ex.material("p", 20) + "."
    not_json += ex.material("sig", 43, ex.URLSAFE)
    text = f'A = "{unsigned}"\nB = "{not_json}"\n'
    assert _rules(_added("src/a.py", text)) == []


def test_slack_webhook_redacts_the_secret_path() -> None:
    result = _added("alerts/a.py", f'URL = "{ex.SLACK_HOOK}"\n')
    (finding,) = _secret_findings(result)
    assert "hooks.slack.com/" in (finding.snippet or "")
    assert "T04B7K2QX9M" not in _visible(finding)


def test_firebase_configuration_is_public() -> None:
    text = (
        "import { initializeApp } from 'firebase/app';\n\n"
        "export const app = initializeApp({\n"
        f"  apiKey: '{ex.GOOGLE}',\n"
        "});\n"
    )
    assert _rules(_added("web/src/app.ts", text)) == []


# --- Placeholders -----------------------------------------------------------------

PLACEHOLDERS = [
    "ghp_" + "x" * 36,
    "ghp_" + "0123456789abcdef" * 2 + "abcd",
    "${GITHUB_TOKEN}",
    "$(cat /run/secrets/token)",
    "{{ .Values.apiToken }}",
    "<your-token>",
    "changeme",
    "sk_" + "live_" + "0" * 24,
    "AKIA" + "A" * 16,
    "xoxb-" + "1" * 10 + "-" + "2" * 10 + "-" + "x" * 24,
    "glpat-" + "abcdefghijklmnopqrst",
    "AIza" + "X" * 35,
    "%s",
    "",
]


@pytest.mark.parametrize("value", PLACEHOLDERS)
def test_placeholders_never_fire(value: str) -> None:
    text = f'API_TOKEN = "{value}"\nclient = Client(token="{value}")\n'
    assert _rules(_added("src/app/config.py", text)) == []
    assert _rules(_added(".env", f"API_TOKEN={value}\n")) == []


@pytest.mark.parametrize(
    "line",
    [
        'token = os.environ["API_TOKEN"]',
        "const token = process.env.API_TOKEN;",
        "password: ${DB_PASSWORD}",
        "api_key = settings.API_KEY",
        'secret = vault.read("secret/data/app")["key"]',
        'password_hash = "$argon2id$v=19$m=65536,t=3,p=4$' + ex.material("salt", 22) + '"',
        'token_url = "https://oauth2.example.com/token?x=' + ex.API_KEY + '"',
        'PASSWORD_RESET_TEMPLATE = "' + ex.API_KEY + '"',
        'error = "The password must have 12 characters"',
    ],
)
def test_generic_assignment_ignores_references_hashes_and_non_secret_names(line: str) -> None:
    assert _rules(_added("src/app/settings.py", line + "\n")) == []


def test_generic_assignment_is_a_note_in_rust_test_regions() -> None:
    text = (
        "pub fn check() {}\n\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        f'    const PASSWORD: &str = "{ex.PASSWORD_2}";\n'
        "}\n"
        f'const API_TOKEN: &str = "{ex.API_KEY}";\n'
    )
    result = _added("src/lib.rs", text)
    assert sorted((f.line, f.severity) for f in _secret_findings(result)) == [
        (5, Severity.NOTE),
        (7, Severity.WARNING),
    ]


@pytest.mark.parametrize("path", ["tests/test_api.py", "docs/setup.md"])
def test_generic_assignment_is_a_note_in_tests_and_docs(path: str) -> None:
    result = _added(path, f'api_key = "{ex.API_KEY}"\n')
    assert [(f.rule, f.severity) for f in _secret_findings(result)] == [
        ("secrets/generic-assignment", Severity.NOTE)
    ]


def test_generic_assignment_bare_value_only_outside_code() -> None:
    assert _rules(_added("src/a.py", f"api_key = {ex.API_KEY}\n")) == []
    assert _rules(_added("conf/app.ini", f"api_key = {ex.API_KEY}\n")) == [
        ("secrets/generic-assignment", 1)
    ]


# --- Redaction ----------------------------------------------------------------------

SECRETS = [
    ex.AWS_ID,
    ex.AWS_TEMP_ID,
    ex.AWS_SECRET,
    ex.AWS_SECRET_2,
    ex.GHP,
    ex.GHO,
    ex.GITHUB_PAT,
    ex.GLPAT,
    ex.GLRT,
    ex.XOXB,
    ex.XOXP,
    ex.STRIPE_SK,
    ex.STRIPE_RK,
    ex.GOOGLE,
    ex.OPENAI,
    ex.OPENAI_LEGACY,
    ex.ANTHROPIC,
    ex.ANTHROPIC_ADMIN,
    ex.NPM,
    ex.NPM_2,
    ex.PYPI,
    ex.TESTPYPI,
    ex.JWT_HS,
    ex.JWT_RS,
    ex.PASSWORD,
    ex.PASSWORD_2,
    ex.DJANGO_KEY,
    ex.CLIENT_SECRET,
    ex.API_KEY,
    ex.UUID_TOKEN,
    *ex.KEY_LINES[1:-1],
    *ex.OPENSSH_LINES[1:-1],
    ex.SLACK_HOOK.rsplit("/", 1)[1],
    ex.SLACK_WORKFLOW.rsplit("/", 1)[1],
    ex.HF,
    ex.SENDGRID,
    ex.SHOPIFY,
    ex.DIGITALOCEAN,
    ex.DATABRICKS,
    ex.VAULT,
    ex.GRAFANA,
    ex.LINEAR,
    ex.PULUMI,
    ex.AZURE_AD,
    ex.SUPABASE_SERVICE,
    ex.SUPABASE_DEMO,
    ex.SB_SECRET,
    ex.AGE_KEY,
    ex.TLS_KEY_B64,
    *ex.WRAPPED_KEY_B64,
    *ex.PPK_PRIVATE,
    *ex.SSH2_BODY,
    ex.JWK_D,
    ex.AWS_SECRET_3,
    ex.AWS_ID_LOWER,
    ex.OPENAI_USER,
    ex.DB_PASSWORD_AT,
    ex.CONTEST_PASSWORD,
    ex.BEARER,
    ex.DOCKER_AUTH,
    ex.KUBE_TOKEN,
    ex.AZURE_STORAGE_KEY,
]
BAD = [
    (rule_id, i)
    for rule_id, examples in load_examples("secrets").items()
    for i, example in enumerate(examples)
    if example.kind == "bad"
]


@pytest.mark.parametrize(("rule_id", "index"), BAD, ids=[f"{r}:{i}" for r, i in BAD])
def test_no_secret_reaches_any_finding(rule_id: str, index: int) -> None:
    example = load_examples("secrets")[rule_id][index]
    result = review(
        example_changeset(example), registry=REGISTRY, policy=DefaultPolicy(all_rules=True)
    )
    assert result.findings
    for finding in result.findings:
        visible = _visible(finding)
        leaked = [s for s in SECRETS if s and s in visible]
        assert not leaked, f"{finding.rule} leaked a secret"


def test_private_key_redacts_every_body_line() -> None:
    text = 'KEY = """\n' + ex.KEY_BLOCK + '\n"""\n'
    ctx = _context("src/keys.py", text)
    (hit,) = list(pack.private_key(ctx))
    assert (hit.line, hit.end_line) == (2, len(ex.KEY_LINES) + 1)
    covered = redact.secret_values(ctx.lines, hit.redact)
    assert "".join(covered) == "".join(ex.KEY_LINES[1:-1])
    assert {span[0] for span in hit.redact} == set(range(3, len(ex.KEY_LINES) + 1))


def test_private_key_in_string_concatenation() -> None:
    lines = ex.KEY_LINES
    body = "".join(f'    "{line}\\n"\n' for line in lines[1:-1])
    text = f'KEY = (\n    "{lines[0]}\\n"\n{body}    "{lines[-1]}\\n"\n)\n'
    ctx = _context("src/keys.py", text)
    (hit,) = list(pack.private_key(ctx))
    assert "".join(redact.secret_values(ctx.lines, hit.redact)) == "".join(lines[1:-1])


def test_pgp_private_key_block() -> None:
    begin = "-" * 5 + "BEGIN PGP PRIVATE KEY BLOCK" + "-" * 5
    end = "-" * 5 + "END PGP PRIVATE KEY BLOCK" + "-" * 5
    body = ex.pem_body("pgp")
    text = "\n".join([begin, "Version: GnuPG v2", "", *body, "=" + "a1B2", end]) + "\n"
    assert _rules(_added("keys/release.asc", text)) == [("secrets/private-key", 1)]


@pytest.mark.parametrize(
    "body",
    ["...", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC...", "<private key here>", "A" * 64],
)
def test_private_key_placeholder_bodies(body: str) -> None:
    text = "\n".join([ex.BEGIN_PKCS8, body, ex.END_PKCS8]) + "\n"
    assert _rules(_added("docs/setup.txt", text)) == []


def test_key_header_in_code_is_not_a_key() -> None:
    text = f'HEADER = "{ex.BEGIN_RSA}"\ndef parse(text):\n    return text.split(HEADER)\n'
    assert _rules(_added("src/pem.py", text)) == []


# --- Long lines and introduced-only -------------------------------------------------


@pytest.mark.parametrize("offset", [3990, 3800, 3744, 8000])
def test_token_across_a_window_edge_is_found_once(offset: int) -> None:
    prefix = "a=1;" * (offset // 4)
    line = prefix + f'var t="{ex.GHP}";' + "b=2;" * 500
    result = _added("web/dist/app.js", line + "\n")
    findings = [f for f in result.findings if f.rule == "secrets/github-token"]
    assert len(findings) == 1
    assert findings[0].column == len(prefix) + len('var t="') + 1
    assert ex.GHP not in _visible(findings[0])


def test_moved_secret_is_not_new() -> None:
    old = f'A = 1\nTOKEN = "{ex.GHP}"\nB = 2\n'
    new = f'B = 2\nC = 3\n\nTOKEN  =  "{ex.GHP}"  # reformatted\n'
    assert _rules(_added("src/a.py", new, old=old)) == []


def test_changed_secret_is_new() -> None:
    old = f'TOKEN = "{ex.GHP}"\n'
    new = f'TOKEN = "{ex.github_classic("rotated")}"\n'
    assert _rules(_added("src/a.py", new, old=old)) == [("secrets/github-token", 1)]


def test_edit_next_to_an_existing_key_is_not_new() -> None:
    old = "header\n" + ex.KEY_BLOCK + "\nfooter\n"
    new = "header, edited\n" + ex.KEY_BLOCK + "\nfooter, edited\n"
    assert _rules(_added("deploy/key.txt", new, old=old)) == []


# --- Canaries -------------------------------------------------------------------------


def test_canaries_are_notes_only() -> None:
    text = (
        f"AWS_ACCESS_KEY_ID={ex.AWS_ID_CANARY}\n"
        f"AWS_SECRET_ACCESS_KEY={ex.AWS_SECRET_CANARY}\n"
        f"GITHUB_TOKEN={ex.GHP_CANARY}\n"
        f"STRIPE_KEY={ex.STRIPE_CANARY}\n"
        f"SAMPLE_JWT={ex.JWT_CANARY}\n"
    )
    result = _added("docs/setup.sh", text)
    assert sorted((f.rule, f.line, f.severity) for f in _secret_findings(result)) == [
        ("secrets/aws-access-key", 1, Severity.NOTE),
        ("secrets/aws-secret-key", 2, Severity.NOTE),
        ("secrets/github-token", 3, Severity.NOTE),
        ("secrets/jwt", 5, Severity.NOTE),
        ("secrets/stripe-live-key", 4, Severity.NOTE),
    ]
    assert all(f.message.startswith("Documentation dummy") for f in _secret_findings(result))


def test_a_real_token_next_to_a_canary_is_still_an_error() -> None:
    text = f"AWS_ACCESS_KEY_ID={ex.AWS_ID_CANARY}\nAWS_ACCESS_KEY_ID={ex.AWS_ID}\n"
    result = _added("scripts/env.sh", text)
    assert sorted((f.line, f.severity) for f in _secret_findings(result)) == [
        (1, Severity.NOTE),
        (2, Severity.ERROR),
    ]


# --- URL credentials ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "reported"),
    [
        (f"postgres://app:{ex.PASSWORD}@db.acme.io/app", True),
        (f"amqp://svc:{ex.PASSWORD_2}@mq.internal/vhost", True),
        (f"postgres://app:{ex.PASSWORD}@localhost:5432/app", False),
        (f"postgres://app:{ex.PASSWORD}@127.0.0.1/app", False),
        (f"https://bot:{ex.PASSWORD}@ci.example.com/hook", False),
        ("postgres://app:app@db.acme.io/app", False),
        ("postgres://app:hunter22@db/app", False),
        (f"postgres://app:{ex.PASSWORD}@db/app", True),
        ("https://user:${TOKEN}@git.acme.io/x.git", False),
        ("https://user:$TOKEN@git.acme.io/x.git", False),
        ("https://user:%s@git.acme.io/x.git", False),
        ("http://example.org:8080@evil.io/", False),
        (f"ftp://anonymous:{ex.PASSWORD}@ftp.acme.io/pub", False),
    ],
)
def test_url_credentials(url: str, reported: bool) -> None:
    found = _rules(_added("conf/app.txt", f"url = {url}\n"))
    assert (("secrets/url-credentials", 1) in found) is reported


def test_url_credentials_in_tests_and_docs_are_warnings() -> None:
    url = f"https://deploy:{ex.PASSWORD_2}@git.acme.io/x.git"
    for path, severity in (
        ("tests/test_git.py", Severity.WARNING),
        ("docs/git.md", Severity.WARNING),
        ("src/git.py", Severity.ERROR),
    ):
        result = _added(path, f'URL = "{url}"\n')
        assert [f.severity for f in _secret_findings(result)] == [severity], path


def test_url_credentials_in_documentation_comments_are_warnings() -> None:
    url = f"https://deploy:{ex.PASSWORD_2}@git.acme.io/x.git"
    for path, text, severity in (
        ("lib/Acme/Git.pm", f"=head2 clone\n\n  Acme::Git->clone('{url}');\n\n=cut\n", "warning"),
        ("src/Git.java", f"/**\n * Example: {url}\n */\nclass Git {{}}\n", "warning"),
        ("src/Git.java", f"// fallback: {url}\nclass Git {{}}\n", "error"),
        ("lib/Acme/Git.pm", f"my $url = '{url}';\n", "error"),
    ):
        found = [
            f for f in _secret_findings(_added(path, text)) if f.rule.endswith("url-credentials")
        ]
        assert [f.severity.value for f in found] == [severity], (path, text)


# --- .env and credential files --------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [".env.example", ".env.sample", ".env.template", ".env.dist", ".env.vault", "a.env.example"],
)
def test_env_templates_and_vaults_are_not_env_files(path: str) -> None:
    assert not pack.is_env_file(path)


@pytest.mark.parametrize("path", [".env", ".env.local", "deploy/.env.production", "prod.env"])
def test_env_file_paths(path: str) -> None:
    assert pack.is_env_file(path)
    result = _added(path, f"SESSION_SECRET={ex.API_KEY}\n")
    assert _rules(result) == [("secrets/env-file", 1)]


def test_env_file_values() -> None:
    text = (
        "# SECRET_KEY=" + ex.API_KEY + "\n"
        f"API_TOKEN={ex.API_KEY}  # rotated monthly\n"
        'DOTENV_KEY="encrypted:' + ex.material("dotenvx", 60, ex.B64) + '"\n'
        "LOG_LEVEL=debug\n"
        f"SENTRY_DSN=https://{ex.material('dsn', 32, ex.HEX)}@o12.ingest.sentry.io/4\n"
        f"BUILD_ID={ex.material('build', 40, ex.HEX)}\n"
        f"MAILGUN_KEY={ex.API_KEY}\n"
        "FEATURE_FLAGS=checkout-v2,search-beta-2024\n"
        "SERVICE=AcmeCheckoutService2Production\n"
    )
    result = _added(".env", text)
    assert _rules(result) == [("secrets/env-file", 2), ("secrets/env-file", 7)]
    finding = next(f for f in _secret_findings(result) if f.line == 2)
    assert finding.snippet == "API_TOKEN=[redacted]  # rotated monthly"


@pytest.mark.parametrize(
    ("path", "text", "lines"),
    [
        (
            ".aws/credentials",
            "[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\n",
            [3],
        ),
        (".pypirc", "[pypi]\nusername = __token__\npassword = {pypi}\n", [3]),
        (".git-credentials", "https://ops:{password}@git.acme.io\n", [1]),
        (".yarnrc.yml", 'npmAuthToken: "{uuid}"\n', [1]),
        (".netrc", "machine x login y password ${{NETRC_PASSWORD}}\n", []),
        ("credentials.json", '{{"installed": {{"client_secret": "{client}"}}}}\n', [1]),
        ("credentials.json", '{{"installed": {{"client_secret": "<CLIENT_SECRET>"}}}}\n', []),
        ("certs/chain.pem", "{cert}\n", []),
    ],
)
def test_credentials_file(path: str, text: str, lines: list[int]) -> None:
    cert = "\n".join(
        [
            "-" * 5 + "BEGIN CERTIFICATE" + "-" * 5,
            *ex.pem_body("c"),
            "-" * 5 + "END CERTIFICATE" + "-" * 5,
        ]
    )
    rendered = text.format(
        id=ex.AWS_ID,
        secret=ex.AWS_SECRET,
        pypi=ex.PYPI,
        password=ex.PASSWORD_2,
        uuid=ex.UUID_TOKEN,
        client=ex.CLIENT_SECRET,
        cert=cert,
    )
    result = _added(path, rendered)
    got = [f.line for f in result.findings if f.rule == "secrets/credentials-file"]
    assert got == lines
    for finding in _secret_findings(result):
        assert not [s for s in SECRETS if s in _visible(finding)]


def test_credentials_file_names() -> None:
    assert pack.credential_kind("home/.netrc") == "netrc"
    assert pack.credential_kind("_netrc") == "netrc"
    assert pack.credential_kind("keys/id_ed25519") == "key"
    assert pack.credential_kind("keys/id_ed25519.pub") is None
    assert pack.credential_kind("src/credentials.py") is None
    assert pack.credential_kind(".npmrc.example") is None
    assert pack.credential_kind("client_secret_123.apps.googleusercontent.com.json") == (
        "credentials.json"
    )


# --- Keys in comment blocks (adversarial review of the AI layer) -----------------------


@pytest.mark.parametrize(
    ("path", "leader", "closer", "before", "after"),
    [
        ("src/a.py", "# ", "", "", ""),
        ("src/a.js", "// ", "", "", ""),
        ("src/a.ts", " * ", "", "/*\n", " */\n"),
        ("src/a.c", "/* ", " */", "", ""),
        ("conf/a.ini", "; ", "", "", ""),
        ("db/a.sql", "-- ", "", "", ""),
        ("docs/a.html", "<!-- ", " -->", "", ""),
    ],
)
def test_commented_key_is_found_and_every_body_line_redacted(
    path: str, leader: str, closer: str, before: str, after: str
) -> None:
    text = before + "".join(f"{leader}{line}{closer}\n" for line in ex.KEY_LINES) + after
    result = _added(path, text)
    found = [f for f in result.findings if f.rule == "secrets/private-key"]
    assert [f.line for f in found] == [1 + before.count("\n")]
    lines = tuple(text.split("\n"))
    body = ex.KEY_LINES[1:-1]
    [block] = pack.private_key_blocks(lines)
    assert [lines[n - 1][lo - 1 : hi - 1] for n, lo, hi in block.spans] == body
    for finding in result.findings:
        for part in body:
            assert part not in _visible(finding)


def test_double_slash_without_space_is_base64_not_a_comment() -> None:
    # "//" is base64, so only "// " (or a bare "//") counts as a comment leader.
    assert pack._body_core("//8AAAB3NzaC1yc2EAAAADAQABAAABAQ") == (0, 32)
    assert pack._body_core("// 8AAAB3NzaC1yc2EAAAADAQABAAABAQ") == (3, 33)
    assert pack._body_core("#") is None
