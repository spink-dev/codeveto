"""Secrets pack hardening: new provider formats, key forms and the closed bypasses.

Every credential-shaped value is assembled from fragments and deterministic
pseudo-random material (``codeveto.rules.examples.secrets``); none is real.
"""

from __future__ import annotations

import base64
import textwrap

import pytest

from codeveto import languages, redact
from codeveto.engine import DefaultPolicy, EngineResult, Finding, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules import secrets as pack
from codeveto.rules.base import FileContext, Severity
from codeveto.rules.examples import secrets as ex

REGISTRY = load_rules()


def _added(path: str, text: str) -> EngineResult:
    change = FileChange.from_texts(path, None, text)
    changeset = Changeset("range", None, None, None, None, "base", files=(change,))
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _secret_findings(result: EngineResult) -> list[Finding]:
    return [f for f in result.findings if f.rule.startswith("secrets/")]


def _rules(result: EngineResult) -> list[tuple[str, int | None]]:
    return sorted((f.rule, f.line) for f in _secret_findings(result))


def _context(path: str, text: str) -> FileContext:
    change = FileChange.from_texts(path, None, text)
    changeset = Changeset("range", None, None, None, None, "base", files=(change,))
    info = languages.classify(path, text=text)
    return FileContext(change, info.language, info.file_class, changeset)


def _visible(result: EngineResult) -> str:
    return "\n".join(
        part or "" for f in result.findings for part in (f.title, f.message, f.evidence, f.snippet)
    )


def _pem(label: str, seed: str) -> str:
    return "\n".join(ex.pem(label, seed)) + "\n"


# --- secrets/provider-token -----------------------------------------------------------

PROVIDER_TOKENS = [
    (ex.HF, "Hugging Face token"),
    (ex.SENDGRID, "SendGrid API key"),
    (ex.SHOPIFY, "Shopify access token"),
    (ex.join("shp", "ss_", ex.material("shpss", 32, ex.HEX)), "Shopify shared secret"),
    (ex.DIGITALOCEAN, "DigitalOcean token"),
    (ex.join("dor", "_v1_", ex.material("dor", 64, ex.HEX)), "DigitalOcean token"),
    (ex.DATABRICKS, "Databricks token"),
    (ex.VAULT, "HashiCorp Vault token"),
    (
        ex.join(ex.material("tfc", 14), ".atlas", "v1.", ex.material("tfc-b", 64, ex.URLSAFE)),
        "Terraform Cloud token",
    ),
    (ex.join("dp.", "pt.", ex.material("doppler", 43)), "Doppler token"),
    (ex.GRAFANA, "Grafana service account token"),
    (ex.LINEAR, "Linear API key"),
    (
        ex.join("PMAK", "-", ex.material("pm-a", 24, ex.HEX), "-", ex.material("pm-b", 34, ex.HEX)),
        "Postman API key",
    ),
    (ex.join("pscale", "_tkn_", ex.material("pscale", 43, ex.URLSAFE)), "PlanetScale token"),
    (ex.PULUMI, "Pulumi access token"),
    (ex.join("rubygems", "_", ex.material("gems", 48, ex.HEX)), "RubyGems API key"),
    (ex.join("HRKU", "-AA", ex.material("heroku", 58, ex.URLSAFE)), "Heroku API key"),
    (ex.join("fo1", "_", ex.material("fly", 43, ex.URLSAFE)), "Fly.io token"),
    (ex.join("pplx", "-", ex.material("pplx", 48)), "Perplexity API key"),
]


@pytest.mark.parametrize(("token", "label"), PROVIDER_TOKENS, ids=[p[1] for p in PROVIDER_TOKENS])
def test_provider_token_names_the_provider_and_redacts(token: str, label: str) -> None:
    result = _added("src/app/clients.py", f'client = Client("{token}")\n')
    found = _secret_findings(result)
    assert [(f.rule, f.severity) for f in found] == [("secrets/provider-token", Severity.ERROR)]
    assert found[0].message == f"{label} in the change"
    assert token not in _visible(result)


@pytest.mark.parametrize(("token", "label"), PROVIDER_TOKENS[:6])
def test_provider_token_inside_a_longer_token_is_not_one(token: str, label: str) -> None:
    assert _rules(_added("src/a.py", f'X = "abc{token}"\nY = "{token}abc"\n')) == []


def test_azure_ad_client_secret_is_a_warning() -> None:
    result = _added("deploy/azure.yaml", f"clientSecret: {ex.AZURE_AD}\n")
    assert [(f.rule, f.severity) for f in _secret_findings(result)] == [
        ("secrets/provider-token", Severity.WARNING)
    ]


@pytest.mark.parametrize(
    "value",
    [
        "hf_" + "x" * 34,
        "hf_" + "abcdefghijklmnopqrstuvwxyzabcdefgh",
        "dop_v1_" + "0" * 64,
        "shpat_" + "0123456789abcdef" * 2,
        "pul-" + "a" * 40,
        "SG.xxxx.yyyy",
    ],
)
def test_provider_token_placeholders(value: str) -> None:
    assert _rules(_added("docs/setup.md", f"Set `TOKEN={value}`.\n")) == []


def test_openrouter_prefix_is_not_an_openai_key() -> None:
    key = ex.join("sk-", "or-v1-", ex.material("or", 64, ex.HEX))
    found = _rules(_added("src/a.py", f'OPENROUTER_API_KEY = "{key}"\n'))
    assert found == [("secrets/generic-assignment", 1)]


# --- secrets/supabase-service-key -----------------------------------------------------


def test_service_role_jwt_is_reported_once_and_anon_stays_a_jwt_warning() -> None:
    text = f'SERVICE = "{ex.SUPABASE_SERVICE}"\nANON = "{ex.SUPABASE_ANON}"\n'
    result = _added("src/lib/keys.py", text)
    assert sorted((f.rule, f.line, f.severity) for f in _secret_findings(result)) == [
        ("secrets/jwt", 2, Severity.WARNING),
        ("secrets/supabase-service-key", 1, Severity.ERROR),
    ]


def test_supabase_demo_key_is_a_note() -> None:
    result = _added("supabase/seed.ts", f'const KEY = "{ex.SUPABASE_DEMO}";\n')
    assert [(f.rule, f.severity) for f in _secret_findings(result)] == [
        ("secrets/supabase-service-key", Severity.NOTE)
    ]


def test_supabase_secret_key_and_publishable_key() -> None:
    text = f'SECRET = "{ex.SB_SECRET}"\nPUBLIC = "{ex.SB_PUBLISHABLE}"\n'
    result = _added("src/lib/keys.py", text)
    assert _rules(result) == [("secrets/supabase-service-key", 1)]
    assert ex.SB_SECRET not in _visible(result)


# --- secrets/private-key: other forms ---------------------------------------------------


@pytest.mark.parametrize("prefix", [b"", b"x", b"xy", b"xyz"])
def test_base64_key_at_every_byte_alignment(prefix: bytes) -> None:
    blob = base64.b64encode(prefix + _pem("EC PRIVATE KEY", "align").encode()).decode()
    result = _added("deploy/values.yaml", f"tls:\n  key: {blob}\n")
    assert _rules(result) == [("secrets/private-key", 2)]
    assert blob not in _visible(result)


@pytest.mark.parametrize(
    ("before", "line_format", "after"),
    [
        ("tls:\n  key: |\n", "    {}\n", ""),
        ("KEY = (\n", '    "{}"\n', ")\n"),
        ("const KEY =\n", "  '{}' +\n", "  '';\n"),
        ("KEY=", "{}\\\n", "\n"),
    ],
)
def test_wrapped_base64_key_redacts_every_line(before: str, line_format: str, after: str) -> None:
    wrapped = textwrap.wrap(base64.b64encode(_pem("PRIVATE KEY", "wrap").encode()).decode(), 76)
    text = before + "".join(line_format.format(part) for part in wrapped) + after
    ctx = _context("deploy/config.txt", text)
    (hit,) = list(pack.private_key(ctx))
    assert "".join(redact.secret_values(ctx.lines, hit.redact)) == "".join(wrapped)
    assert hit.end_line == before.count("\n") + len(wrapped)


def test_base64_of_a_certificate_or_placeholder_is_not_a_key() -> None:
    placeholder = "-----BEGIN PRIVATE KEY-----\n<paste here>\n-----END PRIVATE KEY-----\n"
    lines = (
        f"ca: {ex.CERT_B64}",
        "placeholder: " + base64.b64encode(placeholder.encode()).decode(),
    )
    assert list(pack.encoded_key_blocks(lines)) == []


def test_ssh2_key_outside_key_files() -> None:
    text = "Key for the bastion:\n" + "\n".join(ex.SSH2) + "\n"
    result = _added("docs/ops.txt", text)
    assert _rules(result) == [("secrets/private-key", 2)]
    assert not [part for part in ex.SSH2_BODY if part in _visible(result)]


def test_putty_body_needs_its_header_outside_key_files() -> None:
    body = "\n".join(ex.PPK[5:-1]) + "\n"
    assert _rules(_added("notes/key.txt", body)) == []
    result = _added("notes/key.txt", "\n".join(ex.PPK) + "\n")
    assert _rules(result) == [("secrets/private-key", 7)]
    assert not [part for part in ex.PPK_PRIVATE if part in _visible(result)]


def test_putty_key_file_reports_both_rules() -> None:
    result = _added("keys/deploy.ppk", "\n".join(ex.PPK) + "\n")
    assert _rules(result) == [("secrets/credentials-file", 7), ("secrets/private-key", 7)]


def test_age_key_needs_a_valid_checksum() -> None:
    assert pack.bech32_ok("age-secret-key-", ex.AGE_KEY[16:].lower())
    text = f"{ex.AGE_KEY}\n{ex.AGE_BAD_CHECKSUM}\n"
    result = _added("deploy/keys.txt", text)
    assert _rules(result) == [("secrets/private-key", 1)]
    assert ex.AGE_KEY not in _visible(result)


def test_jwk_private_members_are_redacted_wherever_kty_sits() -> None:
    d, p, q = (ex.material(f"rsa-{n}", 171, ex.URLSAFE) for n in "dpq")
    text = (
        "{\n"
        f'  "d": "{d}",\n'
        '  "e": "AQAB",\n'
        f'  "kty": "RSA",\n'
        f'  "n": "{ex.material("rsa-n", 342, ex.URLSAFE)}",\n'
        f'  "p": "{p}",\n'
        f'  "q": "{q}"\n'
        "}\n"
    )
    result = _added("deploy/signing-key.json", text)
    assert _rules(result) == [("secrets/private-key", 2)]
    visible = _visible(result)
    assert not [part for part in (d, p, q) if part in visible]


def test_public_jwk_and_unrelated_d_member() -> None:
    text = ex.JWK_PUBLIC + "\n" + f'{{"d": "{ex.material("other", 43, ex.URLSAFE)}"}}\n'
    assert _rules(_added("web/jwks.json", text)) == []


# --- secrets/aws-* ----------------------------------------------------------------------


def test_aws_secret_after_a_key_id_needs_the_id_nearby() -> None:
    near = f'ID = "{ex.AWS_ID}"\nX = 1\nSECRET_VALUE = "{ex.AWS_SECRET_3}"\n'
    assert _rules(_added("src/a.py", near)) == [
        ("secrets/aws-access-key", 1),
        ("secrets/aws-secret-key", 3),
    ]
    far = f'ID = "{ex.AWS_ID}"\n' + "x = 1\n" * 4 + f'BLOB = "{ex.AWS_SECRET_3}"\n'
    assert _rules(_added("src/a.py", far)) == [("secrets/aws-access-key", 1)]


def test_unrelated_forty_character_literal_keeps_generic_assignment() -> None:
    assert pack.looks_random(ex.AWS_SECRET_2)
    text = f'api_secret = "{ex.AWS_SECRET_2}"\n'
    assert _rules(_added("src/a.py", text)) == [("secrets/generic-assignment", 1)]


@pytest.mark.parametrize(
    "line",
    [
        'KEY_ID = "{key}".upper()',
        "const keyId = '{key}'.toUpperCase();",
        'keyID := strings.ToUpper("{key}")',
    ],
)
def test_lower_case_aws_key_id_upper_cased_at_run_time(line: str) -> None:
    result = _added("src/a.txt", line.format(key=ex.AWS_ID_LOWER) + "\n")
    assert _rules(result) == [("secrets/aws-access-key", 1)]
    assert _rules(_added("src/a.txt", f'KEY_ID = "{ex.AWS_ID_LOWER}"\n')) == []


# --- secrets/google-api-key -------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "reported"),
    [
        ('os.environ.setdefault("NON_PUBLIC_MAPS_KEY", "{key}")', True),
        ('VITE_MAPS_KEY = "{key}"', False),
        ('FIREBASE_API_KEY = "{key}"', False),
        ('apiKey: "{key}",', True),  # no Firebase anywhere near
    ],
)
def test_google_key_public_only_by_its_own_name(line: str, reported: bool) -> None:
    found = _rules(_added("src/maps.py", line.format(key=ex.GOOGLE) + "\n"))
    assert (found == [("secrets/google-api-key", 1)]) is reported


# --- secrets/url-credentials ----------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "reported"),
    [
        ("jdbc:mysql://db.acme.io/app?user=app&password={pw}", True),
        ("jdbc:sqlserver://db.acme.io:1433;databaseName=app;user=sa;password={pw}", True),
        ("jdbc:postgresql://localhost/app?user=app&password={pw}", False),
        ("jdbc:postgresql://db/app?user=app&password=postgres", False),
        ("jdbc:postgresql://db.acme.io/app?user=app&password=${{DB_PASSWORD}}", False),
        ("Server=db.acme.io;Database=app;User Id=app;Pwd={pw};", True),
        ("Server=(localdb)\\\\mssqllocaldb;Database=app;Password={pw};", False),
        ("Server=db.acme.io;Database=app;Password={{password}};", False),
        ("Data Source=db.acme.io;Initial Catalog=app;Password={{{pw}}};", True),
        ("host=db.acme.io dbname=app user=app password={pw}", False),  # not ;-separated
        ("password={pw}", False),
        ("mysql://app:{pw}@x@db.acme.io/app", True),
        ("postgres://app:" + "Contest-9fQ2xLm7Zr@db.acme.io/app", True),
        ("postgres://app:" + "$x9fQ2xLm7Zr4Kp@db.acme.io/app", True),
        ("postgres://app:" + "k9{{Q2x}}Lm7Zr4Kp@db.acme.io/app", True),
        ("postgres://app:" + "k9Q2x%40s7Zr4Kp@db.acme.io/app", True),
        ("postgres://app:{{password}}@db.acme.io/app", False),
        ("postgres://app:my-test-password@db.acme.io/app", False),
        # Prose describing the form: "host..." is one label, and "value." a word.
        ("scheme://host...?password=value.", False),
        ("jdbc:mysql://db.acme.io.?user=app&password={pw}", True),
    ],
)
def test_url_and_connection_string_passwords(line: str, reported: bool) -> None:
    text = f'URL = "{line.format(pw=ex.PASSWORD_2)}"\n'
    result = _added("src/db.py", text)
    assert (("secrets/url-credentials", 1) in _rules(result)) is reported
    if reported:
        assert ex.PASSWORD_2 not in _visible(result)


def test_unencoded_at_redacts_the_whole_password() -> None:
    result = _added("src/db.py", f'URL = "mysql://app:{ex.DB_PASSWORD_AT}@db.acme.io/app"\n')
    (finding,) = _secret_findings(result)
    assert finding.snippet == 'URL = "mysql://app:[redacted]@db.acme.io/app"'


# --- Placeholders and names -------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "placeholder"),
    [
        ("Latest-Contest-2026", False),
        ("Contest-9fQ2xLm7Zr", False),
        ("$x9fQ2xLm7Zr4Kp", False),
        ("k9{Q2x}Lm7Zr4Kp", False),
        ("k9Q2x%40s7Zr4Kp", False),
        ("my-test-password", True),
        ("yourpassword", True),
        ("YourApiKeyHere", True),
        ("change_me", True),
        ("$DB_PASSWORD", True),
        ("${DB_PASSWORD}", True),
        ("$(pass show db)", True),
        ("{password}", True),
        ("{{ .Values.password }}", True),
        ("%s", True),
        ("user_%s_pass", True),
        ("<password>", True),
        ("xxxxxxxx", True),
        ("p@ssword", True),
        ("P@ssw0rd123", True),
        ("s3cr3t", True),
        ("Postgres2024!", False),
        ("+NA);dA=DA({urlList:[cA]}),XA=", True),
    ],
)
def test_is_placeholder(value: str, placeholder: bool) -> None:
    assert pack.is_placeholder(value) is placeholder


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("PAYMENT_PROVIDER_API_KEY", True),
        ("MAILGUN_DOMAIN_API_KEY", True),
        ("S3_BUCKET_SECRET", True),
        ("api_key", True),
        ("token_url", False),
        ("password_hash", False),
        ("hashed_password", False),
        ("PASSWORD_RESET_TEMPLATE", False),
        ("secret_key_id", False),
        ("max_tokens", False),
        ("public_api_key", False),
        ("SECRET_NAME", False),
    ],
)
def test_is_secret_name(name: str, secret: bool) -> None:
    assert pack.is_secret_name(name) is secret


@pytest.mark.parametrize(
    "line",
    [
        'curl -H "Authorization: Basic {value}" https://api.acme.io',
        'headers = {{"authorization": "Bearer {value}"}}',
    ],
)
def test_authorization_header(line: str) -> None:
    result = _added("scripts/call.sh", line.format(value=ex.BEARER) + "\n")
    assert _rules(result) == [("secrets/generic-assignment", 1)]
    assert ex.BEARER not in _visible(result)


# --- Files ------------------------------------------------------------------------------


def test_credential_kinds_for_new_files() -> None:
    assert pack.credential_kind("gradle.properties") == "gradle.properties"
    assert pack.credential_kind("android/gradle.properties") == "gradle.properties"
    assert pack.credential_kind(".m2/settings.xml") == "maven-settings"
    assert pack.credential_kind("app/src/main/res/xml/settings.xml") is None
    assert pack.credential_kind("deploy/kubeconfig") == "kubeconfig"
    assert pack.credential_kind("ci/prod.kubeconfig") == "kubeconfig"
    assert pack.credential_kind("home/.kube/config") == "kubeconfig"
    assert pack.credential_kind("home/.kube/cache") is None
    assert pack.credential_kind("home/.docker/config.json") == "docker-config"
    assert pack.credential_kind("app/config.json") is None
    assert pack.is_env_file(".envrc")
    assert not pack.is_env_file(".envrc.example")


def test_kubeconfig_client_key_data_is_a_key_and_a_credential() -> None:
    blob = base64.b64encode(_pem("RSA PRIVATE KEY", "kube").encode()).decode()
    text = f"users:\n- name: admin\n  user:\n    client-key-data: {blob}\n"
    result = _added("deploy/kubeconfig", text)
    assert _rules(result) == [("secrets/credentials-file", 4), ("secrets/private-key", 4)]
    assert blob not in _visible(result)


def test_docker_auth_without_a_password_is_fine() -> None:
    auth = base64.b64encode(b"deploy:").decode()
    assert (
        _rules(_added(".docker/config.json", f'{{"auths": {{"r": {{"auth": "{auth}"}}}}}}\n')) == []
    )


@pytest.mark.parametrize(
    "prefix",
    ["VITE_", "STORYBOOK_", "VUE_APP_", "SANITY_STUDIO_", "REDWOOD_ENV_", "PLASMO_PUBLIC_"],
)
def test_browser_exposed_prefixes_are_public(prefix: str) -> None:
    assert pack.is_public_name(prefix + "API_KEY")
    text = f"{prefix}MAPS_KEY={ex.GOOGLE}\n{prefix}ANALYTICS_ID={ex.API_KEY}\n"
    assert _rules(_added(".env", text)) == []
