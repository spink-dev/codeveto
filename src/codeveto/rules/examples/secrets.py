"""Examples for the secrets pack.

No credential appears here literally: every token is assembled at import time
from a prefix and deterministic pseudo-random material (:func:`material`), so
the source holds nothing a scanner could mistake for a real secret, and none
of the values is real.
"""

from __future__ import annotations

import base64
import hashlib
import json
import textwrap
import zlib

from codeveto.rules.base import bad, good
from codeveto.rules.secrets import base62

B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
B64 = B62 + "+/"
URLSAFE = B62 + "-_"
HEX = "0123456789abcdef"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def material(seed: str, length: int, alphabet: str = B62) -> str:
    """``length`` deterministic pseudo-random characters of ``alphabet`` for ``seed``."""
    out: list[str] = []
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(f"{seed}/{counter}".encode()).digest()
        out.extend(alphabet[b % len(alphabet)] for b in block)
        counter += 1
    return "".join(out[:length])


def join(*parts: str) -> str:
    return "".join(parts)


def github_classic(seed: str, prefix: str = "ghp") -> str:
    body = material(seed, 30)
    return join(prefix, "_", body, base62(zlib.crc32(body.encode()), 6))


def b64url(data: dict[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def jwt(seed: str, header: dict[str, object], payload: dict[str, object]) -> str:
    return ".".join((b64url(header), b64url(payload), material(seed, 43, URLSAFE)))


def pem_body(seed: str, size: int = 900) -> list[str]:
    raw = b"\x30\x82\x04\xa4\x02\x01\x00" + hashlib.shake_256(seed.encode()).digest(size)
    return textwrap.wrap(base64.b64encode(raw).decode(), 64)


def pem(label: str, seed: str) -> list[str]:
    dashes = "-" * 5
    return [
        join(dashes, "BEGIN ", label, dashes),
        *pem_body(seed),
        join(dashes, "END ", label, dashes),
    ]


DASHES = "-" * 5
BEGIN_RSA = join(DASHES, "BEGIN RSA ", "PRIVATE KEY", DASHES)
END_RSA = join(DASHES, "END RSA ", "PRIVATE KEY", DASHES)
BEGIN_PKCS8 = join(DASHES, "BEGIN ", "PRIVATE KEY", DASHES)
END_PKCS8 = join(DASHES, "END ", "PRIVATE KEY", DASHES)

AWS_ID = join("AKIA", material("aws-id", 16, UPPER))
AWS_TEMP_ID = join("ASIA", material("aws-temp-id", 16, UPPER))
AWS_ID_CANARY = join("AKIA", "IOSFODNN7", "EXAMPLE")
AWS_SECRET = material("aws-secret", 40, B64)
AWS_SECRET_2 = material("aws-secret-2", 40, B64)
AWS_SECRET_CANARY = join("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCY", "EXAMPLEKEY")

GHP = github_classic("ghp")
GHO = github_classic("gho", "gho")
GHP_BAD_CHECKSUM = join("ghp_", material("ghp-wrong", 36))
GITHUB_PAT = join("github_pat_", material("pat-a", 22), "_", material("pat-b", 59))
GHP_CANARY = join("ghp_", "16C7e42F292c6912", "E7710c838347Ae178B4a")

GLPAT = join("glpat-", material("glpat", 20, URLSAFE))
GLRT = join("glrt-", material("glrt", 20, URLSAFE))

XOXB = join("xoxb-", "2843910571", "-", "4417238390129", "-", material("xoxb", 24))
XOXP = join(
    "xoxp-", "2843910571", "-", "2851024793", "-", "4417260155906", "-", material("xoxp", 32, HEX)
)

SLACK_HOOK = join(
    "https://hooks.slack", ".com/services/T04B7K2QX9M/B05C8RL1W2Z/", material("hook", 24)
)
SLACK_WORKFLOW = join(
    "https://hooks.slack",
    ".com/workflows/T04B7K2QX9M/A06D2HV9QKP/498877123456789012/",
    material("workflow", 32),
)

STRIPE_SK = join("sk_", "live_", "51N", material("stripe-sk", 96))
STRIPE_RK = join("rk_", "live_", "51N", material("stripe-rk", 96))
STRIPE_TEST = join("sk_", "test_", "51N", material("stripe-test", 96))
STRIPE_PK = join("pk_", "live_", "51N", material("stripe-pk", 96))
STRIPE_CANARY = join("sk_", "live_", "4eC39HqLyjWD", "arjtT1zdp7dc")

GOOGLE = join("AIza", "Sy", material("google", 33, URLSAFE))
GOOGLE_FIREBASE = join("AIza", "Sy", material("firebase", 33, URLSAFE))

OPENAI = join("sk-", "proj-", material("openai", 156, URLSAFE))
OPENAI_LEGACY = join("sk-", material("oa-1", 20), "T3Blbk", "FJ", material("oa-2", 20))

ANTHROPIC = join("sk-", "ant-", "api03-", material("anthropic", 93, URLSAFE), "AA")
ANTHROPIC_ADMIN = join("sk-", "ant-", "admin01-", material("anthropic-admin", 93, URLSAFE), "AA")

NPM = join("npm_", material("npm", 36))
NPM_2 = join("npm_", material("npm-2", 36))

PYPI = join("pypi-", "AgEIcHlwaS5vcmc", material("pypi", 160, URLSAFE))
TESTPYPI = join("pypi-", "AgENdGVzdC5weXBpLm9yZw", material("testpypi", 160, URLSAFE))

JWT_HS = jwt(
    "jwt-hs",
    {"alg": "HS256", "typ": "JWT"},
    {"sub": "svc-billing", "iat": 1767225600, "scope": "invoices:write"},
)
JWT_RS = jwt("jwt-rs", {"alg": "RS256", "kid": "k2"}, {"iss": "https://auth.acme.io", "sub": "42"})
NOT_JWT = ".".join(
    ("eyJ" + material("hdr", 20, URLSAFE), "eyJ" + material("pl", 20), material("sig", 43, URLSAFE))
)
JWT_CANARY = jwt(
    "jwt-io",
    {"alg": "HS256", "typ": "JWT"},
    {"sub": "1234567890", "name": "John Doe", "iat": 1516239022},
)

PASSWORD = material("db-password", 24, B62 + "!#%&*+-.")
PASSWORD_2 = material("git-password", 20, B62)
DJANGO_KEY = material("django", 50, B62 + "!@#%^&*(-_=+)")
CLIENT_SECRET = join("GOCSPX-", material("oauth-client", 28, URLSAFE))
API_KEY = material("api-key", 32, B62)
UUID_TOKEN = "-".join(material(f"uuid-{n}", size, HEX) for n, size in enumerate((8, 4, 4, 4, 12)))

KEY_LINES = pem("RSA PRIVATE KEY", "rsa-key")
KEY_BLOCK = "\n".join(KEY_LINES)
PKCS8_ONE_LINE = "\\n".join(pem("PRIVATE KEY", "service-account")) + "\\n"
OPENSSH_LINES = pem("OPENSSH PRIVATE KEY", "openssh")

EXAMPLES = {
    "secrets/private-key": [
        bad(
            "src/billing/signing.py",
            f'SIGNING_KEY = """{BEGIN_RSA}  # expect\n' + "\n".join(KEY_LINES[1:]) + '\n"""\n',
            note="A PEM key pasted into a module: the hit spans the block, each body line redacted.",
        ),
        bad(
            "deploy/service-account.json",
            "{\n"
            '  "type": "service_account",\n'
            f'  "private_key": "{PKCS8_ONE_LINE}",\n'
            '  "client_email": "ci@acme-prod.iam.gserviceaccount.com"\n'
            "}\n",
            expect=[("deploy/service-account.json", 3, "new")],
            note="A service-account key on one line with \\n escapes.",
        ),
        bad(
            "ansible/group_vars/web.yml",
            "deploy_user: deploy\n"
            "deploy_ssh_key: |\n"
            + "".join(
                f"  {line}{'  # expect' if i == 0 else ''}\n"
                for i, line in enumerate(OPENSSH_LINES)
            ),
            note="An OpenSSH key in a YAML block scalar.",
        ),
        bad(
            "src/billing/legacy.py",
            "x = 1\n"
            + "".join(
                f"# {line}{'  # expect' if i == 0 else ''}\n" for i, line in enumerate(KEY_LINES)
            ),
            note="A key commented out in Python is still in the history; each line is redacted.",
        ),
        bad(
            "src/deploy/key.js",
            "".join(
                f"// {line}{'  // expect' if i == 0 else ''}\n"
                for i, line in enumerate(OPENSSH_LINES)
            )
            + "export const host = 'deploy.acme.io';\n",
            note="A key in // line comments.",
        ),
        bad(
            "src/deploy/signer.ts",
            "/*\n"
            + "".join(
                f" * {line}{'  // expect' if i == 0 else ''}\n" for i, line in enumerate(KEY_LINES)
            )
            + " */\nexport const signer = 'ops';\n",
            note="A key in a /* */ block comment with * leaders.",
        ),
        good(
            "src/crypto/pem.py",
            f'PRIVATE_HEADER = "{BEGIN_PKCS8}"\n'
            f'PRIVATE_FOOTER = "{END_PKCS8}"\n'
            "\n\ndef is_private(text: str) -> bool:\n"
            "    return text.lstrip().startswith(PRIVATE_HEADER)\n",
            note="Code that names the markers holds no key material.",
        ),
        good(
            "docs/deploy.md",
            f"Paste the key into the secret store:\n\n```\n{BEGIN_RSA}\n...\n{END_RSA}\n```\n",
            note="A documentation placeholder body is not a key.",
        ),
        good(
            "src/crypto/detect.py",
            f"# A PEM key starts with {BEGIN_RSA} and ends with {END_RSA}.\n"
            "def is_pem(text):\n    return text.startswith('-----')\n",
            note="A comment that only names the markers.",
        ),
        good(
            "src/deploy/key.js",
            f"// {BEGIN_RSA}\n// <paste the deploy key here>\n// {END_RSA}\n"
            "export const host = 'deploy.acme.io';\n",
            note="A commented key header with a placeholder body.",
        ),
        good(
            "certs/ca.pem",
            "\n".join(
                [
                    join(DASHES, "BEGIN CERTIFICATE", DASHES),
                    *pem_body("ca"),
                    join(DASHES, "END CERTIFICATE", DASHES),
                ]
            )
            + "\n",
            note="A certificate is public.",
        ),
    ],
    "secrets/aws-access-key": [
        bad("src/storage/settings.py", f'AWS_ACCESS_KEY_ID = "{AWS_ID}"  # expect\n'),
        bad(
            "infra/main.tf",
            'provider "aws" {\n'
            '  region     = "eu-central-1"\n'
            f'  access_key = "{AWS_TEMP_ID}"  # expect\n'
            "}\n",
            note="Temporary (ASIA) key IDs are credentials too.",
        ),
        bad(
            "docs/aws.md",
            f"Set `AWS_ACCESS_KEY_ID`, for example `{AWS_ID_CANARY}`.  <!-- expect -->\n",
            note="AWS's documentation key ID is a canary: reported as a note only.",
        ),
        good(
            "src/storage/settings.py",
            'AWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n'
            'PLACEHOLDER_ID = "AKIA' + "X" * 16 + '"\n',
        ),
        good(
            "src/storage/ids.py",
            f'DIGEST = "{material("digest", 8, UPPER)}{AWS_ID}"\n',
            note="Inside a longer token the prefix is not a key ID.",
        ),
    ],
    "secrets/aws-secret-key": [
        bad("src/storage/settings.py", f'AWS_SECRET_ACCESS_KEY = "{AWS_SECRET}"  # expect\n'),
        bad(
            "deploy/backup.yaml",
            f"s3:\n  accessKeyId: !ref backup-id\n  secretAccessKey: {AWS_SECRET_2}  # expect\n",
        ),
        bad(
            "docs/aws.md",
            f"aws_secret_access_key = {AWS_SECRET_CANARY}  <!-- expect -->\n",
            note="AWS's documentation secret is a canary: reported as a note only.",
        ),
        good(
            "src/storage/manifest.py",
            f'BACKUP_ETAG = "{AWS_SECRET}"\n',
            note="Without an AWS secret key name, 40 base64 characters are just data.",
        ),
        good(
            "src/storage/settings.py",
            'AWS_SECRET_ACCESS_KEY = os.environ["AWS_SECRET_ACCESS_KEY"]\n'
            f'aws_secret_key_sha1 = "{material("sha", 40, HEX)}"\n',
            note="References, and 40 hex digits (a digest) are not secrets.",
        ),
    ],
    "secrets/github-token": [
        bad("scripts/release.py", f'GITHUB_TOKEN = "{GHP}"  # expect\n'),
        bad(
            "src/github/client.ts",
            f"const auth = new Octokit({{ auth: '{GHO}' }});  // expect\n",
            note="OAuth tokens (gho_) share the classic format and checksum.",
        ),
        bad(
            "ci/mirror.sh",
            f'git push "https://x:{GITHUB_PAT}@github.com/acme/mirror.git"  # expect\n',
            note="Fine-grained tokens are checked by shape.",
        ),
        good(
            "tests/test_tokens.py",
            f'TOKEN = "{GHP_BAD_CHECKSUM}"\n',
            note="Without a valid CRC32 checksum the value is a hand-made fake.",
        ),
        good(
            "README.md",
            "Create a token (`ghp_" + "x" * 36 + "`) and export it as `GITHUB_TOKEN`.\n",
        ),
        bad(
            "docs/api.md",
            f"curl -H 'Authorization: Bearer {GHP_CANARY}' https://api.github.com/user"
            "  <!-- expect -->\n",
            note="GitHub's documentation token is a canary: reported as a note only.",
        ),
    ],
    "secrets/gitlab-token": [
        bad("scripts/sync.py", f'gitlab = Gitlab(url, private_token="{GLPAT}")  # expect\n'),
        bad("deploy/runner.yaml", f"runner:\n  token: {GLRT}  # expect\n"),
        good("docs/gitlab.md", "Personal access tokens look like `glpat-" + "x" * 20 + "`.\n"),
        good("ci/sync.sh", 'curl --header "PRIVATE-TOKEN: ${GITLAB_TOKEN}" "$API/projects"\n'),
    ],
    "secrets/slack-token": [
        bad("bot/config.py", f'SLACK_BOT_TOKEN = "{XOXB}"  # expect\n'),
        bad("bot/notify.js", f"const client = new WebClient('{XOXP}');  // expect\n"),
        good(
            "bot/config.py",
            'SLACK_BOT_TOKEN = os.environ.get("SLACK_BOT_TOKEN", "xoxb-your-token")\n',
        ),
        good(
            "docs/slack.md",
            "Bot tokens look like `xoxb-0000000000-0000000000-" + "X" * 24 + "`.\n",
        ),
    ],
    "secrets/slack-webhook": [
        bad("alerts/notify.py", f'WEBHOOK = "{SLACK_HOOK}"  # expect\n'),
        bad("alerts/workflow.yaml", f"trigger_url: {SLACK_WORKFLOW}  # expect\n"),
        good(
            "docs/alerts.md",
            "Webhook URLs look like https://hooks.slack.com/services/T00000000/B00000000/"
            + "X" * 24
            + "\n",
        ),
        good("alerts/notify.py", 'WEBHOOK = os.environ["SLACK_WEBHOOK_URL"]\n'),
    ],
    "secrets/stripe-live-key": [
        bad("payments/client.py", f'stripe.api_key = "{STRIPE_SK}"  # expect\n'),
        bad(
            "payments/refunds.rb",
            f'Stripe.api_key = "{STRIPE_RK}"  # expect\n',
            note="Restricted live keys move money too.",
        ),
        good(
            "payments/client.py",
            f'TEST_KEY = "{STRIPE_TEST}"\nPUBLISHABLE_KEY = "{STRIPE_PK}"\n',
            note="Test keys and publishable keys are not live secrets.",
        ),
        bad(
            "docs/payments.md",
            f"stripe.api_key = '{STRIPE_CANARY}'  <!-- expect -->\n",
            note="Stripe's documentation key body is a canary: reported as a note only.",
        ),
        good("payments/client.py", 'stripe.api_key = os.environ["STRIPE_SECRET_KEY"]\n'),
    ],
    "secrets/google-api-key": [
        bad("services/geocode.py", f'MAPS_KEY = "{GOOGLE}"  # expect\n'),
        bad("deploy/geocoder.yaml", f"geocoder:\n  api_key: {GOOGLE}  # expect\n"),
        good(
            "web/src/firebase.ts",
            "const firebaseConfig = {\n"
            f'  apiKey: "{GOOGLE_FIREBASE}",\n'
            '  authDomain: "acme-app.firebaseapp.com",\n'
            "};\n",
            note="Firebase web API keys are public identifiers by design.",
        ),
        good("docs/maps.md", "Keys start with `AIza` followed by 35 characters.\n"),
    ],
    "secrets/openai-key": [
        bad("agent/llm.py", f'client = OpenAI(api_key="{OPENAI}")  # expect\n'),
        bad("agent/legacy.js", f"const key = '{OPENAI_LEGACY}';  // expect\n"),
        good("agent/llm.py", 'client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])\n'),
        good("docs/llm.md", "Project keys start with `sk-proj-`.\n"),
    ],
    "secrets/anthropic-key": [
        bad("agent/claude.py", f'client = Anthropic(api_key="{ANTHROPIC}")  # expect\n'),
        bad("agent/admin.ts", f"const adminKey = '{ANTHROPIC_ADMIN}';  // expect\n"),
        good("agent/claude.py", "client = Anthropic()  # reads ANTHROPIC_API_KEY\n"),
        good(
            "docs/agent.md",
            "Keys look like `sk-ant-api03-" + "x" * 93 + "AA`.\n",
            note="An obviously fake key body.",
        ),
    ],
    "secrets/npm-token": [
        bad("scripts/publish.sh", f'export NODE_AUTH_TOKEN="{NPM}"  # expect\n'),
        bad("ci/publish.yml", f"env:\n  NPM_TOKEN: {NPM_2}  # expect\n"),
        good(".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"),
        good("docs/release.md", "Tokens look like `npm_" + "0123456789" * 3 + "abcdef`.\n"),
    ],
    "secrets/pypi-token": [
        bad("scripts/upload.sh", f"twine upload -u __token__ -p {PYPI} dist/*  # expect\n"),
        bad(
            "scripts/upload_test.py",
            f'TOKEN = "{TESTPYPI}"  # expect\n',
            note="TestPyPI tokens are credentials too.",
        ),
        good("scripts/upload.sh", 'twine upload -u __token__ -p "$PYPI_TOKEN" dist/*\n'),
        good("docs/release.md", "Tokens start with `pypi-AgEIcHlwaS5vcmc`.\n"),
    ],
    "secrets/jwt": [
        bad("src/jobs/billing.py", f'SERVICE_JWT = "{JWT_HS}"  # expect\n'),
        bad(
            "deploy/gateway.yaml",
            f"upstream:\n  authorization: Bearer {JWT_RS}  # expect\n",
        ),
        bad(
            "tests/test_auth.py",
            f'SAMPLE = "{JWT_CANARY}"  # expect\n',
            note="The jwt.io sample is a canary: reported as a note only.",
        ),
        good(
            "src/auth/fixtures.py",
            f'NOT_A_JWT = "{NOT_JWT}"\n',
            note="A header that does not decode to JSON with an algorithm is not a JWT.",
        ),
        good(
            "src/auth/tokens.py",
            'JWT_PREFIX = "eyJ"\ntoken = jwt.encode(claims, key, algorithm="RS256")\n',
        ),
    ],
    "secrets/url-credentials": [
        bad(
            "src/db.py",
            f'MONGO_URL = "mongodb+srv://app:{PASSWORD}@cluster0.x7k2q.mongodb.net/shop"'
            "  # expect\n",
        ),
        bad(
            "scripts/mirror.sh",
            f"git clone https://deploy:{PASSWORD_2}@git.acme.io/platform/api.git  # expect\n",
        ),
        bad(
            "deploy/compose.yml",
            "    environment:\n"
            f"      DATABASE_URL: postgres://app:{PASSWORD}@db:5432/app  # expect\n",
            note="On a service name only a strong password is reported.",
        ),
        bad(
            "tests/test_clone.py",
            f'REMOTE = "https://ci:{PASSWORD_2}@git.acme.io/platform/api.git"  # expect\n',
            note="In test files a hit is only a warning.",
        ),
        bad(
            "lib/Acme/Mirror.pm",
            "package Acme::Mirror;\n\n=head1 SYNOPSIS\n\n"
            f"  Acme::Mirror->new('https://deploy:{PASSWORD_2}@git.acme.io/api.git');  # expect\n"
            "\n=cut\n\n1;\n",
            note="In a documentation comment (Perl POD, Javadoc) a hit is only a warning.",
        ),
        good(
            "docker-compose.yml",
            "services:\n"
            "  api:\n"
            "    environment:\n"
            "      DATABASE_URL: postgresql://postgres:postgres@db:5432/app\n"
            "      REDIS_URL: redis://:password@redis:6379/0\n",
            note="Local development defaults.",
        ),
        good(
            "src/db.py",
            'URL = f"postgresql://{user}:{password}@{host}:5432/{name}"\n'
            'TEST_URL = "postgresql://scott:tiger@localhost/test"\n',
        ),
        good(
            "ci/push.sh",
            'git push "https://x-access-token:${GITHUB_TOKEN}@github.com/acme/site.git"\n',
        ),
    ],
    "secrets/generic-assignment": [
        bad("src/app/settings.py", f'SECRET_KEY = "{DJANGO_KEY}"  # expect\n'),
        bad(
            "config/oauth.yaml",
            "google:\n"
            "  client_id: 1234.apps.googleusercontent.com\n"
            f"  client_secret: {CLIENT_SECRET}  # expect\n",
        ),
        bad("web/src/api.js", f"const apiKey = '{API_KEY}';  // expect\n"),
        good(
            "src/app/settings.py",
            'DB_PASSWORD = os.environ["DB_PASSWORD"]\n'
            'API_TOKEN = config("API_TOKEN", default="")\n'
            'PASSWORD_HASH = "$2b$12$' + material("bcrypt", 53, B62 + "./") + '"\n',
            note="References, empty defaults and password hashes.",
        ),
        good(
            "src/app/auth.py",
            'TOKEN_URL = "https://oauth2.googleapis.com/token"\n'
            'PASSWORD_FIELD = "user_password"\n'
            'api_key = "your-api-key-here"\n'
            "max_tokens = 4096\n",
        ),
        bad(
            "tests/test_auth.py",
            f'password = "{PASSWORD}"  # expect\n',
            note="In test files a hit is only a note.",
        ),
        good(
            ".github/workflows/deploy.yml",
            "env:\n  CLIENT_SECRET: ${{ secrets.GOOGLE_CLIENT_SECRET }}\n",
            note="A reference to a CI secret.",
        ),
    ],
    "secrets/env-file": [
        bad(
            ".env",
            "PORT=3000\n"
            f"DATABASE_PASSWORD={PASSWORD}  # expect\n"
            f'JWT_SECRET="{DJANGO_KEY}"  # expect\n',
        ),
        bad("config/.env.production", f"export SESSION_SECRET={API_KEY}  # expect\n"),
        good(
            ".env.example",
            "DATABASE_PASSWORD=change-me\nJWT_SECRET=\n",
            note="Templates are meant to be committed.",
        ),
        good(
            ".env",
            "PORT=3000\n"
            "NODE_ENV=production\n"
            "DATABASE_URL=${DATABASE_URL}\n"
            "VITE_API_URL=https://api.acme.io\n"
            "DB_PASSWORD=postgres\n",
            note="Settings, references, public variables and local defaults.",
        ),
        good(
            "release.env",
            "RELEASE_TAG=v0.12.0\n"
            f"RELEASE_COMMITISH={'e27a5d1c' + '0123456789abcdef' * 2}\n"
            f"GIT_REVISION={'9f3b' + '0123456789abcdef' * 2 + '77aa'}\n",
            note="Commit IDs look random but are not secrets.",
        ),
    ],
    "secrets/credentials-file": [
        bad(".npmrc", f"//registry.npmjs.org/:_authToken={UUID_TOKEN}  # expect\n"),
        bad(
            ".netrc",
            f"machine api.heroku.com\n  login ops@acme.io\n  password {UUID_TOKEN}  # expect\n",
        ),
        bad(
            "deploy/server.key",
            KEY_BLOCK + "\n",
            expect=[("deploy/server.key", 1, "new")],
        ),
        good(".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nalways-auth=true\n"),
        good(
            ".pypirc",
            "[distutils]\nindex-servers = pypi\n\n"
            "[pypi]\nusername = __token__\npassword = <your-token>\n",
        ),
        good(
            "credentials.json.template",
            '{"installed": {"client_id": "ID", "client_secret": "SECRET"}}\n',
        ),
    ],
}
