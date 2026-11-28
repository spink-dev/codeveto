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
from codeveto.rules.secrets import base62, bech32_polymod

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

# --- Hardening: provider tokens, Supabase, encoded and other key forms ---------------

HF = join("hf_", material("hf", 34, B62[10:]))
SENDGRID = join("SG", ".", material("sg-a", 22, URLSAFE), ".", material("sg-b", 43, URLSAFE))
SHOPIFY = join("shp", "at_", material("shopify", 32, HEX))
DIGITALOCEAN = join("dop", "_v1_", material("do", 64, HEX))
DATABRICKS = join("dapi", material("databricks", 32, HEX))
VAULT = join("hvs", ".", material("vault", 95, URLSAFE))
GRAFANA = join("glsa", "_", material("grafana", 32), "_", material("grafana-crc", 8, HEX))
LINEAR = join("lin", "_api_", material("linear", 40))
PULUMI = join("pul", "-", material("pulumi", 40, HEX))
AZURE_AD = join(material("az-a", 3), "8", "Q~", material("az-b", 34, B62 + "_~.-"))

SUPABASE_JWT_HEADER = {"alg": "HS256", "typ": "JWT"}
SUPABASE_SERVICE = jwt(
    "supabase-service",
    SUPABASE_JWT_HEADER,
    {"iss": "supabase", "ref": "qzkbrxtmwfxv", "role": "service_role", "iat": 1767225600},
)
SUPABASE_ANON = jwt(
    "supabase-anon",
    SUPABASE_JWT_HEADER,
    {"iss": "supabase", "ref": "qzkbrxtmwfxv", "role": "anon", "iat": 1767225600},
)
SUPABASE_DEMO = jwt(
    "supabase-demo", SUPABASE_JWT_HEADER, {"iss": "supabase-demo", "role": "service_role"}
)
SB_SECRET = join("sb", "_secret_", material("sb-secret", 22, URLSAFE), "_", material("sb-c", 8))
SB_PUBLISHABLE = join(
    "sb", "_publishable_", material("sb-pub", 22, URLSAFE), "_", material("sb-d", 8)
)

BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def age_key(seed: str) -> str:
    """An age identity (Bech32, human-readable part ``age-secret-key-``) with a valid checksum."""
    bits = "".join(f"{byte:08b}" for byte in hashlib.sha256(seed.encode()).digest()) + "0000"
    groups = [int(bits[i : i + 5], 2) for i in range(0, len(bits), 5)]
    state = bech32_polymod("age-secret-key-", [*groups, 0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(state >> 5 * (5 - i)) & 31 for i in range(6)]
    return join("AGE-SECRET-", "KEY-1", "".join(BECH32[g] for g in groups + checksum).upper())


AGE_KEY = age_key("age")
AGE_BAD_CHECKSUM = AGE_KEY[:-1] + ("Q" if AGE_KEY[-1] != "Q" else "P")

TLS_KEY_B64 = base64.b64encode(("\n".join(pem("RSA PRIVATE KEY", "tls")) + "\n").encode()).decode()
WRAPPED_KEY_B64 = textwrap.wrap(
    base64.b64encode(("\n".join(pem("PRIVATE KEY", "helm")) + "\n").encode()).decode(), 76
)
CERT_B64 = base64.b64encode(
    "\n".join(
        [
            join(DASHES, "BEGIN CERTIFICATE", DASHES),
            *pem_body("tls-cert"),
            join(DASHES, "END CERTIFICATE", DASHES),
        ]
    ).encode()
).decode()

PPK_PRIVATE = pem_body("ppk-private", 600)[:6]
PPK = [
    "PuTTY-User-Key-File-3: ssh-ed25519",
    "Encryption: none",
    "Comment: deploy@acme",
    "Public-Lines: 2",
    *pem_body("ppk-public", 90)[:2],
    f"Private-Lines: {len(PPK_PRIVATE)}",
    *PPK_PRIVATE,
    "Private-MAC: " + material("ppk-mac", 64, HEX),
]
SSH2_BODY = pem_body("ssh2", 700)
SSH2 = [
    join("---- BEGIN SSH2 ENCRYPTED ", "PRIVATE KEY", " ----"),
    'Comment: "rsa-key-20260101"',
    *SSH2_BODY,
    join("---- END SSH2 ENCRYPTED ", "PRIVATE KEY", " ----"),
]

JWK_D = material("jwk-d", 43, URLSAFE)
JWK_PRIVATE = json.dumps(
    {
        "kty": "EC",
        "crv": "P-256",
        "x": material("jwk-x", 43, URLSAFE),
        "y": material("jwk-y", 43, URLSAFE),
        "d": JWK_D,
    }
)
JWK_PUBLIC = json.dumps(
    {"kty": "RSA", "kid": "2026-01", "e": "AQAB", "n": material("jwk-n", 342, URLSAFE)}
)

AWS_SECRET_3 = material("aws-secret-3", 40, B64)
AWS_ID_LOWER = AWS_ID.lower()
OPENAI_USER = join("sk-", "None-", material("openai-user", 48))
DB_PASSWORD_AT = join(material("pw-at-a", 6), "@", material("pw-at-b", 9))
CONTEST_PASSWORD = join("Latest-", "Contest-", material("contest", 6))
BEARER = material("bearer", 40)
DOCKER_AUTH = base64.b64encode(join("deploy:", PASSWORD_2).encode()).decode()
KUBE_TOKEN = material("kube-token", 40)
AZURE_STORAGE_KEY = base64.b64encode(hashlib.sha512(b"azure-storage").digest()).decode()


EXAMPLES = {
    "secrets/private-key": [
        bad(
            "deploy/k8s/tls-secret.yaml",
            "apiVersion: v1\n"
            "kind: Secret\n"
            "metadata:\n"
            "  name: api-tls\n"
            "type: kubernetes.io/tls\n"
            "data:\n"
            f"  tls.key: {TLS_KEY_B64}  # expect\n",
            note="Kubernetes Secret data is base64: the key is found by decoding it.",
        ),
        bad(
            "src/deploy/keys.py",
            "HELM_KEY = (\n"
            + "".join(f'    "{line}"\n' for line in WRAPPED_KEY_B64)
            + ")\n",
            expect=[("src/deploy/keys.py", 2, "new")],
            note="Base64 of a key wrapped at 76 columns in a Python constant.",
        ),
        bad(
            "deploy/putty/deploy_key.txt",
            "\n".join(PPK[:5]) + "\n" + PPK[5] + "  \n" + "\n".join(PPK[6:]) + "\n",
            expect=[("deploy/putty/deploy_key.txt", 7, "new")],
            note="A PuTTY key outside a .ppk file: Private-Lines and the lines it counts.",
        ),
        bad(
            "docs/ops/bastion.md",
            "Bastion key:\n\n```\n"
            + "".join(
                f"{line}{'  <!-- expect -->' if i == 0 else ''}\n" for i, line in enumerate(SSH2)
            )
            + "```\n",
            note="The SSH.com form PuTTYgen exports (four dashes and spaces).",
        ),
        bad(
            "deploy/sops/age.txt",
            f"# created: 2026-01-01T00:00:00Z\n{AGE_KEY}  # expect\n",
            note="An age identity, recognised by its Bech32 checksum.",
        ),
        bad(
            "deploy/jwks.json",
            '{"keys": [' + JWK_PRIVATE + "]}  // expect\n",
            note="A JSON Web Key with its private member d.",
        ),
        bad(
            "src/billing/signing.py",
            f'SIGNING_KEY = """{BEGIN_RSA}  # expect\n' + "\n".join(KEY_LINES[1:]) + '\n"""\n',
            note=(
                "A PEM key pasted into a module: the hit spans the block, each body line redacted."
            ),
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
        good(
            "deploy/k8s/ca.yaml",
            f"apiVersion: v1\nkind: ConfigMap\ndata:\n  ca.crt: {CERT_B64}\n",
            note="Base64 of a certificate holds no private key.",
        ),
        good(
            "deploy/sops/age.txt",
            f"# typo'd key, rejected by its checksum\n{AGE_BAD_CHECKSUM}\n",
            note="An age-shaped value whose Bech32 checksum does not verify.",
        ),
        good(
            "web/public/.well-known/jwks.json",
            '{"keys": [' + JWK_PUBLIC + "]}\n",
            note="A public JSON Web Key has no private members.",
        ),
    ],
    "secrets/aws-access-key": [
        bad(
            "src/storage/client.py",
            f'KEY_ID = "{AWS_ID_LOWER}".upper()  # expect\n',
            note="A key ID written in lower case and upper-cased at run time.",
        ),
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
        bad(
            "infra/main.tf",
            'provider "aws" {\n'
            f'  access_key = "{AWS_ID}"\n'
            f'  secret_key = "{AWS_SECRET_3}"  # expect\n'
            "}\n",
            note="A 40-character literal right after an AWS key ID is its secret.",
        ),
        bad(
            "src/storage/s3.py",
            f'session = boto3.Session("{AWS_ID}", "{AWS_SECRET_3}")  # expect\n',
            note="Positional credentials in one call.",
        ),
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
        bad(
            "services/maps.py",
            "import firebase_admin\n\n"
            "firebase_admin.initialize_app()\n"
            f'GEOCODING_SERVER_KEY = "{GOOGLE}"  # expect\n',
            note="A Firebase import nearby does not make a server key public.",
        ),
        good(
            "android/app/google-services.json",
            '{"client": [{"api_key": [{"current_key": "' + GOOGLE_FIREBASE + '"}]}]}\n',
            note="Firebase's Android configuration file is public by design.",
        ),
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
        bad(
            "agent/user_key.py",
            f'client = OpenAI(api_key="{OPENAI_USER}")  # expect\n',
            note="User-scoped keys carry the sk-None- prefix.",
        ),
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
            "src/main/resources/application.properties",
            "spring.datasource.url=jdbc:postgresql://db.acme.io:5432/app"
            f"?user=app&password={PASSWORD_2}  # expect\n",
            note="A password in a JDBC URL's query.",
        ),
        bad(
            "src/Api/appsettings.json",
            '{\n  "ConnectionStrings": {\n'
            '    "Default": "Server=tcp:acme.database.windows.net;Database=app;'
            f'User ID=app;Password={PASSWORD_2};"  // expect\n'
            "  }\n}\n",
            note="An ADO.NET connection string.",
        ),
        bad(
            "src/blob.py",
            'CONN = "DefaultEndpointsProtocol=https;AccountName=acmeprod;'
            f'AccountKey={AZURE_STORAGE_KEY};EndpointSuffix=core.windows.net"  # expect\n',
            note="An Azure Storage account key in its connection string.",
        ),
        bad(
            "src/db.py",
            f'DATABASE_URL = "mysql://app:{DB_PASSWORD_AT}@db.acme.io/app"  # expect\n',
            note="An unencoded @ in the password: it runs to the last @ before the host.",
        ),
        bad(
            "src/db_replica.py",
            f'REPLICA_URL = "postgres://app:{CONTEST_PASSWORD}@db.acme.io/app"  # expect\n',
            note="A word like 'test' inside a longer word does not make a placeholder.",
        ),
        good(
            "src/Api/appsettings.Development.json",
            '{"Storage": "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;'
            "AccountKey=" + AZURE_STORAGE_KEY + ';BlobEndpoint=http://127.0.0.1:10000/",\n'
            ' "Db": "Server=localhost;Database=app;User Id=sa;Password=' + PASSWORD_2 + ';"}\n',
            note="The storage emulator account and a local database.",
        ),
        good(
            "src/db.go",
            'dsn := fmt.Sprintf("host=%s user=%s password=%s dbname=app", host, user, password)\n'
            'url := "jdbc:postgresql://db.acme.io/app?user=app&password=${DB_PASSWORD}"\n',
            note="Templates and references.",
        ),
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
        bad(
            "src/app/client.py",
            f'HEADERS = {{"Authorization": "Bearer {BEARER}"}}  # expect\n',
            note="A bearer token in an Authorization header.",
        ),
        bad(
            "src/app/payments.py",
            f'PAYMENT_PROVIDER_API_KEY = "{API_KEY}"  # expect\n',
            note="An excluded word before the secret word does not veto the name.",
        ),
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
        good(
            "src/app/auth.py",
            'HASHED_PASSWORD_FIELD = "' + material("field", 24) + '"\n'
            'headers = {"Authorization": f"Bearer {token}"}\n',
            note="A name about a password, and a header filled from a variable.",
        ),
    ],
    "secrets/env-file": [
        bad(
            ".envrc",
            "use flake\n"
            f"export DB_PASSWORD={PASSWORD}  # expect\n"
            f"export DB_PASSWORD_REPLICA={CONTEST_PASSWORD}  # expect\n",
            note="direnv's .envrc is an env file too.",
        ),
        good(
            ".envrc",
            'export AWS_PROFILE=dev\nexport DB_PASSWORD="$(pass show acme/db)"\nuse flake\n',
            note="References and settings.",
        ),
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
        bad(
            "gradle.properties",
            "org.gradle.jvmargs=-Xmx2g\n"
            f"ossrhPassword={PASSWORD_2}  # expect\n"
            f"signing.password={PASSWORD}  # expect\n",
        ),
        bad(
            "settings.xml",
            "<settings><servers><server><id>releases</id><username>deploy</username>"
            f"<password>{PASSWORD_2}</password></server></servers></settings>  <!-- expect -->\n",
            note="Maven settings.",
        ),
        bad(
            "deploy/kubeconfig",
            "apiVersion: v1\nkind: Config\nusers:\n- name: admin\n  user:\n"
            f"    token: {KUBE_TOKEN}  # expect\n",
        ),
        bad(
            ".docker/config.json",
            '{"auths": {"registry.acme.io": {"auth": "' + DOCKER_AUTH + '"}}}  // expect\n',
            note="A Docker auth value is base64 of user:password.",
        ),
        good(
            "settings.xml",
            "<settings><servers><server><id>releases</id>"
            "<password>{COQLCE6DU6GtcS5P=}</password></server></servers></settings>\n",
            note="A Maven-encrypted password.",
        ),
        good(".docker/config.json", '{"auths": {"ghcr.io": {}}, "credsStore": "desktop"}\n'),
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
    "secrets/provider-token": [
        bad("src/ml/hub.py", f'hub.login("{HF}")  # expect\n', note="A Hugging Face token."),
        bad(
            "src/mail.py",
            f'sg = SendGridAPIClient("{SENDGRID}")  # expect\n',
            note="A SendGrid key passed positionally: no name to go by.",
        ),
        bad(
            "scripts/do.sh",
            f'curl -H "Authorization: Bearer {DIGITALOCEAN}" https://api.digitalocean.com/v2/droplets'
            "  # expect\n",
        ),
        bad(
            "src/shop.py",
            f'requests.get(url, headers={{"X-Shopify-Access-Token": "{SHOPIFY}"}})  # expect\n',
        ),
        bad(
            "deploy/terraform.tfvars",
            f'databricks_token = "{DATABRICKS}"  # expect\n'
            f'vault_token = "{VAULT}"  # expect\n'
            f'grafana_token = "{GRAFANA}"  # expect\n'
            f'linear_key = "{LINEAR}"  # expect\n'
            f'pulumi_token = "{PULUMI}"  # expect\n',
        ),
        bad(
            "deploy/azure.yaml",
            f"auth:\n  clientSecret: {AZURE_AD}  # expect\n",
            note="An Azure AD client secret has a less distinctive shape: a warning.",
        ),
        good("src/ml/hub.py", 'hub.login(os.environ["HF_TOKEN"])\n'),
        good(
            "docs/setup.md",
            "Set `HF_TOKEN=hf_...` and `SENDGRID_API_KEY=SG.xxxx.yyyy` in your shell.\n",
        ),
        good(
            "docs/providers.md",
            "DigitalOcean tokens look like `dop_v1_" + "0" * 64 + "`.\n",
            note="An obviously fake body.",
        ),
    ],
    "secrets/supabase-service-key": [
        bad(
            "src/lib/supabase-admin.ts",
            f'const KEY = "{SUPABASE_SERVICE}";  // expect\n',
            note="A service_role JWT bypasses row-level security.",
        ),
        bad("server/.env.production", f"SUPABASE_SECRET_KEY={SB_SECRET}  # expect\n"),
        bad(
            "supabase/seed.ts",
            f'const LOCAL_SERVICE_KEY = "{SUPABASE_DEMO}";  // expect\n',
            note="The published key of a local supabase start stack: only a note.",
        ),
        good(
            "src/lib/supabase.ts",
            f'export const supabase = createClient(URL, "{SB_PUBLISHABLE}");\n',
            note="Publishable keys are public by design.",
        ),
        good("src/lib/admin.ts", "const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY!;\n"),
        good(
            "src/lib/anon.ts",
            f'const ANON_KEY = "{SUPABASE_ANON}";\n',
            note="An anon JWT is public (secrets/jwt may still warn).",
        ),
    ],
}
