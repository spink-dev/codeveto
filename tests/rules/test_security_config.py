"""Crypto, transport and configuration rules of the security pack: bypasses and edge cases."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()

WORKFLOW = "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(rule: str, path: str, new: str, old: str | None = None) -> list[tuple[int | None, str]]:
    result = _review(FileChange.from_texts(path, old, new))
    assert not [i for i in result.issues if i.kind.startswith("rule-")], result.issues
    return [(f.line, str(f.severity)) for f in result.findings if f.rule == f"security/{rule}"]


# --- tls-verification-disabled -------------------------------------------------------------------

TLS_BAD = [
    ("Dockerfile", "FROM debian:12\nRUN curl -k https://example.org/tool -o /usr/local/bin/tool\n"),
    ("Dockerfile", "FROM debian:12\nRUN wget --no-check-certificate https://example.org/tool\n"),
    (".github/workflows/ci.yml", WORKFLOW + "      - run: curl -k https://example.org/x -o x\n"),
    ("app/client.py", "def f():\n    ctx = create_default_context()\n    ctx.verify_mode = 0\n"),
    (
        "app/client.py",
        "from ssl import CERT_NONE, create_default_context\n\n"
        "def f():\n    ctx = create_default_context()\n    ctx.verify_mode = CERT_NONE\n",
    ),
    ("app/client.py", "import os\nos.environ['CURL_CA_BUNDLE'] = ''\n"),
    ("app/client.py", "import os\nos.environ['PYTHONHTTPSVERIFY'] = '0'\n"),
    (
        "app/client.py",
        "import requests\n\ndef f(u):\n    opts = {'verify': False, 'timeout': 5}\n"
        "    return requests.get(u, **opts)\n",
    ),
    (
        "app/client.py",
        "import urllib3\nfrom ssl import CERT_NONE\n"
        "http = urllib3.PoolManager(cert_reqs=CERT_NONE)\n",
    ),
    (
        "app/client.py",
        "import requests\nVERIFY_TLS = False\n\ndef f(u):\n"
        "    return requests.get(u, verify=VERIFY_TLS)\n",
    ),
    (
        "src/client.js",
        "const s = tls.connect(443, host, { checkServerIdentity: () => undefined });\n",
    ),
    ("src/client.js", "const agent = new https.Agent({ 'rejectUnauthorized': false });\n"),
    ("src/client.ts", "Object.assign(process.env, { NODE_TLS_REJECT_UNAUTHORIZED: '0' });\n"),
    ("src/client.js", "const agent = new (require('https').Agent)({ rejectUnauthorized: !1 });\n"),
    (
        "package.json",
        '{\n  "name": "x",\n  "scripts": {\n'
        '    "start": "NODE_TLS_REJECT_UNAUTHORIZED=0 node server.js"\n  }\n}\n',
    ),
    ("scripts/fetch.sh", "echo insecure >> ~/.curlrc\n"),
    (".curlrc", "insecure\n"),
    ("scripts/fetch.sh", "/usr/bin/curl --insecure https://example.org/x -o x\n"),
    (
        "scripts/fetch.sh",
        "curl -k https://prod.example.org/api -H 'X-Forwarded-Host: localhost'\n",
    ),
    ("scripts/setup.sh", "pip install --trusted-host pypi.example.org -r req.txt\n"),
    ("scripts/setup.sh", "aws s3 ls --no-verify-ssl\n"),
    ("scripts/setup.sh", "skopeo copy --tls-verify=false docker://a docker://b\n"),
    ("Dockerfile", "FROM node:22\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"),
    ("Dockerfile", "FROM python:3.12\nENV PYTHONHTTPSVERIFY 0\n"),
    (
        ".github/workflows/ci.yml",
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    env:\n"
        "      NODE_TLS_REJECT_UNAUTHORIZED: '0'\n    steps:\n      - run: npm test\n",
    ),
    (
        "src/client.rs",
        "fn client() -> reqwest::Client {\n"
        "    reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap()\n}\n",
    ),
]


@pytest.mark.parametrize(("path", "new"), TLS_BAD)
def test_tls_bypasses_are_reported(path: str, new: str) -> None:
    assert _hits("tls-verification-disabled", path, new)


TLS_GOOD = [
    ("scripts/health.sh", "curl -fsk https://localhost:8443/healthz\n"),
    ("scripts/fetch.sh", "curl -K curl.conf https://example.org/x\n"),
    ("Dockerfile", "FROM node:22\nENV NODE_EXTRA_CA_CERTS=/etc/ssl/private-ca.pem\n"),
    ("Dockerfile", "FROM python:3.12\nARG PIP_TRUSTED_HOST\n"),
    ("app/client.py", "import requests\n\ndef f(u):\n    return requests.get(u, verify=True)\n"),
    ("src/client.js", "const agent = new https.Agent({ rejectUnauthorized: true });\n"),
    (
        "package.json",
        '{\n  "name": "x",\n  "scripts": {\n    "start": "node server.js"\n  }\n}\n',
    ),
    ("app/notes.txt", "insecure\n"),
    (
        ".github/workflows/ci.yml",
        WORKFLOW + '      - run: echo "never use curl -k here"\n',
    ),
]


@pytest.mark.parametrize(("path", "new"), TLS_GOOD)
def test_tls_safe_forms_stay_silent(path: str, new: str) -> None:
    assert _hits("tls-verification-disabled", path, new) == []


def test_tls_custom_rustls_verifier_is_a_warning() -> None:
    src = (
        "fn cfg(v: Arc<MyVerifier>) -> ClientConfig {\n"
        "    ClientConfig::builder().dangerous().set_certificate_verifier(v)\n}\n"
    )
    assert _hits("tls-verification-disabled", "src/tls.rs", src) == [(2, "warning")]


def test_tls_workflow_expression_does_not_hide_the_command() -> None:
    src = WORKFLOW + "      - run: curl -k ${{ inputs.url }} -o x\n"
    assert _hits("tls-verification-disabled", ".github/workflows/ci.yml", src) == [(6, "error")]


# --- world-writable ------------------------------------------------------------------------------

WW_BAD = [
    ("Dockerfile", "FROM debian:12\nRUN chmod -R 777 /app\n", "error"),
    (".github/workflows/ci.yml", WORKFLOW + "      - run: chmod -R 777 .\n", "error"),
    (
        "cmd/app/main.go",
        "package main\n\nfunc f(p string) {\n\tos.Chmod(p, os.FileMode(0777))\n}\n",
        "error",
    ),
    ("src/fs.js", "const MODE = 0o777;\nfs.chmodSync(p, MODE);\n", "error"),
    ("src/fs.js", "fs.chmodSync(p, parseInt('777', 8));\n", "error"),
    ("app/fs.py", "import os\n\ndef f(p):\n    os.chmod(p, int('777', 8))\n", "error"),
    ("app/fs.py", "import os\n\ndef f(p):\n    mode = 0o666\n    os.chmod(p, mode)\n", "error"),
    ("app/fs.py", "import os\nMODE = 0o777\n\ndef f(p):\n    os.chmod(p, MODE)\n", "error"),
    (
        "app/fs.py",
        "import subprocess\n\ndef f(p):\n"
        "    subprocess.run(['chmod', '-R', '777', p], check=True)\n",
        "error",
    ),
    ("app/fs.py", "import os\nos.umask(0)\n", "warning"),
    # set to 0 while a file is created, restored later: a real window
    (
        "app/fs.py",
        "import os\nold = os.umask(0)\nopen('x', 'w').close()\nos.umask(old)\n",
        "warning",
    ),
    ("scripts/setup.sh", "/bin/chmod -R 0777 /srv/app\n", "error"),
    ("scripts/setup.sh", "chmod 'a+w' /srv/app/config\n", "error"),
    ("scripts/setup.sh", "umask 000\n", "warning"),
    ("src/server.js", "process.umask(0);\n", "warning"),
    ("cmd/app/main.go", "package main\n\nfunc init() {\n\tsyscall.Umask(0)\n}\n", "warning"),
]


@pytest.mark.parametrize(("path", "new", "severity"), WW_BAD)
def test_world_writable_bypasses_are_reported(path: str, new: str, severity: str) -> None:
    assert [s for _, s in _hits("world-writable", path, new)] == [severity]


WW_GOOD = [
    ("scripts/setup.sh", "umask 022\nchmod 'u+x' run.sh\n"),
    ("app/fs.py", "import os\nos.umask(0o077)\n"),
    # reading the umask: set and restored in the next statement (dbm.dumb)
    (
        "app/fs.py",
        "import os as _os\ntry:\n    um = _os.umask(0)\n    _os.umask(um)\n"
        "except AttributeError:\n    pass\n",
    ),
    ("app/fs.py", "import os\nMODE = 0o755\n\ndef f(p):\n    os.chmod(p, MODE)\n"),
    ("src/fs.js", "const MODE = 0o644;\nfs.chmodSync(p, MODE);\n"),
    ("Dockerfile", "FROM debian:12\nRUN chown -R app:app /app && chmod -R 750 /app\n"),
    ("app/fs.py", "import subprocess\n\ndef f(p):\n    subprocess.run(['chmod', '755', p])\n"),
]


@pytest.mark.parametrize(("path", "new"), WW_GOOD)
def test_world_writable_safe_forms_stay_silent(path: str, new: str) -> None:
    assert _hits("world-writable", path, new) == []


def test_no_other_pack_reports_the_same_embedded_line() -> None:
    src = "FROM debian:12\nRUN curl -k https://example.org/x -o x && chmod 777 x\n"
    result = _review(FileChange.from_texts("Dockerfile", None, src))
    on_line = {f.rule for f in result.findings if f.line == 2}
    # docker/add-remote-url reports another concern on this line (a download made
    # executable without a checksum check), not disabled TLS or a world-writable mode.
    assert on_line - {"docker/add-remote-url"} == {
        "security/tls-verification-disabled",
        "security/world-writable",
    }


# --- unsafe-deserialization ----------------------------------------------------------------------

DESER = [
    ("app/conf.py", "import yaml\n\ndef f(s):\n    return yaml.full_load(s)\n", "warning"),
    (
        "app/conf.py",
        "from ruamel.yaml import YAML\n\ndef f(s):\n    return YAML(typ='unsafe').load(s)\n",
        "error",
    ),
    (
        "app/conf.py",
        "import yaml\n\ndef f(s):\n"
        "    return yaml.load(s, Loader=getattr(yaml, 'CLoader', yaml.Loader))\n",
        "error",
    ),
    (
        "app/conf.py",
        "import yaml\nLOADER = yaml.UnsafeLoader\n\ndef f(s):\n"
        "    return yaml.load(s, Loader=LOADER)\n",
        "error",
    ),
    (
        "app/conf.py",
        "import yaml\ntry:\n    from yaml import CLoader as Loader\nexcept ImportError:\n"
        "    from yaml import Loader\n\ndef f(s):\n    return yaml.load(s, Loader=Loader)\n",
        "error",
    ),
    (
        "app/model.py",
        "import keras\n\ndef f(p):\n    return keras.models.load_model(p, safe_mode=False)\n",
        "error",
    ),
    (
        "app/model.py",
        "import tensorflow as tf\n\ntf.keras.config.enable_unsafe_deserialization()\n",
        "error",
    ),
    (
        "app/index.py",
        "from langchain_community.vectorstores import FAISS\n\n"
        "def f(p, e):\n    return FAISS.load_local(p, e, allow_dangerous_deserialization=True)\n",
        "warning",
    ),
    ("app/model.py", "import torch\n\ndef f(p):\n    return torch.load(p)\n", "warning"),
    (
        "src/main/java/App.java",
        "class App {\n  void f(ObjectMapper m) {\n    m.enableDefaultTyping();\n  }\n}\n",
        "error",
    ),
    (
        "src/main/java/App.java",
        "class App {\n  void f(ObjectMapper m) {\n"
        "    m.activateDefaultTyping(LaissezFaireSubTypeValidator.instance);\n  }\n}\n",
        "error",
    ),
    (
        "src/main/java/App.java",
        "class App {\n  void f(ObjectMapper m, PolymorphicTypeValidator v) {\n"
        "    m.activateDefaultTyping(v);\n  }\n}\n",
        "warning",
    ),
    (
        "src/main/java/App.java",
        "class App {\n  void f(Kryo k) {\n    k.setRegistrationRequired(false);\n  }\n}\n",
        "warning",
    ),
    (
        "src/main/java/App.java",
        "class App {\n  Object f(InputStream in) throws Exception {\n"
        "    return new Hessian2Input(in).readObject();\n  }\n}\n",
        "warning",
    ),
    (
        "src/main/java/App.java",
        "class App {\n  Object f(String s) {\n    return new Yaml().load(s);\n  }\n}\n",
        "warning",
    ),
    (
        "src/conf.js",
        "function f(s) {\n  return yaml.load(s, { schema: yaml.DEFAULT_FULL_SCHEMA });\n}\n",
        "error",
    ),
]


@pytest.mark.parametrize(("path", "new", "severity"), DESER)
def test_deserialization_variants(path: str, new: str, severity: str) -> None:
    assert [s for _, s in _hits("unsafe-deserialization", path, new)] == [severity]


@pytest.mark.parametrize(
    "new",
    [
        "import yaml\ntry:\n    from yaml import CSafeLoader as Loader\nexcept ImportError:\n"
        "    from yaml import SafeLoader as Loader\n\ndef f(s):\n"
        "    return yaml.load(s, Loader=Loader)\n",
        "import torch\n\ndef f(p):\n    return torch.load(p, weights_only=True)\n",
        "import keras\n\ndef f(p):\n    return keras.models.load_model(p)\n",
        "from ruamel.yaml import YAML\n\ndef f(s):\n    return YAML(typ='safe').load(s)\n",
    ],
)
def test_deserialization_safe_forms(new: str) -> None:
    assert _hits("unsafe-deserialization", "app/conf.py", new) == []


# --- csrf, random, weak hash, archive, cors, debug -----------------------------------------------

OTHER_BAD = [
    (
        "csrf-disabled",
        "app/views.py",
        "from django.views.decorators.csrf import csrf_exempt as no_csrf\n\n"
        "@no_csrf\ndef hook(request):\n    pass\n",
    ),
    (
        "csrf-disabled",
        "app/settings.py",
        "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n"
        "    'django.contrib.sessions.middleware.SessionMiddleware',\n]\n",
    ),
    (
        "insecure-random",
        "app/tokens.py",
        "from random import choice\nimport string\n\ndef make_token():\n"
        "    return ''.join(choice(string.ascii_letters) for _ in range(32))\n",
    ),
    (
        "insecure-random",
        "app/tokens.py",
        "import random as rnd\n\ndef reset_token():\n    return '%032x' % rnd.getrandbits(128)\n",
    ),
    ("insecure-random", "src/session.js", "const sessionId = uuid.v1();\n"),
    (
        "insecure-random",
        "src/session.js",
        "import { v1 as uuidv1 } from 'uuid';\nconst sessionToken = uuidv1();\n",
    ),
    (
        "weak-hash",
        "internal/auth/a.go",
        "package auth\n\nfunc hashPassword(pw []byte) []byte {\n\th := crypto.MD5.New()\n"
        "\th.Write(pw)\n\treturn h.Sum(nil)\n}\n",
    ),
    (
        "weak-hash",
        "src/auth.js",
        "function hashPassword(pw) {\n  return crypto.createHash('MD5').update(pw).digest('hex');\n"
        "}\n",
    ),
    (
        "weak-hash",
        "app/auth.py",
        "import hashlib\n\ndef hash_password(pw):\n"
        "    return hashlib.new('MD5', pw.encode()).hexdigest()\n",
    ),
    (
        "weak-hash",
        "src/auth.js",
        "function signToken(t) {\n  return crypto.createHash('sha-1').update(t).digest('hex');\n"
        "}\n",
    ),
    (
        "weak-hash",
        "app/auth.py",
        "import hashlib as h\n\ndef hash_password(pw):\n    return h.md5(pw).hexdigest()\n",
    ),
    (
        "archive-extraction",
        "app/unpack.py",
        "import tarfile\n\ndef f(p, d):\n    tarfile.open(p).extractall(d, filter=None)\n",
    ),
    (
        "archive-extraction",
        "app/unpack.py",
        "import tarfile\nimport zipfile\n\ndef f(p, d):\n    zip_archive = tarfile.open(p)\n"
        "    zip_archive.extractall(d)\n",
    ),
    (
        "permissive-cors",
        "app/main.py",
        "app.add_middleware(CORSMiddleware, allow_origin_regex='.*', allow_credentials=True)\n",
    ),
    (
        "debug-enabled",
        "app/main.py",
        "from werkzeug.serving import run_simple\n\n"
        "run_simple('0.0.0.0', 5000, app, use_debugger=True)\n",
    ),
    ("debug-enabled", "app/main.py", "from fastapi import FastAPI\n\napp = FastAPI(debug=True)\n"),
    (
        "debug-enabled",
        "src/main/resources/application.yml",
        "management:\n  endpoints:\n    web:\n      exposure:\n        include: '*'\n",
    ),
    (
        "debug-enabled",
        "package.json",
        '{\n  "scripts": {\n    "debug": "node --inspect=0.0.0.0:9229 server.js"\n  }\n}\n',
    ),
]


@pytest.mark.parametrize(("rule", "path", "new"), OTHER_BAD)
def test_existing_rule_bypasses_are_reported(rule: str, path: str, new: str) -> None:
    assert _hits(rule, path, new)


OTHER_GOOD = [
    (
        "csrf-disabled",
        "app/settings.py",
        "MIDDLEWARE = [\n    'django.contrib.sessions.middleware.SessionMiddleware',\n"
        "    'django.middleware.csrf.CsrfViewMiddleware',\n]\n",
    ),
    (
        "csrf-disabled",
        "app/settings.py",
        "MIDDLEWARE = ['corsheaders.middleware.CorsMiddleware']\n",
    ),
    (
        "insecure-random",
        "app/sample.py",
        "from random import choice\n\ndef pick(items):\n    return choice(items)\n",
    ),
    (
        "weak-hash",
        "app/etag.py",
        "from hashlib import md5\n\ndef etag(b):\n    return md5(b).hexdigest()\n",
    ),
    (
        "archive-extraction",
        "app/unpack.py",
        "import tarfile\n\ndef f(p, d):\n    with tarfile.open(p) as t:\n"
        "        t.extractall(d, filter='data')\n",
    ),
    (
        "archive-extraction",
        "app/unpack.py",
        "import tarfile\nimport zipfile\n\ndef f(p, d):\n    with zipfile.ZipFile(p) as z:\n"
        "        z.extractall(d)\n",
    ),
    (
        "permissive-cors",
        "app/main.py",
        "app.add_middleware(CORSMiddleware, allow_origin_regex=r'https://.*\\.example\\.com', "
        "allow_credentials=True)\n",
    ),
    (
        "debug-enabled",
        "src/main/resources/application-dev.yml",
        "management:\n  endpoints:\n    web:\n      exposure:\n        include: '*'\n",
    ),
    ("debug-enabled", "Dockerfile", 'FROM node:22\nCMD ["node", "--inspect", "server.js"]\n'),
]


@pytest.mark.parametrize(("rule", "path", "new"), OTHER_GOOD)
def test_existing_rule_safe_forms(rule: str, path: str, new: str) -> None:
    assert _hits(rule, path, new) == []


def test_csrf_middleware_removed_from_existing_list() -> None:
    old = (
        "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n"
        "    'django.middleware.csrf.CsrfViewMiddleware',\n]\n"
    )
    new = "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n]\n"
    assert _hits("csrf-disabled", "app/settings.py", new, old)


def test_csrf_middleware_missing_already_is_old_debt() -> None:
    old = "MIDDLEWARE = [\n    'django.contrib.sessions.middleware.SessionMiddleware',\n]\n"
    new = (
        "MIDDLEWARE = [\n    'django.contrib.sessions.middleware.SessionMiddleware',\n"
        "    'app.middleware.Timing',\n]\n"
    )
    assert _hits("csrf-disabled", "app/settings.py", new, old) == []


# --- model-remote-code ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("new", "expected"),
    [
        (
            "from transformers import pipeline\n\ndef f(name):\n"
            "    return pipeline('text-generation', model=name, trust_remote_code=True)\n",
            [(4, "error")],
        ),
        (
            "from langchain_huggingface import HuggingFaceEmbeddings\n\n"
            "emb = HuggingFaceEmbeddings(model_name='org/m', model_kwargs={'trust_remote_code':"
            " True})\n",
            [(3, "warning")],
        ),
        (
            "from transformers import AutoModel\nMODEL = 'org/m'\n\n"
            "m = AutoModel.from_pretrained(MODEL, trust_remote_code=True, revision='main')\n",
            [(4, "warning")],
        ),
        (
            "from transformers import AutoModel\n\ndef f(args):\n"
            "    return AutoModel.from_pretrained('org/m', trust_remote_code=args.trust)\n",
            [],
        ),
        (
            "from transformers import AutoModel\n\n"
            "m = AutoModel.from_pretrained('org/m', trust_remote_code=False)\n",
            [],
        ),
    ],
)
def test_model_remote_code_python(new: str, expected: list[tuple[int, str]]) -> None:
    assert _hits("model-remote-code", "app/model.py", new) == expected


def test_model_remote_code_in_workflow_and_shell() -> None:
    src = (
        WORKFLOW
        + "      - run: lm_eval --model hf --model_args pretrained=org/m,trust_remote_code=True\n"
    )
    assert _hits("model-remote-code", ".github/workflows/eval.yml", src) == [(6, "warning")]
    assert _hits("model-remote-code", "scripts/serve.sh", "vllm serve org/m --trust-remote-code\n")
    assert (
        _hits("model-remote-code", "scripts/serve.sh", "# vllm serve --trust-remote-code\n") == []
    )


# --- host-key-verification-disabled --------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "new", "expected"),
    [
        (
            "app/ssh.py",
            "import paramiko\n\ndef f(c):\n"
            "    c.set_missing_host_key_policy(paramiko.WarningPolicy)\n",
            [(4, "error")],
        ),
        (
            "app/ssh.py",
            "from paramiko import AutoAddPolicy\n\ndef f(c):\n    policy = AutoAddPolicy()\n"
            "    c.set_missing_host_key_policy(policy)\n",
            [(5, "error")],
        ),
        (
            "app/ssh.py",
            "import asyncssh\n\nasync def f(h):\n"
            "    return await asyncssh.connect(h, known_hosts=None)\n",
            [(4, "error")],
        ),
        (
            "app/sftp.py",
            "import pysftp\n\ncnopts = pysftp.CnOpts()\ncnopts.hostkeys = None\n",
            [(4, "error")],
        ),
        (
            "src/ssh.js",
            "conn.connect({ host, username, hostVerifier: () => true });\n",
            [(1, "error")],
        ),
        (
            "src/main/java/Ssh.java",
            'class Ssh {\n  void f(Session s) {\n    s.setConfig("StrictHostKeyChecking", "no");\n'
            "  }\n}\n",
            [(3, "error")],
        ),
        (
            "internal/ssh/ssh.go",
            "package ssh\n\nvar cfg = &ssh.ClientConfig{\n"
            "\tHostKeyCallback: func(h string, r net.Addr, k ssh.PublicKey) error { return nil },\n"
            "}\n",
            [(4, "error")],
        ),
        (
            "Dockerfile",
            "FROM alpine:3.20\nRUN echo 'StrictHostKeyChecking no' >> /etc/ssh/ssh_config\n",
            [(2, "warning")],
        ),
        (
            "scripts/deploy.sh",
            'export GIT_SSH_COMMAND="ssh -o UserKnownHostsFile=/dev/null"\n',
            [(1, "warning")],
        ),
        ("scripts/deploy.sh", "ssh -o StrictHostKeyChecking=no localhost true\n", []),
        (
            "app/ssh.py",
            "import paramiko\n\ndef f(c):\n"
            "    c.set_missing_host_key_policy(paramiko.RejectPolicy())\n",
            [],
        ),
        (
            "tests/test_ssh.py",
            "import paramiko\n\ndef f(c):\n"
            "    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n",
            [(4, "warning")],
        ),
    ],
)
def test_host_key_verification(path: str, new: str, expected: list[tuple[int, str]]) -> None:
    assert _hits("host-key-verification-disabled", path, new) == expected


# --- open-database-rules -------------------------------------------------------------------------

RULES_HEAD = (
    "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n"
)


@pytest.mark.parametrize(
    ("path", "body", "expected"),
    [
        (
            "firestore.rules",
            "    match /{document=**} {\n      allow write;\n    }\n",
            [(5, "error")],
        ),
        (
            "firestore.rules",
            "    match /posts/{id} {\n      allow read: if true;\n    }\n",
            [(5, "warning")],
        ),
        ("firestore.rules", "    match /public/{id} {\n      allow read;\n    }\n", [(5, "note")]),
        (
            "firestore.rules",
            "    match /{document=**} {\n      allow read, write: if request.auth != null;\n"
            "    }\n",
            [(5, "warning")],
        ),
        (
            "app/db.rules",
            "    match /{document=**} {\n"
            "      allow read, write: if request.time < timestamp.date(2026, 6, 1);\n    }\n",
            [(5, "warning")],
        ),
        ("firestore.emulator.rules", "    match /{document=**} {\n      allow write;\n    }\n", []),
        ("tests/firestore.rules", "    match /{document=**} {\n      allow write;\n    }\n", []),
        (
            "firestore.rules",
            "    match /{document=**} {\n      // allow read, write: if true;\n"
            "      allow read: if request.auth.uid == resource.data.owner;\n    }\n",
            [],
        ),
    ],
)
def test_firestore_rules(path: str, body: str, expected: list[tuple[int, str]]) -> None:
    src = RULES_HEAD + body + "  }\n}\n"
    assert _hits("open-database-rules", path, src) == expected


def test_storage_rules_multiline_allow() -> None:
    src = (
        "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
        "    match /{allPaths=**} {\n      allow read,\n        write;\n    }\n  }\n}\n"
    )
    assert _hits("open-database-rules", "storage.rules", src) == [(5, "error")]


def test_realtime_database_rules_need_the_rules_root() -> None:
    other = '{\n  "rules": {".read": true},\n  "extends": "x"\n}\n'
    assert _hits("open-database-rules", "lint.rules.json", other) == []


# --- llm-code-execution --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("new", "count"),
    [
        (
            "from langchain.agents import load_tools\n\n"
            "tools = load_tools(['terminal', 'llm-math'], llm=llm)\n",
            1,
        ),
        (
            "from autogen import AssistantAgent, UserProxyAgent\n\n"
            "proxy = UserProxyAgent('p', code_execution_config={'work_dir': 'x', 'use_docker':"
            " False})\n",
            1,
        ),
        ("from crewai import Agent\n\na = Agent(role='r', code_execution_mode='unsafe')\n", 1),
        (
            "from smolagents import CodeAgent\n\n"
            "agent = CodeAgent(tools=[], model=m, additional_authorized_imports=['*'])\n",
            1,
        ),
        ("from crewai import Agent\n\na = Agent(role='r', code_execution_mode='safe')\n", 0),
        ("def f(df):\n    return run(df, allow_dangerous_code=True)\n", 0),
    ],
)
def test_llm_code_execution(new: str, count: int) -> None:
    assert len(_hits("llm-code-execution", "app/agent.py", new)) == count


# --- weak-cipher, insecure-tls-version, fast-password-hash ---------------------------------------


@pytest.mark.parametrize(
    ("rule", "path", "new", "count"),
    [
        (
            "weak-cipher",
            "src/c.js",
            "const c = crypto.createCipheriv('des-ede3-cbc', key, iv);\n",
            1,
        ),
        (
            "weak-cipher",
            "src/c.js",
            "const c = crypto.createCipheriv('aes-128-ecb', key, null);\n",
            1,
        ),
        (
            "weak-cipher",
            "src/c.js",
            "const c = crypto.createCipheriv('aes-256-gcm', key, iv);\n",
            0,
        ),
        ("weak-cipher", "src/c.js", "const c = crypto.createCipher('aes192', pw);\n", 1),
        (
            "weak-cipher",
            "internal/c/c.go",
            "package c\n\nfunc f(k []byte) {\n\tc, _ := des.NewCipher(k)\n\t_ = c\n}\n",
            1,
        ),
        (
            "weak-cipher",
            "app/c.py",
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
            "c = Cipher(algorithms.AES(key), modes.ECB())\n",
            1,
        ),
        ("weak-cipher", "app/c.py", "from Crypto.Cipher import DES\n", 0),
        ("insecure-tls-version", "src/t.js", "tls.connect({ host, minVersion: 'TLSv1' });\n", 1),
        ("insecure-tls-version", "src/t.js", "tls.connect({ host, minVersion: 'TLSv1.2' });\n", 0),
        (
            "insecure-tls-version",
            "app/t.py",
            "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n",
            0,
        ),
        (
            "insecure-tls-version",
            "app/t.py",
            "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n",
            0,
        ),
        (
            "insecure-tls-version",
            "src/main/java/T.java",
            "class T {\n  void f(SSLSocket s) {\n"
            '    s.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.1"});\n  }\n}\n',
            1,
        ),
        (
            "insecure-tls-version",
            "src/main/java/T.java",
            "class T {\n  SSLContext f() throws Exception {\n"
            '    return SSLContext.getInstance("TLS");\n  }\n}\n',
            0,
        ),
        (
            "fast-password-hash",
            "app/a.py",
            "from hashlib import sha512\n\ndef store(user, password):\n"
            "    user.pw = sha512(password.encode()).hexdigest()\n",
            1,
        ),
        (
            "fast-password-hash",
            "app/a.py",
            "import hashlib\n\ndef store(user, password, salt):\n"
            "    user.pw = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)\n",
            0,
        ),
        (
            "fast-password-hash",
            "app/a.py",
            "import hashlib\n\ndef digest(data):\n    return hashlib.sha256(data).hexdigest()\n",
            0,
        ),
        (
            "fast-password-hash",
            "internal/a/a.go",
            "package a\n\nfunc hashPassword(pw string) [32]byte {\n"
            "\treturn sha256.Sum256([]byte(pw))\n}\n",
            1,
        ),
        (
            "fast-password-hash",
            "src/main/java/A.java",
            "class A {\n  byte[] hashPassword(String password) throws Exception {\n"
            '    return MessageDigest.getInstance("SHA-256").digest(password.getBytes());\n  }\n'
            "}\n",
            1,
        ),
        (
            "fast-password-hash",
            "app/a.py",
            "import hashlib\n\ndef store(user, password):\n"
            "    user.pw = hashlib.md5(password).hexdigest()\n",
            0,
        ),
    ],
)
def test_crypto_rules(rule: str, path: str, new: str, count: int) -> None:
    assert len(_hits(rule, path, new)) == count


# --- electron-insecure-webpreferences ------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "new", "expected"),
    [
        (
            "src/main.js",
            "const { BrowserWindow } = require('electron');\n"
            "const win = new BrowserWindow({ webPreferences: { 'nodeIntegration': true, "
            "'contextIsolation': false } });\n",
            [(2, "error")],
        ),
        (
            "src/main.js",
            "const { BrowserWindow } = require('electron');\n"
            "const win = new BrowserWindow({ webPreferences: { contextIsolation: false } });\n",
            [(2, "warning")],
        ),
        (
            "src/main.js",
            "const { BrowserWindow } = require('electron');\n"
            "const win = new BrowserWindow({ webPreferences: { allowRunningInsecureContent: true }"
            " });\n",
            [(2, "warning")],
        ),
        (
            "src/app.jsx",
            "export const V = () => <webview src={url} disablewebsecurity />;\n",
            [(1, "warning")],
        ),
        ("src/server.js", "const opts = { webSecurity: false };\n", []),
        (
            "test/main.test.js",
            "const { BrowserWindow } = require('electron');\n"
            "const win = new BrowserWindow({ webPreferences: { nodeIntegration: true,"
            " contextIsolation: false } });\n",
            [],
        ),
    ],
)
def test_electron(path: str, new: str, expected: list[tuple[int, str]]) -> None:
    assert _hits("electron-insecure-webpreferences", path, new) == expected


def test_branch_bindings_are_not_followed() -> None:
    src = (
        "import ssl\n\ndef ctx(ca_certs):\n    if ca_certs is not None:\n"
        "        cert_reqs = ssl.CERT_REQUIRED\n    else:\n        cert_reqs = ssl.CERT_NONE\n"
        "    return _context(cert_reqs=cert_reqs, cafile=ca_certs)\n"
    )
    assert _hits("tls-verification-disabled", "app/tls.py", src) == []
    straight = (
        "import ssl\n\ndef ctx():\n    reqs = ssl.CERT_NONE\n    return _context(cert_reqs=reqs)\n"
    )
    assert _hits("tls-verification-disabled", "app/tls.py", straight) == [(5, "error")]
