"""Examples for the security pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "security/sql-interpolation": [
        bad(
            "app/orders.py",
            "def find(cur, order_id):\n"
            '    cur.execute(f"SELECT * FROM orders WHERE id = {order_id}")  # expect\n'
            "    return cur.fetchone()\n",
            note="An f-string puts the value into the SQL text.",
        ),
        bad(
            "app/orders.py",
            "def search(cur, name):\n"
            '    query = "SELECT id FROM users WHERE name = \'" + name + "\'"\n'
            "    cur.execute(query)  # expect\n",
            old="def search(cur, name):\n"
            '    cur.execute("SELECT id FROM users WHERE name = %s", (name,))\n',
            note="Built by concatenation into a variable, then executed.",
        ),
        bad(
            "src/repo.js",
            "export async function byId(db, id) {\n"
            "  const sql = `SELECT * FROM items WHERE id = ${id}`;\n"
            "  return db.query(sql);  // expect\n"
            "}\n",
        ),
        bad(
            "src/db/users.ts",
            "export async function byOrg(db: Pool, org: string) {\n"
            "  return db.query<UserRow>(`SELECT * FROM users WHERE org = ${org}`);  // expect\n"
            "}\n",
            note="A typed query call: the type argument does not hide the sink.",
        ),
        bad(
            "src/main/kotlin/com/acme/UserDao.kt",
            "fun find(jdbc: JdbcTemplate, name: String) =\n"
            "    jdbc.query<User>(\"SELECT * FROM users WHERE name = '$name'\", mapper)  // expect\n",
            note="A Kotlin generic call with a string template.",
        ),
        bad(
            "internal/store/users.go",
            "package store\n\n"
            "func (s *Store) Find(name string) (*sql.Rows, error) {\n"
            "\treturn s.db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE name = '%s'\", "
            "name))  // expect\n"
            "}\n",
        ),
        bad(
            "src/main/java/com/acme/UserDao.java",
            "class UserDao {\n"
            "  ResultSet find(Statement st, String name) throws SQLException {\n"
            '    return st.executeQuery("SELECT * FROM users WHERE name = \'" + name + '
            '"\'");  // expect\n'
            "  }\n"
            "}\n",
        ),
        good(
            "app/orders.py",
            "def find(cur, order_id):\n"
            '    cur.execute("SELECT * FROM orders WHERE id = %s", (order_id,))\n'
            "    return cur.fetchone()\n",
            note="Parameterised: the SQL text is constant.",
        ),
        good(
            "app/orders.py",
            "def find_many(cur, ids):\n"
            '    marks = ", ".join("?" * len(ids))\n'
            '    cur.execute(f"SELECT * FROM orders WHERE id IN ({marks})", ids)\n',
            note="Only placeholders are interpolated; the values are parameters.",
        ),
        good(
            "src/repo.ts",
            "export async function byId(id: string) {\n"
            "  return prisma.$queryRaw`SELECT * FROM items WHERE id = ${id}`;\n"
            "}\n",
            note="Tagged templates turn values into parameters.",
        ),
        good(
            "internal/store/users.go",
            "package store\n\n"
            "func (s *Store) Find(name string) (*sql.Rows, error) {\n"
            '\treturn s.db.Query("SELECT * FROM users WHERE name = $1", name)\n'
            "}\n",
        ),
        good(
            "app/report.py",
            'def summary(df, threshold):\n    return df.query(f"amount > {threshold}")\n',
            note="Not SQL, and pandas query() is not a SQL sink.",
        ),
        bad(
            "app/stats.py",
            "def row_count(cur, table):\n"
            '    cur.execute(f"SELECT COUNT(*) FROM {table}")  # expect\n'
            "    return cur.fetchone()[0]\n",
            note="Only a table name is interpolated: reported as a warning, since such names "
            "usually come from configuration.",
        ),
        bad(
            "app/orders.py",
            "QUERY = \"SELECT * FROM orders WHERE customer = '{name}'\"\n\n\n"
            "async def find(conn, name):\n"
            "    return await conn.fetch(QUERY.format(name=name))  # expect\n",
            note="An asyncpg query whose template is a module constant filled by .format().",
        ),
        bad(
            "src/repo.ts",
            "export function byName(repo: Repository<User>, name: string) {\n"
            "  return repo.createQueryBuilder('u').where(`u.name = '${name}'`).getMany();  // expect\n"
            "}\n",
            note="A TypeORM condition fragment with the value compared inline.",
        ),
        good(
            "src/repo.ts",
            "export function byId(qb: SelectQueryBuilder<User>, alias: string, id: string) {\n"
            "  return qb.where(`${alias}.id = :id`, { id });\n"
            "}\n",
            note="Only a name is interpolated; the value is a bound parameter.",
        ),
    ],
    "security/shell-injection": [
        bad(
            "app/backup.py",
            "import os\n\n\ndef backup(path):\n"
            '    os.system(f"tar czf /backups/latest.tgz {path}")  # expect\n',
        ),
        bad(
            "app/deploy.py",
            "import subprocess\n\n\ndef run(cmd):\n"
            "    subprocess.run(cmd, shell=True, check=True)  # expect\n",
            note="A variable command line handed to a shell.",
        ),
        bad(
            "src/convert.js",
            'const { exec } = require("node:child_process");\n\n'
            "function convert(file) {\n"
            "  exec(`convert ${file} out.png`);  // expect\n"
            "}\n",
        ),
        bad(
            "internal/run/run.go",
            "package run\n\n"
            "func Grep(pattern string) ([]byte, error) {\n"
            '\treturn exec.Command("sh", "-c", "grep "+pattern+" '
            '/var/log/app.log").Output()  // expect\n'
            "}\n",
        ),
        good(
            "app/backup.py",
            "import shlex\nimport subprocess\n\n\ndef backup(path):\n"
            '    subprocess.run(["tar", "czf", "/backups/latest.tgz", path], check=True)\n'
            '    subprocess.run(f"du -sh {shlex.quote(path)}", shell=True)\n',
            note="An argument list needs no shell; quoted values cannot inject.",
        ),
        good(
            "src/convert.js",
            'const { execFile } = require("node:child_process");\n\n'
            "function convert(file) {\n"
            '  execFile("convert", [file, "out.png"]);\n'
            "}\n",
        ),
        good(
            "internal/run/run.go",
            "package run\n\n"
            "func Grep(pattern string) ([]byte, error) {\n"
            '\treturn exec.Command("grep", pattern, "/var/log/app.log").Output()\n'
            "}\n",
        ),
        good(
            "app/status.py",
            "import os\n\n\ndef status():\n"
            '    cmd = "git status --short"\n'
            "    return os.popen(cmd).read()\n",
            note="The variable only ever holds a literal.",
        ),
        bad(
            "src/run.js",
            'const { spawn } = require("node:child_process");\n\n'
            "function run(cmd) {\n"
            '  spawn("sh", ["-c", cmd], { stdio: "inherit" });  // expect\n'
            "}\n",
            note="The shell and its -c flag can sit in the argument array.",
        ),
        bad(
            "src/du.ts",
            'import { exec } from "node:child_process";\n'
            'import { promisify } from "node:util";\n\n'
            "const run = promisify(exec);\n\n"
            "export async function size(dir: string) {\n"
            "  return run(`du -sh ${dir}`);  // expect\n"
            "}\n",
            note="A promisified exec under any name is still a shell.",
        ),
        bad(
            "app/deploy.py",
            "import subprocess\n\n\ndef run(target):\n"
            '    cmd = "make deploy TARGET=" + target  # expect\n'
            "    subprocess.run(cmd, shell=True)\n",
            old="import subprocess\n\n\ndef run(target):\n"
            '    cmd = "make deploy"\n'
            "    subprocess.run(cmd, shell=True)\n",
            note="Only the command's assignment changed: reported there, naming the sink's line.",
        ),
        good(
            "src/run.js",
            'const { spawn } = require("node:child_process");\n\n'
            "function run(cmd, args) {\n"
            '  spawn(cmd, args, { shell: false, stdio: "inherit" });\n'
            "}\n",
            note="An argument list with the shell turned off.",
        ),
    ],
    "security/eval": [
        bad(
            "app/calc.py",
            "def compute(expression):\n    return eval(expression)  # expect\n",
        ),
        bad(
            "app/plugins.py",
            'def load(source, name):\n    exec(f"from plugins import {name}")  # expect\n',
        ),
        bad(
            "src/formula.js",
            "export function evaluate(formula) {\n"
            "  return new Function('row', 'return ' + formula);  // expect\n"
            "}\n",
        ),
        good(
            "app/calc.py",
            "import ast\n\n\ndef compute(expression):\n    return ast.literal_eval(expression)\n",
            note="literal_eval only accepts literals.",
        ),
        good(
            "app/train.py",
            "def evaluate(model, batch):\n    model.eval()\n    return model(batch)\n",
            note="An attribute call, not the builtin.",
        ),
        good(
            "src/calc.ts",
            "class Calculator {\n"
            "  eval(expr: string): number {\n"
            "    return parse(expr).value;\n"
            "  }\n"
            "}\n",
            note="A method named eval is a definition, not a call.",
        ),
        bad(
            "src/poll.js",
            "export function poll(name) {\n"
            "  setTimeout(`refresh('${name}')`, 1000);  // expect\n"
            "}\n",
            note="A string handed to setTimeout is evaluated as code.",
        ),
        bad(
            "app/rules.py",
            "import builtins\n\n\ndef apply(rule):\n    return builtins.eval(rule)  # expect\n",
            note="The builtin reached as an attribute.",
        ),
        good(
            "src/poll.js",
            "export function poll(name) {\n  setTimeout(() => refresh(name), 1000);\n}\n",
            note="A function, not a string, is scheduled.",
        ),
    ],
    "security/unsafe-deserialization": [
        bad(
            "app/cache.py",
            "import pickle\n\n\ndef read(blob):\n    return pickle.loads(blob)  # expect\n",
        ),
        bad(
            "app/config.py",
            "import yaml\n\n\ndef load(path):\n"
            "    with open(path) as fh:\n"
            "        return yaml.load(fh, Loader=yaml.Loader)  # expect\n",
        ),
        bad(
            "src/main/java/com/acme/SessionStore.java",
            "class SessionStore {\n"
            "  Object read(InputStream in) throws Exception {\n"
            "    ObjectInputStream ois = new ObjectInputStream(in);  // expect\n"
            "    return ois.readObject();\n"
            "  }\n"
            "}\n",
        ),
        good(
            "app/config.py",
            "import yaml\n\n\ndef load(path):\n"
            "    with open(path) as fh:\n"
            "        return yaml.safe_load(fh)\n",
        ),
        good(
            "app/model.py",
            "import pickle\n\n\ndef is_picklable(obj):\n"
            "    return pickle.loads(pickle.dumps(obj)) == obj\n",
            note="A round trip of the program's own object.",
        ),
        bad(
            "app/model.py",
            "import torch\n\n\ndef restore(path):\n    return torch.load(path)  # expect\n",
            note="torch.load unpickles unless weights_only=True: a warning.",
        ),
        bad(
            "tests/conftest.py",
            "import pickle\n\n\ndef load_fixture(path):\n"
            "    with open(path, 'rb') as fh:\n"
            "        return pickle.load(fh)  # expect\n",
            note="Test code still runs, so it is checked, but its hits are capped at warning.",
        ),
        bad(
            "vendor/cachelib/store.py",
            "import pickle\n\n\ndef get(blob):\n    return pickle.loads(blob)  # expect\n",
            note="Vendored code runs as part of the program: full severity (error).",
        ),
        good(
            "app/config.py",
            "import yaml\n\n\ndef load(text):\n"
            "    return yaml.load(text, Loader=yaml.CSafeLoader)\n",
        ),
    ],
    "security/tls-verification-disabled": [
        bad(
            "app/client.py",
            "import requests\n\n\ndef fetch(url):\n"
            "    return requests.get(url, timeout=10, verify=False)  # expect\n",
        ),
        bad(
            "src/http.js",
            'const https = require("node:https");\n\n'
            "const agent = new https.Agent({ rejectUnauthorized: false });  // expect\n",
        ),
        bad(
            "internal/client/client.go",
            "package client\n\n"
            "var transport = &http.Transport{\n"
            "\tTLSClientConfig: &tls.Config{InsecureSkipVerify: true},  // expect\n"
            "}\n",
        ),
        bad(
            "scripts/fetch.sh",
            "#!/bin/sh\nset -eu\ncurl -fsSLk https://downloads.example.com/tool.tgz -o "
            "tool.tgz  # expect\n",
        ),
        good(
            "app/client.py",
            "import requests\n\n\ndef fetch(url, bundle):\n"
            "    return requests.get(url, timeout=10, verify=bundle)\n",
            note="A CA bundle path keeps verification on.",
        ),
        good(
            "scripts/health.sh",
            "#!/bin/sh\ncurl -fsk https://localhost:8443/healthz\n",
            note="A self-signed local endpoint.",
        ),
        good(
            "app/db.py",
            "import asyncpg\n\n\nasync def connect(dsn):\n    return await "
            "asyncpg.connect(dsn, ssl=False)\n",
            note="Disabling TLS on a database driver is a different decision.",
        ),
        bad(
            "app/tls.py",
            "import ssl\n\n\ndef context():\n"
            "    ctx = ssl.create_default_context()\n"
            "    ctx.check_hostname = False  # expect\n"
            "    return ctx\n",
            note="Host name checks off but certificates still verified: a warning.",
        ),
    ],
    "security/jwt-verification-disabled": [
        bad(
            "app/auth.py",
            "import jwt\n\n\ndef claims(token):\n"
            '    return jwt.decode(token, options={"verify_signature": False})  # expect\n',
        ),
        bad(
            "src/auth.js",
            'const jwt = require("jsonwebtoken");\n\n'
            "function check(token, key) {\n"
            '  return jwt.verify(token, key, { algorithms: ["HS256", "none"] });  // expect\n'
            "}\n",
        ),
        bad(
            "src/main/java/com/acme/Tokens.java",
            "class Tokens {\n"
            "  Claims read(String token) {\n"
            "    return Jwts.parser().parseClaimsJwt(token).getBody();  // expect\n"
            "  }\n"
            "}\n",
        ),
        good(
            "app/auth.py",
            "import jwt\n\n\ndef claims(token, key):\n"
            '    return jwt.decode(token, key, algorithms=["RS256"])\n',
        ),
        good(
            "app/auth.py",
            "import jwt\n\n\ndef key_id(token):\n"
            '    return jwt.get_unverified_header(token)["kid"]\n',
            note="Reading the key ID before verifying is the intended use.",
        ),
        bad(
            "app/auth.py",
            'import jwt\n\nOPTIONS = {"verify_signature": False}\n\n\ndef claims(token):\n'
            "    return jwt.decode(token, options=OPTIONS)  # expect\n",
            note="The options come from a module constant.",
        ),
        good(
            "src/auth.js",
            'const jwt = require("jsonwebtoken");\n\n'
            'const options = { algorithms: ["RS256"] };\n\n'
            "function check(token, key) {\n  return jwt.verify(token, key, options);\n}\n",
        ),
    ],
    "security/archive-extraction": [
        bad(
            "app/unpack.py",
            "import tarfile\n\n\ndef unpack(path, dest):\n"
            "    with tarfile.open(path) as tar:\n"
            "        tar.extractall(dest)  # expect\n",
        ),
        bad(
            "internal/unzip/unzip.go",
            'package unzip\n\nimport (\n\t"archive/zip"\n\t"path/filepath"\n)\n\n'
            "func target(dest string, f *zip.File) string {\n"
            "\treturn filepath.Join(dest, f.Name)  // expect\n"
            "}\n",
        ),
        good(
            "app/unpack.py",
            "import tarfile\n\n\ndef unpack(path, dest):\n"
            "    with tarfile.open(path) as tar:\n"
            '        tar.extractall(dest, filter="data")\n',
        ),
        good(
            "app/unpack.py",
            "import zipfile\n\n\ndef unpack(path, dest):\n"
            "    with zipfile.ZipFile(path) as zf:\n"
            "        zf.extractall(dest)\n",
            note="zipfile strips .. and absolute names itself.",
        ),
    ],
    "security/xss-sink": [
        bad(
            "src/render.js",
            "export function show(el, comment) {\n"
            "  el.innerHTML = `<p>${comment.body}</p>`;  // expect\n"
            "}\n",
        ),
        bad(
            "app/views.py",
            "from django.utils.safestring import mark_safe\n\n\n"
            "def bio(user):\n    return mark_safe(user.bio)  # expect\n",
        ),
        good(
            "src/render.js",
            "export function show(el, comment) {\n"
            "  el.textContent = comment.body;\n"
            '  el.innerHTML = "";\n'
            "}\n",
        ),
        good(
            "src/render.js",
            "export function show(el, html) {\n  el.innerHTML = DOMPurify.sanitize(html);\n}\n",
        ),
        bad(
            "src/search.js",
            "app.get('/search', (req, res) => {\n"
            "  res.send(`<h1>Results for ${req.query.q}</h1>`);  // expect\n"
            "});\n",
            note="A response body built as markup around a request value.",
        ),
        bad(
            "src/Comment.jsx",
            "export function Comment({ body }) {\n"
            "  const markup = { __html: body };\n"
            "  return <div dangerouslySetInnerHTML={markup} />;  // expect\n"
            "}\n",
        ),
        good(
            "src/search.js",
            "app.get('/search', (req, res) => {\n"
            "  res.render('results', { q: req.query.q });\n"
            "});\n",
            note="The template engine escapes the value.",
        ),
    ],
    "security/autoescape-disabled": [
        bad(
            "app/templates.py",
            "from jinja2 import Environment, FileSystemLoader\n\n"
            'env = Environment(loader=FileSystemLoader("templates"), autoescape=False)  # expect\n',
        ),
        bad(
            "src/views.js",
            'nunjucks.configure("views", { autoescape: false, express: app });  // expect\n',
        ),
        good(
            "app/templates.py",
            "from jinja2 import Environment, FileSystemLoader, select_autoescape\n\n"
            'env = Environment(loader=FileSystemLoader("templates"), '
            "autoescape=select_autoescape())\n",
        ),
        good(
            "app/codegen.py",
            "from jinja2 import Environment, PackageLoader\n\n"
            'env = Environment(loader=PackageLoader("codegen"), keep_trailing_newline=True)\n',
            note="A code generator: no HTML templates in the module.",
        ),
    ],
    "security/csrf-disabled": [
        bad(
            "app/views.py",
            "from django.views.decorators.csrf import csrf_exempt\n\n\n"
            "@csrf_exempt  # expect\n"
            "def webhook(request):\n    return handle(request)\n",
        ),
        bad(
            "src/main/java/com/acme/SecurityConfig.java",
            "class SecurityConfig {\n"
            "  SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
            "    return http.csrf(AbstractHttpConfigurer::disable).build();  // expect\n"
            "  }\n"
            "}\n",
        ),
        good(
            "app/views.py",
            "from django.views.decorators.csrf import csrf_protect\n\n\n"
            "@csrf_protect\n"
            "def update(request):\n    return handle(request)\n",
        ),
        good(
            "src/main/java/com/acme/SecurityConfig.java",
            "class SecurityConfig {\n"
            "  SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
            "    return http.csrf(Customizer.withDefaults()).build();\n"
            "  }\n"
            "}\n",
        ),
    ],
    "security/insecure-cookie": [
        bad("app/settings.py", "SESSION_COOKIE_SECURE = False  # expect\n"),
        bad(
            "src/session.js",
            "app.use(session({ secret: config.secret, cookie: { secure: false } }));  // expect\n",
        ),
        bad(
            "src/login.js",
            "res.cookie('sid', id, { 'httpOnly': false });  // expect\n",
            note="Quoted option keys count too.",
        ),
        good("app/settings.py", "SESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\n"),
        good(
            "src/mail.js",
            "const transport = nodemailer.createTransport({ host, port: 587, secure: false });\n",
            note="SMTP STARTTLS options, not a cookie.",
        ),
    ],
    "security/permissive-cors": [
        bad(
            "src/server.js",
            "app.use(cors({ origin: true, credentials: true }));  // expect\n",
            note="origin: true reflects any Origin.",
        ),
        bad(
            "app/main.py",
            "app.add_middleware(\n"
            "    CORSMiddleware,\n"
            '    allow_origins=["*"],  # expect\n'
            "    allow_credentials=True,\n"
            ")\n",
        ),
        good(
            "src/server.js",
            'app.use(cors({ origin: ["https://app.example.com"], credentials: true }));\n',
        ),
        good(
            "app/main.py",
            'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"])\n',
            note="A public read-only API without credentials.",
        ),
    ],
    "security/debug-enabled": [
        bad("app/settings.py", 'DEBUG = True  # expect\nALLOWED_HOSTS = ["*"]\n'),
        bad(
            "app/server.py",
            'if __name__ == "__main__":\n    app.run(host="0.0.0.0", debug=True)  # expect\n',
        ),
        good("app/settings.py", 'DEBUG = os.environ.get("DJANGO_DEBUG") == "1"\n'),
        good("app/settings/dev.py", "DEBUG = True\n", note="Development settings."),
    ],
    "security/weak-hash": [
        bad(
            "app/accounts.py",
            "import hashlib\n\n\ndef store(user, password):\n"
            "    user.pw = hashlib.md5(password.encode()).hexdigest()  # expect\n",
        ),
        bad(
            "src/tokens.js",
            "function resetToken(user) {\n"
            "  return crypto.createHash('sha1').update(user.id + Date.now()).digest('hex'); "
            " // expect\n"
            "}\n",
        ),
        good(
            "app/cache.py",
            "import hashlib\n\n\ndef cache_key(url):\n"
            "    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()\n",
        ),
        good(
            "app/assets.py",
            "import hashlib\n\n\ndef etag(data):\n    return hashlib.sha1(data).hexdigest()\n",
            note="A checksum, not a secret.",
        ),
    ],
    "security/insecure-random": [
        bad(
            "app/tokens.py",
            "import random\nimport string\n\n\ndef make_token():\n"
            '    return "".join(random.choice(string.ascii_letters) for _ in range(32))  # '
            "expect\n",
        ),
        bad(
            "src/session.js",
            "const sessionId = Math.random().toString(36).slice(2);  // expect\n",
        ),
        good(
            "app/tokens.py",
            "import secrets\n\n\ndef make_token():\n    return secrets.token_urlsafe(32)\n",
        ),
        good(
            "src/retry.js",
            "const delay = base * 2 ** attempt + Math.random() * 100;\n",
            note="Jitter is not a secret.",
        ),
    ],
    "security/world-writable": [
        bad(
            "app/install.py",
            "import os\n\n\ndef publish(path):\n    os.chmod(path, 0o777)  # expect\n",
        ),
        bad(
            "scripts/setup.sh",
            "#!/bin/sh\nset -eu\nmkdir -p /srv/app/uploads\nchmod -R a+w /srv/app/uploads  "
            "# expect\n",
        ),
        bad(
            "internal/fsutil/fsutil.go",
            "package fsutil\n\nfunc Share(p string) error {\n\treturn os.Chmod(p, 0666)  // "
            "expect\n}\n",
        ),
        good(
            "app/install.py",
            "import os\n\n\ndef publish(path):\n    os.chmod(path, 0o755)\n    "
            "os.makedirs(path, 0o777, exist_ok=True)\n",
            note="makedirs modes are reduced by the umask.",
        ),
        good(
            "scripts/setup.sh",
            "#!/bin/sh\nset -eu\nmkdir -p /srv/shared/tmp\nchmod 1777 "
            "/srv/shared/tmp\nchmod g+w /srv/app\n",
            note="A sticky shared directory, and group write only.",
        ),
    ],
    "security/insecure-tempfile": [
        bad(
            "app/export.py",
            'import tempfile\n\n\ndef scratch():\n    return tempfile.mktemp(suffix=".csv") '
            " # expect\n",
        ),
        bad(
            "internal/export/export.go",
            "package export\n\nfunc Write(data []byte) error {\n"
            '\treturn os.WriteFile("/tmp/export.csv", data, 0o600)  // expect\n'
            "}\n",
        ),
        good(
            "app/export.py",
            "import tempfile\n\n\ndef scratch():\n"
            '    return tempfile.NamedTemporaryFile(suffix=".csv", delete=False)\n',
        ),
        good(
            "internal/export/export.go",
            "package export\n\nfunc Write(data []byte) error {\n"
            '\tf, err := os.CreateTemp("", "export-*.csv")\n'
            "\tif err != nil {\n\t\treturn err\n\t}\n"
            "\t_, err = f.Write(data)\n"
            "\treturn err\n"
            "}\n",
        ),
    ],
    "security/request-path-traversal": [
        bad(
            "app/files.py",
            "from flask import request, send_file\n\n\n"
            "def download():\n"
            '    name = request.args["file"]\n'
            "    return send_file(os.path.join(UPLOADS, name))  # expect\n",
        ),
        bad(
            "src/files.js",
            "app.get('/files', (req, res) => {\n"
            "  fs.createReadStream(path.join(ROOT, req.query.name)).pipe(res);  // expect\n"
            "});\n",
        ),
        bad(
            "src/files.ts",
            "import { readFile } from 'node:fs/promises';\n\n"
            "app.get('/files', async (req, res) => {\n"
            "  const { name } = req.query;\n"
            "  res.send(await readFile(`uploads/${name}`));  // expect\n"
            "});\n",
            note="A destructured request value reaching an fs function imported by name.",
        ),
        good(
            "app/files.py",
            "from flask import request, send_from_directory\n\n\n"
            "def download():\n"
            '    return send_from_directory(UPLOADS, request.args["file"])\n',
        ),
        good(
            "src/files.js",
            "app.get('/files', (req, res) => {\n"
            "  res.sendFile(path.basename(req.query.name), { root: ROOT });\n"
            "});\n",
        ),
    ],
}
