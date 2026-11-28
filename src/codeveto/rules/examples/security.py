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
        bad(
            "src/main/java/com/acme/RuleController.java",
            "import org.springframework.expression.ExpressionParser;\n"
            "import org.springframework.expression.spel.standard.SpelExpressionParser;\n\n"
            "class RuleController {\n"
            "  private final ExpressionParser parser = new SpelExpressionParser();\n\n"
            "  Object apply(HttpServletRequest request, Object order) {\n"
            '    return parser.parseExpression(request.getParameter("rule"))  // expect\n'
            "        .getValue(order);\n"
            "  }\n"
            "}\n",
            note="A SpEL expression from the request can call T(java.lang.Runtime).",
        ),
        bad(
            "src/main/kotlin/com/acme/Scripts.kt",
            "class Scripts(private val shell: GroovyShell) {\n"
            "    fun total(field: String): Any =\n"
            '        shell.evaluate("order." + field + " * 2")  // expect\n'
            "}\n",
            note="Groovy evaluates a script built by concatenation.",
        ),
        good(
            "src/main/java/com/acme/RuleController.java",
            "import org.springframework.expression.ExpressionParser;\n\n"
            "class RuleController {\n"
            "  Object name(ExpressionParser parser, Object order) {\n"
            '    return parser.parseExpression("#root.customer.name").getValue(order);\n'
            "  }\n"
            "}\n",
            note="A literal expression.",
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
        good(
            "app/config.py",
            "import yaml\n\ntry:\n    from yaml import CSafeLoader as Loader\n"
            "except ImportError:\n    from yaml import SafeLoader as Loader\n\n\n"
            "def load(text):\n    return yaml.load(text, Loader=Loader)\n",
            note="The loader name is resolved through its imports: both are safe.",
        ),
        bad(
            "app/model.py",
            "import torch\n\n\ndef restore(path):\n"
            '    return torch.load(path, map_location="cpu", weights_only=False)  # expect\n',
            note="An explicit opt-out of the safe loader (PyTorch 2.6+ default) is an error.",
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
        bad(
            "Dockerfile",
            "FROM debian:12\n"
            "RUN curl -k https://downloads.example.com/tool -o /usr/local/bin/tool  # expect\n",
            note="Dockerfile RUN commands are read like shell scripts.",
        ),
        bad(
            ".github/workflows/ci.yml",
            "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: wget --no-check-certificate https://example.com/x.tgz  # expect\n",
        ),
        good(
            ".github/workflows/ci.yml",
            "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: curl -fsSL https://example.com/x.tgz -o x.tgz\n",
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
        bad(
            "app/unpack.py",
            "import tarfile\n\n\ndef unpack(path, dest):\n"
            "    with tarfile.open(path) as tar:\n"
            '        tar.extractall(dest, filter="fully_trusted")  # expect\n',
            note="fully_trusted does not filter anything.",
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
        bad(
            "app/views.py",
            "from django.utils.decorators import method_decorator\n"
            "from django.views.decorators.csrf import csrf_exempt\n\n\n"
            '@method_decorator(csrf_exempt, name="dispatch")  # expect\n'
            "class Hook(View):\n    pass\n",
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
        bad(
            "app/main.py",
            "app.add_middleware(\n"
            "    CORSMiddleware,\n"
            '    allow_origin_regex=".*",  # expect\n'
            "    allow_credentials=True,\n"
            ")\n",
            note="A regex that accepts every origin is the same as *.",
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
        bad(
            "src/main/resources/application.properties",
            "server.port=8080\nmanagement.endpoints.web.exposure.include=*  # expect\n",
            note="Every actuator endpoint, env and heapdump included, is reachable over HTTP.",
        ),
        bad(
            "app/wsgi.py",
            "from werkzeug.debug import DebuggedApplication\n\n"
            "app.wsgi_app = DebuggedApplication(app.wsgi_app, evalex=True)  # expect\n",
        ),
        good(
            "src/main/resources/application.properties",
            "management.endpoints.web.exposure.include=health,info\n",
        ),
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
        bad(
            "app/accounts.py",
            "from hashlib import md5\n\n\ndef hash_password(pw):\n"
            "    return md5(pw.encode()).hexdigest()  # expect\n",
            note="Imported names are followed.",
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
        bad(
            "app/tokens.py",
            "import uuid\n\n\ndef session_token():\n    return uuid.uuid1().hex  # expect\n",
            note="uuid1 is built from the clock and the MAC address.",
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
        bad(
            "Dockerfile",
            "FROM python:3.12-slim\nCOPY . /app\nRUN chmod -R 777 /app  # expect\n",
        ),
        bad(
            "app/server.py",
            "import os\n\nos.umask(0)  # expect\n",
            note="A umask of 0 lets later files be created world-writable: a warning.",
        ),
    ],
    "security/model-remote-code": [
        bad(
            "app/model.py",
            "from transformers import AutoModelForCausalLM\n\n\ndef load(model_id):\n"
            "    return AutoModelForCausalLM.from_pretrained(model_id, trust_remote_code=True)"
            "  # expect\n",
            note="Whoever picks model_id picks the code that runs: an error.",
        ),
        bad(
            "app/embed.py",
            "from sentence_transformers import SentenceTransformer\n\n"
            'enc = SentenceTransformer("nomic-ai/nomic-embed-text-v1", trust_remote_code=True)'
            "  # expect\n",
            note="A fixed repository without a commit pin: a warning.",
        ),
        bad(
            "Dockerfile",
            "FROM vllm/vllm-openai:v0.6.3\n"
            'CMD ["--model", "org/model"]\n'
            "RUN vllm serve org/model --trust-remote-code --port 8000  # expect\n",
        ),
        good(
            "app/model.py",
            "from transformers import AutoModel\n\n"
            'model = AutoModel.from_pretrained("org/model", trust_remote_code=True, '
            'revision="3f1c2b7e9d0a4c5b6e8f7a9b0c1d2e3f4a5b6c7d")\n',
            note="Pinned to a reviewed commit.",
        ),
        good(
            "app/model.py",
            "from transformers import AutoModel\n\n\ndef load(model_id):\n"
            "    return AutoModel.from_pretrained(model_id)\n",
        ),
    ],
    "security/host-key-verification-disabled": [
        bad(
            "app/deploy.py",
            "import paramiko\n\n\ndef connect(host):\n"
            "    client = paramiko.SSHClient()\n"
            "    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # expect\n"
            "    client.connect(host)\n",
        ),
        bad(
            "internal/deploy/ssh.go",
            "package deploy\n\n"
            "var cfg = &ssh.ClientConfig{\n"
            '\tUser:            "deploy",\n'
            "\tHostKeyCallback: ssh.InsecureIgnoreHostKey(),  // expect\n"
            "}\n",
        ),
        bad(
            "scripts/deploy.sh",
            "#!/bin/sh\nset -eu\n"
            'rsync -e "ssh -o StrictHostKeyChecking=no" dist/ deploy@prod.example.com:/srv/  '
            "# expect\n",
            note="Common in deploy scripts: a warning asking for a pinned known_hosts.",
        ),
        good(
            "app/deploy.py",
            "import paramiko\n\n\ndef connect(host):\n"
            "    client = paramiko.SSHClient()\n"
            "    client.load_system_host_keys()\n"
            "    client.set_missing_host_key_policy(paramiko.RejectPolicy())\n"
            "    client.connect(host)\n",
        ),
        good(
            "scripts/deploy.sh",
            "#!/bin/sh\nset -eu\n"
            "ssh -o StrictHostKeyChecking=accept-new deploy@prod.example.com uptime\n",
            note="accept-new trusts on first use and still rejects changed keys.",
        ),
    ],
    "security/open-database-rules": [
        bad(
            "firestore.rules",
            "rules_version = '2';\n"
            "service cloud.firestore {\n"
            "  match /databases/{database}/documents {\n"
            "    match /{document=**} {\n"
            "      allow read, write: if true;  // expect\n"
            "    }\n"
            "  }\n"
            "}\n",
        ),
        bad(
            "database.rules.json",
            '{\n  "rules": {\n    ".read": true,  // expect\n    ".write": true  // expect\n'
            "  }\n}\n",
            note='".write": true is an error, ".read": true a warning.',
        ),
        good(
            "firestore.rules",
            "rules_version = '2';\n"
            "service cloud.firestore {\n"
            "  match /databases/{database}/documents {\n"
            "    match /users/{userId} {\n"
            "      allow read, write: if request.auth != null && request.auth.uid == userId;\n"
            "    }\n"
            "  }\n"
            "}\n",
        ),
        good(
            "database.rules.json",
            '{\n  "rules": {\n    "users": {\n      "$uid": {\n'
            '        ".write": "auth != null && auth.uid === $uid"\n'
            "      }\n    }\n  }\n}\n",
        ),
    ],
    "security/llm-code-execution": [
        bad(
            "app/agent.py",
            "from langchain_experimental.agents import create_pandas_dataframe_agent\n\n\n"
            "def build(llm, df):\n"
            "    return create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)"
            "  # expect\n",
        ),
        bad(
            "app/tools.py",
            "from langchain_experimental.tools import PythonREPLTool\n\n"
            "tools = [PythonREPLTool(), search]  # expect\n",
        ),
        good(
            "app/coder.py",
            "from autogen_ext.code_executors.docker import DockerCommandLineCodeExecutor\n\n"
            'executor = DockerCommandLineCodeExecutor(image="python:3.12-slim", timeout=60)\n',
        ),
        good(
            "app/sql.py",
            "from langchain_community.agent_toolkits import create_sql_agent\n\n\n"
            "def build(llm, db):\n"
            '    return create_sql_agent(llm, db=db, agent_type="tool-calling")\n',
        ),
    ],
    "security/weak-cipher": [
        bad(
            "app/crypto.py",
            "from Crypto.Cipher import AES\n\n\ndef seal(key, data):\n"
            "    return AES.new(key, AES.MODE_ECB).encrypt(data)  # expect\n",
        ),
        bad(
            "src/main/java/com/acme/Crypto.java",
            "class Crypto {\n"
            '  Cipher cipher() throws Exception { return Cipher.getInstance("AES"); }  // expect\n'
            "}\n",
            note="Bare AES means AES/ECB/PKCS5Padding.",
        ),
        good(
            "app/crypto.py",
            "from Crypto.Cipher import AES\n\n\ndef seal(key, nonce, data):\n"
            "    return AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)\n",
        ),
        good(
            "src/main/java/com/acme/Crypto.java",
            "class Crypto {\n"
            "  Cipher cipher() throws Exception {\n"
            '    return Cipher.getInstance("AES/GCM/NoPadding");\n'
            "  }\n"
            "}\n",
        ),
    ],
    "security/insecure-tls-version": [
        bad(
            "app/tls.py",
            "import ssl\n\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect\n",
        ),
        bad(
            "internal/client/tls.go",
            "package client\n\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS10}  // expect\n",
        ),
        good("app/tls.py", "import ssl\n\nctx = ssl.create_default_context()\n"),
        good(
            "internal/client/tls.go",
            "package client\n\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS12}\n",
        ),
    ],
    "security/fast-password-hash": [
        bad(
            "app/accounts.py",
            "import hashlib\n\n\ndef set_password(user, password):\n"
            "    user.password_hash = hashlib.sha256(password.encode()).hexdigest()  # expect\n",
        ),
        bad(
            "src/accounts.js",
            "function hashPassword(password) {\n"
            '  return crypto.createHash("sha256").update(password).digest("hex");  // expect\n'
            "}\n",
        ),
        good(
            "app/accounts.py",
            "import bcrypt\n\n\ndef set_password(user, password):\n"
            "    user.password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n",
        ),
        good(
            "app/reset.py",
            "import hashlib\n\n\ndef store_reset(user, token):\n"
            "    user.password_reset_token_hash = hashlib.sha256(token.encode()).hexdigest()\n",
            note="A random reset token, not a password.",
        ),
    ],
    "security/electron-insecure-webpreferences": [
        bad(
            "src/main.js",
            'const { BrowserWindow } = require("electron");\n\n'
            "const win = new BrowserWindow({\n"
            "  webPreferences: { nodeIntegration: true, contextIsolation: false },  // expect\n"
            "});\n",
            note="Any script in the page can run programs: an error.",
        ),
        bad(
            "src/main.ts",
            'import { BrowserWindow } from "electron";\n\n'
            "const win = new BrowserWindow({ webPreferences: { webSecurity: false } });"
            "  // expect\n",
            note="One weakened preference on its own: a warning.",
        ),
        good(
            "src/main.js",
            'const { BrowserWindow } = require("electron");\nconst path = require("node:path");\n\n'
            "const win = new BrowserWindow({\n"
            '  webPreferences: { preload: path.join(__dirname, "preload.js"), '
            "contextIsolation: true, sandbox: true },\n"
            "});\n",
        ),
        good(
            "src/main.js",
            'const { BrowserWindow } = require("electron");\n\n'
            "const win = new BrowserWindow({ webPreferences: { nodeIntegration: false } });\n",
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
    "security/ssrf": [
        bad(
            "app/preview.py",
            "import requests\nfrom flask import request\n\n\n"
            "def preview():\n"
            '    resp = requests.get(request.args["url"], timeout=5)  # expect\n'
            "    return resp.text[:200]\n",
        ),
        bad(
            "src/proxy.js",
            "app.get('/proxy', async (req, res) => {\n"
            "  const target = req.query.target;\n"
            "  const upstream = await fetch(target);  // expect\n"
            "  res.send(await upstream.text());\n"
            "});\n",
            note="The request value reaches fetch through a variable.",
        ),
        bad(
            "internal/hooks/ping.go",
            'package hooks\n\nimport "net/http"\n\n'
            "func Ping(w http.ResponseWriter, r *http.Request) {\n"
            '\tresp, err := http.Get(r.URL.Query().Get("callback"))  // expect\n'
            "\tif err == nil {\n\t\tresp.Body.Close()\n\t}\n}\n",
        ),
        good(
            "app/users.py",
            "import requests\nfrom flask import request\n\n\n"
            "def profile():\n"
            "    user = request.args['user']\n"
            '    return requests.get(f"https://api.github.com/users/{user}", timeout=5).json()\n',
            note="The literal start fixes scheme and host; the value only picks a path.",
        ),
        good(
            "src/items.js",
            "app.get('/items/:id', async (req, res) => {\n"
            "  res.json(await (await fetch(`${API_BASE}/items/${req.params.id}`)).json());\n"
            "});\n",
            note="A constant base URL followed by a path.",
        ),
        good(
            "app/fetch.py",
            "import requests\nfrom flask import abort, request\n"
            "from urllib.parse import urlparse\n\n\n"
            "def fetch():\n"
            '    url = request.args["url"]\n'
            "    if urlparse(url).hostname not in ALLOWED_HOSTS:\n"
            "        abort(400)\n"
            "    return requests.get(url, timeout=5).text\n",
            note="An allowlist check on the name earlier in the function.",
        ),
    ],
    "security/open-redirect": [
        bad(
            "app/auth.py",
            "from flask import redirect, request\n\n\n"
            "def after_login():\n"
            '    return redirect(request.args.get("next"))  # expect\n',
        ),
        bad(
            "src/auth.js",
            "app.get('/logout', (req, res) => {\n"
            "  req.session.destroy();\n"
            "  res.redirect(302, req.query.returnTo);  // expect\n"
            "});\n",
            note="The last argument that is not a status code is the target.",
        ),
        bad(
            "src/main/java/com/acme/LoginController.java",
            "class LoginController {\n"
            "  String done(HttpServletRequest request) {\n"
            '    String next = request.getParameter("next");\n'
            '    return "redirect:" + next;  // expect\n'
            "  }\n"
            "}\n",
            note="A Spring view name that redirects.",
        ),
        good(
            "app/auth.py",
            "from django.utils.http import url_has_allowed_host_and_scheme\n\n\n"
            "def after_login(request):\n"
            '    nxt = request.GET.get("next", "/")\n'
            "    if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):\n"
            '        nxt = "/"\n'
            "    return HttpResponseRedirect(nxt)\n",
        ),
        good(
            "src/auth.js",
            "app.get('/users/:id', (req, res) => {\n"
            "  res.redirect(`/profiles/${req.params.id}`);\n"
            "});\n",
            note="A relative path cannot leave the site.",
        ),
    ],
    "security/nosql-injection": [
        bad(
            "src/login.js",
            "app.post('/login', async (req, res) => {\n"
            "  const user = await User.findOne({ pin: req.body.pin });  // expect\n"
            "  res.json({ ok: Boolean(user) });\n"
            "});\n",
            note='A JSON body can send {"$ne": null} as the PIN (warning).',
        ),
        bad(
            "app/reports.py",
            "def older_than(db, age):\n"
            '    return db.users.find({"$where": f"this.age > {age}"})  # expect\n',
            note="$where runs JavaScript built from data on the server (error).",
        ),
        bad(
            "app/search.py",
            "from flask import request\n\n\n"
            "def search(db):\n"
            "    return list(db.items.find(request.get_json()))  # expect\n",
            note="The whole JSON body is the filter (warning).",
        ),
        good(
            "src/login.js",
            "app.post('/login', async (req, res) => {\n"
            "  const user = await User.findOne({ email: String(req.body.email) });\n"
            "  res.json({ ok: Boolean(user) });\n"
            "});\n",
        ),
        good(
            "app/reports.py",
            'def older_than(db, age):\n    return db.users.find({"age": {"$gt": int(age)}})\n',
        ),
    ],
    "security/mass-assignment": [
        bad(
            "src/users.js",
            "app.put('/users/:id', async (req, res) => {\n"
            "  const id = Number(req.params.id);\n"
            "  await prisma.user.update({ where: { id }, data: req.body });  // expect\n"
            "  res.sendStatus(204);\n"
            "});\n",
        ),
        bad(
            "app/users.py",
            "from flask import request\n\n\n"
            "def create_user():\n"
            "    user = User(**request.get_json())  # expect\n"
            "    db.session.add(user)\n",
        ),
        bad(
            "src/users.ts",
            "app.post('/users', async (req, res) => {\n"
            "  const { id, ...fields } = req.body;\n"
            "  await repo.update(id, fields);  // expect\n"
            "});\n",
            note="A rest element still holds every other field the client sent.",
        ),
        good(
            "src/users.js",
            "app.put('/users/:id', async (req, res) => {\n"
            "  const { name, bio } = req.body;\n"
            "  const id = Number(req.params.id);\n"
            "  await prisma.user.update({ where: { id }, data: { name, bio } });\n"
            "});\n",
            note="Only named fields are written.",
        ),
        good(
            "app/users.py",
            "from flask import request\n\n\n"
            "def update_user(user):\n"
            "    data = UserUpdate.model_validate(request.get_json())\n"
            "    user.name = data.name\n",
        ),
    ],
    "security/template-injection": [
        bad(
            "app/greet.py",
            "from flask import render_template_string\n\n\n"
            "def greet(name):\n"
            '    return render_template_string(f"<h1>Hello {name}</h1>")  # expect\n',
            note="The value becomes template code: {{ config }} or worse (error).",
        ),
        bad(
            "src/render.js",
            "app.post('/render', (req, res) => {\n"
            "  res.send(ejs.render(req.body.template, { user: req.user }));  // expect\n"
            "});\n",
            note="A template taken from the request (error).",
        ),
        bad(
            "app/mail.py",
            "from jinja2 import Environment\n\nenv = Environment()\n\n\n"
            "def render(source, context):\n"
            "    return env.from_string(source).render(context)  # expect\n",
            note="A template from a parameter: a warning, it may be admin-edited.",
        ),
        good(
            "app/greet.py",
            "from flask import render_template_string\n\n\n"
            "def greet(name):\n"
            '    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)\n',
            note="The value is a template variable, not template code.",
        ),
        good(
            "src/render.js",
            "app.post('/render', (req, res) => {\n"
            "  res.send(ejs.render(PAGE_TEMPLATE, { user: req.body.name }));\n"
            "});\n",
        ),
        good(
            "app/mail.py",
            "from jinja2.sandbox import SandboxedEnvironment\n\nenv = SandboxedEnvironment()\n\n\n"
            "def render(source, context):\n"
            "    return env.from_string(source).render(context)\n",
            note="A sandboxed environment is meant for user-editable templates.",
        ),
    ],
}
