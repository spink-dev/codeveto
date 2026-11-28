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
            "src/main/java/com/acme/web/CorsConfig.java",
            "class CorsConfig implements WebMvcConfigurer {\n"
            "  public void addCorsMappings(CorsRegistry registry) {\n"
            '    registry.addMapping("/**").allowedOrigins("*").allowCredentials(true);  // expect\n'
            "  }\n"
            "}\n",
            note="Spring: any origin and credentials in one chain.",
        ),
        good(
            "src/main/java/com/acme/web/CorsConfig.java",
            "class CorsConfig implements WebMvcConfigurer {\n"
            "  public void addCorsMappings(CorsRegistry registry) {\n"
            '    registry.addMapping("/**").allowedOrigins("*").allowCredentials(false);\n'
            "  }\n"
            "}\n",
        ),
        bad(
            "src/main/kotlin/com/acme/web/CorsConfig.kt",
            "fun corsSource(): CorsConfigurationSource {\n"
            "    val config = CorsConfiguration()\n"
            '    config.addAllowedOrigin("*")  // expect\n'
            "    config.setAllowCredentials(true)\n"
            '    return UrlBasedCorsConfigurationSource().apply { registerCorsConfiguration("/**", config) }\n'
            "}\n",
            note="CorsConfiguration is built statement by statement; the file enables credentials.",
        ),
        good(
            "src/main/kotlin/com/acme/web/CorsConfig.kt",
            "fun corsSource(): CorsConfigurationSource {\n"
            "    val config = CorsConfiguration()\n"
            '    config.addAllowedOrigin("https://shop.example.com")\n'
            "    config.setAllowCredentials(true)\n"
            '    return UrlBasedCorsConfigurationSource().apply { registerCorsConfiguration("/**", config) }\n'
            "}\n",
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


# --- Languages added in 0.2.0 (SPEC 14) ----------------------------------------------------------
#
# At least one bad and one good example per language each rule gained,
# grouped by rule and merged into EXAMPLES at the end of the module.

_SQL_NEW = [
    bad(
        "src/Shop/Orders.cs",
        "class Orders {\n"
        "  SqlDataReader Find(SqlConnection c, string name) {\n"
        "    var cmd = new SqlCommand($\"SELECT * FROM orders WHERE name = '{name}'\", c);  "
        "// expect\n"
        "    return cmd.ExecuteReader();\n"
        "  }\n"
        "}\n",
        note="C#: an interpolated string handed to SqlCommand.",
    ),
    good(
        "src/Shop/Orders.cs",
        "class Orders {\n"
        "  SqlDataReader Find(SqlConnection c, string name) {\n"
        '    var cmd = new SqlCommand("SELECT * FROM orders WHERE name = @name", c);\n'
        '    cmd.Parameters.AddWithValue("@name", name);\n'
        "    return cmd.ExecuteReader();\n"
        "  }\n"
        "}\n",
        note="C#: a command parameter.",
    ),
    bad(
        "app/models/Orders.scala",
        "object Orders {\n"
        "  def byName(name: String) = SQL(s\"SELECT * FROM orders WHERE name = '$name'\")  "
        "// expect\n"
        "}\n",
        note="Scala: an s-interpolated string handed to Anorm SQL().",
    ),
    good(
        "app/models/Orders.scala",
        "object Orders {\n"
        '  def byName(name: String) = sql"SELECT * FROM orders WHERE name = $name".as[Order]\n'
        "}\n",
        note="Scala: Slick's sql interpolator binds its values.",
    ),
    bad(
        "src/main/groovy/Orders.groovy",
        "def byName(sql, name) {\n"
        '    sql.rows("SELECT * FROM orders WHERE name = \'" + name + "\'")  // expect\n'
        "}\n",
        note="Groovy: concatenation turns the GString into a plain String.",
    ),
    good(
        "src/main/groovy/Orders.groovy",
        'def byName(sql, name) {\n    sql.rows("SELECT * FROM orders WHERE name = ${name}")\n}\n',
        note="Groovy: groovy.sql binds a GString's values as parameters.",
    ),
    bad(
        "Sources/Store/Orders.swift",
        "func delete(db: Database, name: String) throws {\n"
        "    try db.execute(sql: \"DELETE FROM orders WHERE name = '\\(name)'\")  // expect\n"
        "}\n",
    ),
    good(
        "Sources/Store/Orders.swift",
        "func delete(db: Database, name: String) throws {\n"
        '    try db.execute(literal: "DELETE FROM orders WHERE name = \\(name)")\n'
        "}\n",
        note="Swift: GRDB's literal: argument binds interpolated values.",
    ),
    bad(
        "lib/orders.dart",
        "Future<List<Map>> byName(Database db, String name) {\n"
        "  return db.rawQuery(\"SELECT * FROM orders WHERE name = '$name'\");  // expect\n"
        "}\n",
    ),
    good(
        "lib/orders.dart",
        "Future<List<Map>> byName(Database db, String name) {\n"
        "  return db.rawQuery('SELECT * FROM orders WHERE name = ?', [name]);\n"
        "}\n",
    ),
    bad(
        "src/OrderRepository.php",
        "<?php\n"
        "function find($db, $name) {\n"
        "    return $db->query(\"SELECT * FROM orders WHERE name = '$name'\");  // expect\n"
        "}\n",
        note="PHP: a variable interpolated into a double-quoted string.",
    ),
    bad(
        "src/OrderRepository.php",
        "<?php\n"
        "function find($conn, $id) {\n"
        '    return mysqli_query($conn, "SELECT * FROM orders WHERE id = " . $id);  // expect\n'
        "}\n",
        note="PHP: concatenation with the dot operator.",
    ),
    bad(
        "src/OrderRepository.php",
        "<?php\n"
        "function purge($db, $id) {\n"
        '    $db->exec("DELETE FROM orders WHERE id = " . $id);  // expect\n'
        "}\n",
        note="PHP: a method sink (->query, ->exec, ->prepare) reads every argument.",
    ),
    good(
        "src/OrderRepository.php",
        "<?php\n"
        "function byIds($wpdb, $ids) {\n"
        "    $rows = $wpdb->get_results(\n"
        '        $wpdb->prepare("SELECT * FROM orders WHERE id IN (" . '
        "implode(',', array_fill(0, count($ids), '%d')) . \")\", $ids)\n"
        "    );\n"
        '    $wpdb->query("DELETE FROM carts WHERE id IN (" . '
        "implode(',', array_map('intval', $ids)) . \")\");\n"
        "    return $rows;\n"
        "}\n",
        note="PHP: placeholder and intval lists are safe; the outer call of a nested "
        "prepare() is not reported again.",
    ),
    good(
        "src/OrderRepository.php",
        "<?php\n"
        "function find($wpdb, $id) {\n"
        '    $sql = $wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE ID = %d", $id);\n'
        '    $one = $wpdb->get_row("SELECT * FROM orders WHERE id = " . (int) $id);\n'
        "    return $wpdb->get_results($sql);\n"
        "}\n",
        note="PHP: prepare() placeholders, a cast and a wpdb table name are safe values.",
    ),
    bad(
        "app/models/order.rb",
        "class Order < ApplicationRecord\n"
        "  def self.named(name)\n"
        "    where(\"name = '#{name}'\")  # expect\n"
        "  end\n"
        "end\n",
        note="Ruby: where() takes a SQL fragment, so no full statement is needed.",
    ),
    good(
        "app/models/order.rb",
        "class Order < ApplicationRecord\n"
        "  def self.named(name)\n"
        '    where("name = ?", name)\n'
        "  end\n\n"
        "  def self.purge(id)\n"
        '    connection.execute("DELETE FROM orders WHERE id = #{connection.quote(id)}")\n'
        "  end\n"
        "end\n",
        note="Ruby: placeholders, and values passed through quote().",
    ),
    bad(
        "lib/Shop/Orders.pm",
        "sub purge {\n"
        "    my ($dbh, $name) = @_;\n"
        "    $dbh->do(\"DELETE FROM orders WHERE name = '$name'\");  # expect\n"
        "}\n",
        note="Perl: double-quoted strings interpolate variables.",
    ),
    bad(
        "lib/Shop/Orders.pm",
        "sub purge {\n"
        "    my ($dbh, $id) = @_;\n"
        '    $dbh->do("DELETE FROM orders WHERE id = " . $id);  # expect\n'
        "}\n",
        note="Perl: concatenation with the dot operator.",
    ),
    good(
        "lib/Shop/Orders.pm",
        "sub purge {\n"
        "    my ($dbh, $name) = @_;\n"
        '    $dbh->do("DELETE FROM orders WHERE name = ?", undef, $name);\n'
        "}\n",
    ),
    bad(
        "src/orders.lua",
        "local function purge(db, name)\n"
        '  db:exec("DELETE FROM orders WHERE name = \'" .. name .. "\'")  -- expect\n'
        "end\n",
        note="Lua: concatenation with the .. operator.",
    ),
    good(
        "src/orders.lua",
        "local function purge(db, name)\n"
        '  db:exec("DELETE FROM orders WHERE name = " .. ngx.quote_sql_str(name))\n'
        "end\n",
    ),
    bad(
        "R/orders.R",
        "by_name <- function(con, name) {\n"
        '  dbGetQuery(con, paste0("SELECT * FROM orders WHERE name = \'", name, "\'"))  '
        "# expect\n"
        "}\n",
        note="R: paste0() joins the value into the SQL text.",
    ),
    good(
        "R/orders.R",
        "by_name <- function(con, name) {\n"
        '  dbGetQuery(con, "SELECT * FROM orders WHERE name = ?", params = list(name))\n'
        "}\n",
    ),
    bad(
        "lib/shop/orders.ex",
        "defmodule Shop.Orders do\n"
        "  def by_name(name) do\n"
        "    Repo.query!(\"SELECT * FROM orders WHERE name = '#{name}'\")  # expect\n"
        "  end\n"
        "end\n",
    ),
    good(
        "lib/shop/orders.ex",
        "defmodule Shop.Orders do\n"
        "  def by_name(name) do\n"
        '    Repo.query!("SELECT * FROM orders WHERE name = $1", [name])\n'
        "  end\n"
        "end\n",
    ),
    bad(
        "scripts/Get-Order.ps1",
        "function Get-Order($Name) {\n"
        '    Invoke-Sqlcmd -ServerInstance $Server -Query "SELECT * FROM orders WHERE name = '
        "'$Name'\"  # expect\n"
        "}\n",
        note="PowerShell: a variable expanded into the -Query string.",
    ),
    good(
        "scripts/Get-Order.ps1",
        "function Get-Order($Name) {\n"
        "    Invoke-Sqlcmd -ServerInstance $Server -Query 'SELECT * FROM orders WHERE name = "
        '$(Name)\' -Variable "Name=$Name"\n'
        "}\n",
        note="PowerShell: a single-quoted query with an sqlcmd variable is not expanded.",
    ),
]

_SHELL_NEW = [
    bad(
        "src/Thumbnailer.php",
        "<?php\n"
        "function thumb($file) {\n"
        '    exec("convert " . $file . " thumb.png");  // expect\n'
        "}\n",
    ),
    bad(
        "src/Thumbnailer.php",
        "<?php\nfunction listing($dir) {\n    return `ls $dir`;  // expect\n}\n",
        note="PHP: backticks run a shell.",
    ),
    good(
        "src/Thumbnailer.php",
        "<?php\n"
        "function thumb($pdo, $file) {\n"
        '    exec("convert " . escapeshellarg($file) . " thumb.png");\n'
        '    $pdo->exec("VACUUM");\n'
        "}\n",
        note="PHP: escapeshellarg, and PDO::exec is not a shell.",
    ),
    bad(
        "lib/tasks/backup.rb",
        'def backup(dir)\n  system("tar czf backup.tgz #{dir}")  # expect\nend\n',
        note="Ruby: one command string goes to the shell.",
    ),
    bad(
        "lib/tasks/backup.rb",
        "def size(dir)\n  `du -sh #{dir}`  # expect\nend\n",
    ),
    good(
        "lib/tasks/backup.rb",
        "def backup(dir)\n"
        '  system("tar", "czf", "backup.tgz", dir)\n'
        "  `du -sh #{Shellwords.escape(dir)}`\n"
        "end\n",
        note="Ruby: an argument vector runs without a shell; Shellwords quotes.",
    ),
    good(
        "tools/announce.rb",
        "def commit_for(cve, ref)\n"
        "  IO.popen(%W[git log --format=%H --grep=#{cve}], &:read)\n"
        "  args = %W[git show #{ref}]\n"
        "  system(args)\n"
        "end\n",
        note="Ruby: a %W word array is an argument vector, also through a variable.",
    ),
    bad(
        "script/backup.pl",
        'my $dir = shift;\nsystem("tar czf backup.tgz $dir");  # expect\n',
    ),
    good(
        "script/backup.pl",
        'my $dir = shift;\nsystem("tar", "czf", "backup.tgz", $dir);\n',
    ),
    bad(
        "src/backup.lua",
        'local function backup(dir)\n  os.execute("tar czf backup.tgz " .. dir)  -- expect\nend\n',
    ),
    good(
        "src/backup.lua",
        'local function backup()\n  os.execute("tar czf backup.tgz data")\nend\n',
    ),
    bad(
        "R/backup.R",
        'backup <- function(dir) {\n  system(paste("tar czf backup.tgz", dir))  # expect\n}\n',
    ),
    good(
        "R/backup.R",
        'backup <- function(dir) {\n  system(paste("tar czf backup.tgz", shQuote(dir)))\n}\n',
    ),
    bad(
        "lib/shop/backup.ex",
        "defmodule Shop.Backup do\n"
        "  def run(dir) do\n"
        '    System.cmd("sh", ["-c", "tar czf backup.tgz " <> dir])  # expect\n'
        "  end\n"
        "end\n",
    ),
    good(
        "lib/shop/backup.ex",
        "defmodule Shop.Backup do\n"
        "  def run(dir) do\n"
        '    System.cmd("tar", ["czf", "backup.tgz", dir])\n'
        "  end\n"
        "end\n",
    ),
    bad(
        "lib/backup.dart",
        "Future<ProcessResult> backup(String dir) {\n"
        "  return Process.run('sh', ['-c', 'tar czf backup.tgz $dir']);  // expect\n"
        "}\n",
    ),
    good(
        "lib/backup.dart",
        "Future<ProcessResult> backup(String dir) {\n"
        "  return Process.run('tar', ['czf', 'backup.tgz', dir]);\n"
        "}\n",
    ),
    bad(
        "src/Tools/Backup.cs",
        "class Backup {\n"
        "  void Run(string dir) {\n"
        '    Process.Start("cmd.exe", "/c tar czf backup.tgz " + dir);  // expect\n'
        "  }\n"
        "}\n",
    ),
    good(
        "src/Tools/Backup.cs",
        "class Backup {\n"
        "  void Run(string dir) {\n"
        '    Process.Start("tar.exe", "czf backup.tgz " + dir);\n'
        "  }\n"
        "}\n",
        note="C#: no shell parses the arguments.",
    ),
    bad(
        "app/tools/Backup.scala",
        "object Backup {\n"
        '  def run(dir: String): Int = Seq("sh", "-c", s"tar czf backup.tgz $dir").run().exitValue()'
        "  // expect\n"
        "}\n",
    ),
    good(
        "app/tools/Backup.scala",
        "object Backup {\n"
        '  def run(dir: String): Int = Seq("tar", "czf", "backup.tgz", dir).run().exitValue()\n'
        "}\n",
    ),
    bad(
        "src/main/groovy/Backup.groovy",
        "def backup(dir) {\n"
        '    ["sh", "-c", "tar czf backup.tgz ${dir}"].execute()  // expect\n'
        "}\n",
    ),
    good(
        "src/main/groovy/Backup.groovy",
        'def backup(dir) {\n    ["tar", "czf", "backup.tgz", dir].execute()\n}\n',
    ),
    bad(
        "src/backup.c",
        "int backup(const char *cmd) {\n    return system(cmd);  // expect\n}\n",
        note="C: a command line from a variable.",
    ),
    good(
        "src/backup.c",
        "int system(const char *command);\n"
        "int backup(void) {\n"
        '    return system("tar czf backup.tgz data");\n'
        "}\n",
        note="C: a declaration and a literal command.",
    ),
    bad(
        "src/backup.cpp",
        "int backup(const std::string &dir) {\n"
        '    return std::system(("tar czf backup.tgz " + dir).c_str());  // expect\n'
        "}\n",
    ),
    good(
        "src/backup.cpp",
        'int backup() {\n    return std::system("tar czf backup.tgz data");\n}\n',
    ),
    bad(
        "src/backup.cpp",
        "int backup(const std::string &dir) {\n"
        '    std::string cmd = "tar czf backup.tgz " + dir;\n'
        "    return std::system(cmd.c_str());  // expect\n"
        "}\n",
        note="C++: a typed declaration is followed to the value it holds.",
    ),
    good(
        "src/backup.c",
        "int backup(void) {\n"
        '    const char *cmd = "tar czf backup.tgz data";\n'
        "    return system(cmd);\n"
        "}\n",
        note="C: a typed declaration bound only to a literal.",
    ),
    bad(
        "Sources/Backup.m",
        "int Backup(const char *cmd) {\n    return system(cmd);  // expect\n}\n",
    ),
    good(
        "Sources/Backup.m",
        'int Backup(void) {\n    return system("/usr/bin/true");\n}\n',
    ),
    bad(
        "scripts/Backup.ps1",
        'function Backup($Dir) {\n    cmd /c "tar czf backup.tgz $Dir"  # expect\n}\n',
    ),
    good(
        "scripts/Backup.ps1",
        "function Backup($Dir) {\n    tar czf backup.tgz $Dir\n}\n",
        note="PowerShell passes $Dir as one argument; no second shell parses it.",
    ),
]

_EVAL_NEW = [
    bad(
        "src/Calculator.php",
        '<?php\nfunction calc($expr) {\n    return eval("return " . $expr . ";");  // expect\n}\n',
    ),
    good(
        "src/Calculator.php",
        '<?php\nfunction calc() {\n    return eval("return 1 + 1;");\n}\n',
    ),
    bad(
        "lib/calculator.rb",
        "def calc(expr)\n  eval(expr)  # expect\nend\n",
    ),
    good(
        "lib/calculator.rb",
        "class Calculator\n"
        "  %w[add sub].each do |op|\n"
        "    class_eval <<~RUBY, __FILE__, __LINE__ + 1\n"
        "      def #{op}(a, b) = a.public_send(:#{op}, b)\n"
        "    RUBY\n"
        "  end\n"
        "  def scoped(obj) = obj.instance_eval { size }\n"
        "end\n",
        note="Ruby: method templates in heredocs and blocks are not strings from data.",
    ),
    bad(
        "lib/Calc.pm",
        'sub calc {\n    my ($expr) = @_;\n    return eval "($expr) * 2";  # expect\n}\n',
    ),
    good(
        "lib/Calc.pm",
        "sub calc {\n    my ($expr) = @_;\n    return eval { compute($expr) };\n}\n",
        note="Perl: eval with a block catches exceptions; it evaluates no string.",
    ),
    bad(
        "src/calc.lua",
        'local function calc(expr)\n  return loadstring("return " .. expr)()  -- expect\nend\n',
    ),
    good(
        "src/calc.lua",
        'local function calc()\n  return load("return 1 + 1")()\nend\n',
    ),
    bad(
        "R/calc.R",
        "calc <- function(expr) {\n  eval(parse(text = expr))  # expect\n}\n",
    ),
    good(
        "R/calc.R",
        "calc <- function(path) {\n  eval(parse(file = path))\n}\n",
        note="R: parsing a script file is not evaluating a data string.",
    ),
    bad(
        "lib/shop/calc.ex",
        "defmodule Shop.Calc do\n  def calc(expr), do: Code.eval_string(expr)  # expect\nend\n",
    ),
    good(
        "lib/shop/calc.ex",
        'defmodule Shop.Calc do\n  def calc, do: Code.eval_string("1 + 1")\nend\n',
    ),
    bad(
        "src/main/groovy/Calc.groovy",
        "def calc(expr) {\n    Eval.me(expr)  // expect\n}\n",
    ),
    good(
        "src/main/groovy/Calc.groovy",
        'def calc() {\n    Eval.me("1 + 1")\n}\n',
    ),
    bad(
        "scripts/Calc.ps1",
        "function Calc($Expr) {\n    & ([ScriptBlock]::Create($Expr))  # expect\n}\n",
        note="PowerShell: Invoke-Expression itself is the powershell pack's.",
    ),
    good(
        "scripts/Calc.ps1",
        "function Calc {\n    & ([ScriptBlock]::Create('1 + 1'))\n}\n",
    ),
    bad(
        "src/Scripting/Calc.cs",
        "class Calc {\n"
        "  Task<object> Run(string code) => CSharpScript.EvaluateAsync(code);  // expect\n"
        "}\n",
    ),
    good(
        "src/Scripting/Calc.cs",
        'class Calc {\n  Task<object> Run() => CSharpScript.EvaluateAsync("1 + 1");\n}\n',
    ),
]

_DESER_NEW = [
    bad(
        "src/Cache/Store.cs",
        "class Store {\n"
        "  object Load(Stream s) {\n"
        "    var formatter = new BinaryFormatter();  // expect\n"
        "    return formatter.Deserialize(s);\n"
        "  }\n"
        "}\n",
    ),
    bad(
        "src/Cache/Settings.cs",
        "class Settings {\n"
        "  static readonly JsonSerializerSettings Json = new() {\n"
        "    TypeNameHandling = TypeNameHandling.Auto,  // expect\n"
        "  };\n"
        "}\n",
        note="Json.NET type names in the data: a warning.",
    ),
    good(
        "src/Cache/Store.cs",
        "class Store {\n"
        "  T Load<T>(string json) => JsonSerializer.Deserialize<T>(json);\n"
        "  static readonly JsonSerializerSettings Json = new() {\n"
        "    TypeNameHandling = TypeNameHandling.None,\n"
        "  };\n"
        "}\n",
    ),
    bad(
        "app/cache/Store.scala",
        "object Store {\n"
        "  def load(in: InputStream): AnyRef = new ObjectInputStream(in).readObject()  // expect\n"
        "}\n",
    ),
    good(
        "app/cache/Store.scala",
        "object Store {\n  def load(in: InputStream): Json = Json.parse(in)\n}\n",
    ),
    bad(
        "src/main/groovy/Store.groovy",
        "def load(InputStream input) {\n"
        "    new ObjectInputStream(input).readObject()  // expect\n"
        "}\n",
    ),
    good(
        "src/main/groovy/Store.groovy",
        "def load(InputStream input) {\n    new groovy.json.JsonSlurper().parse(input)\n}\n",
    ),
    bad(
        "Sources/Store/Archive.swift",
        "func restore(_ data: Data) -> Any? {\n"
        "    return NSKeyedUnarchiver.unarchiveObject(with: data)  // expect\n"
        "}\n",
        note="Swift: decodes any NSCoding class (warning).",
    ),
    good(
        "Sources/Store/Archive.swift",
        "func restore(_ data: Data) throws -> Profile? {\n"
        "    return try NSKeyedUnarchiver.unarchivedObject(ofClass: Profile.self, from: data)\n"
        "}\n",
    ),
    bad(
        "Sources/Archive.m",
        "id Restore(NSData *data) {\n"
        "    return [NSKeyedUnarchiver unarchiveObjectWithData:data];  // expect\n"
        "}\n",
    ),
    good(
        "Sources/Archive.m",
        "id Restore(NSData *data, NSError **error) {\n"
        "    return [NSKeyedUnarchiver unarchivedObjectOfClass:[Profile class] fromData:data "
        "error:error];\n"
        "}\n",
    ),
    bad(
        "public/cart.php",
        "<?php\n$cart = unserialize($_COOKIE['cart']);  // expect\n",
    ),
    good(
        "public/cart.php",
        "<?php\n"
        "$cart = json_decode($_COOKIE['cart'], true);\n"
        "$prefs = unserialize($stored, ['allowed_classes' => false]);\n",
    ),
    bad(
        "app/services/session_store.rb",
        "class SessionStore\n  def load(blob)\n    Marshal.load(blob)  # expect\n  end\nend\n",
    ),
    good(
        "app/services/session_store.rb",
        "class SessionStore\n"
        "  def copy(value) = Marshal.load(Marshal.dump(value))\n"
        "  def load(blob) = JSON.parse(blob)\n"
        "end\n",
        note="Ruby: a Marshal round trip of the program's own value is a deep copy.",
    ),
    bad(
        "lib/shop/session.ex",
        "defmodule Shop.Session do\n"
        "  def decode(bin), do: :erlang.binary_to_term(bin)  # expect\n"
        "end\n",
    ),
    good(
        "lib/shop/session.ex",
        "defmodule Shop.Session do\n"
        "  def decode(bin), do: :erlang.binary_to_term(bin, [:safe])\n"
        "end\n",
    ),
]

_TLS_NEW = [
    bad(
        "src/Http/Client.cs",
        "class Client {\n"
        "  static void Init() {\n"
        "    ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) => true;  "
        "// expect\n"
        "  }\n"
        "}\n",
    ),
    good(
        "src/Http/Client.cs",
        "class Client {\n"
        "  static void Init() {\n"
        "    ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) =>\n"
        "      e == SslPolicyErrors.None;\n"
        "  }\n"
        "}\n",
    ),
    bad(
        "app/http/Client.scala",
        "object Client {\n"
        "  def init(c: HttpsURLConnection): Unit =\n"
        "    c.setHostnameVerifier((host, session) => true)  // expect\n"
        "}\n",
    ),
    good(
        "app/http/Client.scala",
        "object Client {\n"
        "  def init(c: HttpsURLConnection): Unit =\n"
        "    c.setHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier)\n"
        "}\n",
    ),
    bad(
        "src/main/groovy/Client.groovy",
        "def client() {\n"
        "    HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE).build()  "
        "// expect\n"
        "}\n",
    ),
    good(
        "src/main/groovy/Client.groovy",
        "def client() {\n    HttpClients.custom().build()\n}\n",
    ),
    bad(
        "Sources/Net/Session.swift",
        "let manager = ServerTrustManager(evaluators: [\n"
        '    "api.example.com": DisabledTrustEvaluator(),  // expect\n'
        "])\n",
    ),
    good(
        "Sources/Net/Session.swift",
        "let manager = ServerTrustManager(evaluators: [\n"
        '    "api.example.com": PinnedCertificatesTrustEvaluator(),\n'
        "])\n",
    ),
    bad(
        "Sources/Net/Client.m",
        "AFSecurityPolicy *Policy(void) {\n"
        "    AFSecurityPolicy *policy = [AFSecurityPolicy defaultPolicy];\n"
        "    policy.allowInvalidCertificates = YES;  // expect\n"
        "    return policy;\n"
        "}\n",
    ),
    good(
        "Sources/Net/Client.m",
        "AFSecurityPolicy *Policy(void) {\n"
        "    AFSecurityPolicy *policy = [AFSecurityPolicy policyWithPinningMode:"
        "AFSSLPinningModeCertificate];\n"
        "    policy.allowInvalidCertificates = NO;\n"
        "    return policy;\n"
        "}\n",
    ),
    bad(
        "src/fetch.c",
        "void setup(CURL *curl) {\n"
        "    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);  // expect\n"
        "}\n",
    ),
    good(
        "src/fetch.c",
        "void setup(CURL *curl) {\n"
        "    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);\n"
        '    curl_easy_setopt(curl, CURLOPT_CAINFO, "/etc/ssl/certs/ca-certificates.crt");\n'
        "}\n",
    ),
    bad(
        "src/tls.cpp",
        "void configure(SSL_CTX *ctx) {\n"
        "    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);  // expect\n"
        "}\n",
    ),
    good(
        "src/tls.cpp",
        "void configure(SSL_CTX *ctx) {\n"
        "    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);\n"
        "}\n",
    ),
    bad(
        "src/Http/Fetcher.php",
        "<?php\n"
        "function fetch($url) {\n"
        "    $ch = curl_init($url);\n"
        "    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);  // expect\n"
        "    return curl_exec($ch);\n"
        "}\n",
    ),
    good(
        "src/Http/Fetcher.php",
        "<?php\n"
        "function fetch($url) {\n"
        "    return wp_remote_get($url, ['sslverify' => true, 'timeout' => 5]);\n"
        "}\n",
    ),
    bad(
        "lib/http.dart",
        "HttpClient client() {\n"
        "  return HttpClient()\n"
        "    ..badCertificateCallback = (X509Certificate cert, String host, int port) => true;"
        "  // expect\n"
        "}\n",
    ),
    good(
        "lib/http.dart",
        "HttpClient client(SecurityContext context) {\n  return HttpClient(context: context);\n}\n",
    ),
    bad(
        "lib/http_client.rb",
        "def connection(uri)\n"
        "  http = Net::HTTP.new(uri.host, uri.port)\n"
        "  http.verify_mode = OpenSSL::SSL::VERIFY_NONE  # expect\n"
        "  http\n"
        "end\n",
    ),
    good(
        "lib/http_client.rb",
        "def connection(uri)\n"
        "  http = Net::HTTP.new(uri.host, uri.port)\n"
        "  http.verify_mode = OpenSSL::SSL::VERIFY_PEER\n"
        "  http\n"
        "end\n",
    ),
    bad(
        "lib/Shop/Http.pm",
        "my $ua = LWP::UserAgent->new(\n    ssl_opts => { verify_hostname => 0 },  # expect\n);\n",
    ),
    good(
        "lib/Shop/Http.pm",
        "my $ua = LWP::UserAgent->new(\n    ssl_opts => { verify_hostname => 1 },\n);\n",
    ),
    bad(
        "src/fetch.lua",
        "local function fetch(httpc, url)\n"
        "  return httpc:request_uri(url, {\n"
        "    ssl_verify = false,  -- expect\n"
        "  })\n"
        "end\n",
    ),
    good(
        "src/fetch.lua",
        "local function fetch(httpc, url)\n"
        "  return httpc:request_uri(url, { ssl_verify = true })\n"
        "end\n",
    ),
    bad(
        "R/fetch.R",
        "fetch <- function(url) {\n"
        "  httr::GET(url, httr::config(ssl_verifypeer = 0L))  # expect\n"
        "}\n",
    ),
    good(
        "R/fetch.R",
        "fetch <- function(url) {\n  httr::GET(url, httr::timeout(5))\n}\n",
    ),
    bad(
        "lib/shop/http.ex",
        "defmodule Shop.Http do\n"
        "  def get(url), do: :httpc.request(:get, {url, []}, [ssl: [verify: :verify_none]], [])"
        "  # expect\n"
        "end\n",
    ),
    good(
        "lib/shop/http.ex",
        "defmodule Shop.Http do\n"
        "  def get(url), do: :httpc.request(:get, {url, []}, [ssl: [verify: :verify_peer]], [])\n"
        "end\n",
    ),
    bad(
        "scripts/Get-Status.ps1",
        "function Get-Status($Uri) {\n"
        "    Invoke-RestMethod -Uri $Uri -SkipCertificateCheck  # expect\n"
        "}\n",
    ),
    good(
        "scripts/Get-Status.ps1",
        "function Get-Status($Uri) {\n    Invoke-RestMethod -Uri $Uri -TimeoutSec 5\n}\n",
    ),
]

_JWT_NEW = [
    bad(
        "src/Auth/Tokens.cs",
        "class Tokens {\n"
        "  static TokenValidationParameters Params() => new() {\n"
        "    RequireSignedTokens = false,  // expect\n"
        "  };\n"
        "}\n",
    ),
    good(
        "src/Auth/Tokens.cs",
        "class Tokens {\n"
        "  static TokenValidationParameters Params(SecurityKey key) => new() {\n"
        "    IssuerSigningKey = key,\n"
        "    RequireSignedTokens = true,\n"
        "  };\n"
        "}\n",
    ),
    bad(
        "app/auth/Tokens.scala",
        "object Tokens {\n"
        "  def claims(t: String) = Jwts.parser().build().parseClaimsJwt(t)  // expect\n"
        "}\n",
    ),
    good(
        "app/auth/Tokens.scala",
        "object Tokens {\n"
        "  def claims(t: String, key: Key) = Jwts.parser().verifyWith(key).build()"
        ".parseSignedClaims(t)\n"
        "}\n",
    ),
    bad(
        "src/main/groovy/Tokens.groovy",
        "def verifier() {\n    JWT.require(Algorithm.none()).build()  // expect\n}\n",
    ),
    good(
        "src/main/groovy/Tokens.groovy",
        "def verifier(String secret) {\n    JWT.require(Algorithm.HMAC256(secret)).build()\n}\n",
    ),
    bad(
        "app/services/token_reader.rb",
        "def claims(token)\n  JWT.decode(token, nil, false).first  # expect\nend\n",
    ),
    good(
        "app/services/token_reader.rb",
        "def claims(token)\n  JWT.decode(token, SECRET, true, algorithm: 'HS256').first\nend\n",
    ),
    bad(
        "src/Auth/Tokens.php",
        "<?php\n"
        "function claims($jwt, $key) {\n"
        "    return JWT::decode($jwt, $key, ['HS256', 'none']);  // expect\n"
        "}\n",
    ),
    good(
        "src/Auth/Tokens.php",
        "<?php\n"
        "function claims($jwt, $key) {\n"
        "    return JWT::decode($jwt, new Key($key, 'HS256'));\n"
        "}\n",
    ),
]

_XXE = [
    bad(
        "src/main/java/com/acme/Feed.java",
        "class Feed {\n"
        "  Document parse(InputStream in) throws Exception {\n"
        "    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();  // expect\n"
        "    return f.newDocumentBuilder().parse(in);\n"
        "  }\n"
        "}\n",
    ),
    bad(
        "src/main/java/com/acme/Feed.java",
        "class Feed {\n"
        "  XMLStreamReader read(InputStream in) throws Exception {\n"
        "    return XMLInputFactory.newFactory().createXMLStreamReader(in);  // expect\n"
        "  }\n"
        "}\n",
    ),
    good(
        "src/main/java/com/acme/Feed.java",
        "class Feed {\n"
        "  Document parse(InputStream in) throws Exception {\n"
        "    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"
        '    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n'
        "    return f.newDocumentBuilder().parse(in);\n"
        "  }\n"
        "}\n",
    ),
    good(
        "src/main/java/com/acme/Feed.java",
        "class Feed {\n"
        "  XMLStreamWriter write(OutputStream out) throws Exception {\n"
        "    return XMLOutputFactory.newInstance().createXMLStreamWriter(out);\n"
        "  }\n"
        "}\n",
        note="Writers parse nothing.",
    ),
    bad(
        "src/main/kotlin/com/acme/Feed.kt",
        "fun parse(input: InputStream): Document =\n"
        "    DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(input)  // expect\n",
    ),
    bad(
        "src/main/kotlin/com/acme/Feed.kt",
        "fun read(input: InputStream): Document = SAXReader().read(input)  // expect\n",
        note="dom4j's SAXReader resolves entities unless told not to.",
    ),
    good(
        "src/main/kotlin/com/acme/Feed.kt",
        "fun parse(input: InputStream): Document {\n"
        "    val f = DocumentBuilderFactory.newInstance()\n"
        '    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)\n'
        "    return f.newDocumentBuilder().parse(input)\n"
        "}\n",
    ),
    good(
        "src/main/kotlin/com/acme/Feed.kt",
        "import javax.xml.parsers.DocumentBuilderFactory\n\n"
        "fun parse(input: InputStream): Feed = Json.decodeFromStream(input)\n",
    ),
    bad(
        "app/feeds/Feed.scala",
        "object Feed {\n"
        "  def parse(in: InputStream) =\n"
        "    DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in)  // expect\n"
        "}\n",
    ),
    bad(
        "app/feeds/Feed.scala",
        "object Feed {\n  def factory() = SAXParserFactory.newInstance()  // expect\n}\n",
    ),
    good(
        "app/feeds/Feed.scala",
        "object Feed {\n"
        "  def factory() = {\n"
        "    val f = SAXParserFactory.newInstance()\n"
        '    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)\n'
        "    f\n"
        "  }\n"
        "}\n",
    ),
    good(
        "app/feeds/Feed.scala",
        "object Feed {\n  def parse(in: InputStream) = Json.parse(in)\n}\n",
    ),
    bad(
        "src/main/groovy/Feed.groovy",
        "def parse(InputStream input) {\n"
        "    DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(input)  // expect\n"
        "}\n",
    ),
    bad(
        "src/main/groovy/Feed.groovy",
        "def read(InputStream input) {\n    new SAXBuilder().build(input)  // expect\n}\n",
    ),
    good(
        "src/main/groovy/Feed.groovy",
        "def parse(InputStream input) {\n"
        "    def f = DocumentBuilderFactory.newInstance()\n"
        '    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)\n'
        "    f.newDocumentBuilder().parse(input)\n"
        "}\n",
    ),
    good(
        "src/main/groovy/Feed.groovy",
        "def parse(String text) {\n    new groovy.json.JsonSlurper().parseText(text)\n}\n",
    ),
    bad(
        "src/Feeds/Reader.cs",
        "class Reader {\n"
        "  static XmlReader Open(Stream s) {\n"
        "    var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };  "
        "// expect\n"
        "    return XmlReader.Create(s, settings);\n"
        "  }\n"
        "}\n",
    ),
    bad(
        "src/Feeds/Reader.cs",
        "class Reader {\n"
        "  static XmlDocument Load(string xml) {\n"
        "    var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };  // expect\n"
        "    doc.LoadXml(xml);\n"
        "    return doc;\n"
        "  }\n"
        "}\n",
    ),
    good(
        "src/Feeds/Reader.cs",
        "class Reader {\n"
        "  static XmlReader Open(Stream s) {\n"
        "    var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };\n"
        "    return XmlReader.Create(s, settings);\n"
        "  }\n"
        "}\n",
    ),
    good(
        "src/Feeds/Reader.cs",
        "class Reader {\n"
        "  static XmlDocument Load(string xml) {\n"
        "    var doc = new XmlDocument { XmlResolver = null };\n"
        "    doc.LoadXml(xml);\n"
        "    return doc;\n"
        "  }\n"
        "}\n",
    ),
    bad(
        "src/Feed.php",
        "<?php\n"
        "function parse($xml) {\n"
        "    $doc = new DOMDocument();\n"
        "    $doc->loadXML($xml, LIBXML_NOENT);  // expect\n"
        "    return $doc;\n"
        "}\n",
    ),
    bad(
        "src/Feed.php",
        "<?php\n"
        "function parse($xml) {\n"
        "    return simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_DTDLOAD);  // expect\n"
        "}\n",
    ),
    good(
        "src/Feed.php",
        "<?php\n"
        "function parse($xml) {\n"
        "    $doc = new DOMDocument();\n"
        "    $doc->loadXML($xml, LIBXML_NONET);\n"
        "    return $doc;\n"
        "}\n",
    ),
    good(
        "src/Feed.php",
        "<?php\nfunction parse($xml) {\n    return simplexml_load_string($xml);\n}\n",
    ),
    bad(
        "app/feeds.py",
        "from lxml import etree\n\nPARSER = etree.XMLParser(resolve_entities=True)  # expect\n",
    ),
    bad(
        "app/feeds.py",
        "import xml.sax\nfrom xml.sax.handler import feature_external_ges\n\n"
        "parser = xml.sax.make_parser()\n"
        "parser.setFeature(feature_external_ges, True)  # expect\n",
    ),
    good(
        "app/feeds.py",
        "from lxml import etree\n\n"
        "PARSER = etree.XMLParser(resolve_entities=False, no_network=True)\n",
    ),
    good(
        "app/feeds.py",
        "import defusedxml.ElementTree as ET\n\n\n"
        "def parse(text):\n"
        "    return ET.fromstring(text)\n",
    ),
    bad(
        "app/services/feed.rb",
        "def parse(xml)\n  Nokogiri::XML(xml) { |config| config.strict.noent }  # expect\nend\n",
    ),
    bad(
        "app/services/feed.rb",
        "def parse(xml)\n"
        "  Nokogiri::XML(xml, nil, nil, Nokogiri::XML::ParseOptions::DTDLOAD)  # expect\n"
        "end\n",
    ),
    good(
        "app/services/feed.rb",
        "def parse(xml)\n  Nokogiri::XML(xml) { |config| config.strict.nonet }\nend\n",
    ),
    good(
        "app/services/feed.rb",
        "def parse(xml)\n  Nokogiri::XML(xml)\nend\n",
    ),
    bad(
        "src/feed.c",
        "xmlDocPtr parse(const char *buf, int len) {\n"
        '    return xmlReadMemory(buf, len, "feed.xml", NULL, XML_PARSE_NOENT);  // expect\n'
        "}\n",
    ),
    bad(
        "src/feed.c",
        "void init(void) {\n    xmlSubstituteEntitiesDefault(1);  // expect\n}\n",
    ),
    good(
        "src/feed.c",
        "xmlDocPtr parse(const char *buf, int len) {\n"
        '    return xmlReadMemory(buf, len, "feed.xml", NULL, XML_PARSE_NONET);\n'
        "}\n",
    ),
    good(
        "include/xmlopts.h",
        "typedef enum {\n"
        "    XML_PARSE_RECOVER = 1 << 0,\n"
        "    XML_PARSE_NOENT = 1 << 1,\n"
        "} xmlParserOption;\n",
        note="The constant's own definition.",
    ),
    bad(
        "src/feed.cpp",
        "xmlDocPtr parse(const std::string &s) {\n"
        "    return xmlReadMemory(s.data(), int(s.size()), nullptr, nullptr, "
        "XML_PARSE_DTDLOAD);  // expect\n"
        "}\n",
    ),
    bad(
        "src/feed.cpp",
        "xmlDocPtr parse(const std::string &s) {\n"
        "    int opts = XML_PARSE_NOENT | XML_PARSE_NONET;  // expect\n"
        "    return xmlReadMemory(s.data(), int(s.size()), nullptr, nullptr, opts);\n"
        "}\n",
    ),
    good(
        "src/feed.cpp",
        "xmlDocPtr parse(const std::string &s) {\n"
        "    return xmlReadMemory(s.data(), int(s.size()), nullptr, nullptr, XML_PARSE_NONET);\n"
        "}\n",
    ),
    good(
        "src/feed.cpp",
        "pugi::xml_parse_result parse(pugi::xml_document &doc, const char *s) {\n"
        "    return doc.load_string(s);\n"
        "}\n",
    ),
    bad(
        "Sources/FeedParser.m",
        "NSXMLParser *Parser(NSData *data) {\n"
        "    NSXMLParser *parser = [[NSXMLParser alloc] initWithData:data];\n"
        "    [parser setShouldResolveExternalEntities:YES];  // expect\n"
        "    return parser;\n"
        "}\n",
    ),
    bad(
        "Sources/FeedParser.m",
        "NSXMLParser *Parser(NSData *data) {\n"
        "    NSXMLParser *parser = [[NSXMLParser alloc] initWithData:data];\n"
        "    parser.shouldResolveExternalEntities = YES;  // expect\n"
        "    return parser;\n"
        "}\n",
    ),
    good(
        "Sources/FeedParser.m",
        "NSXMLParser *Parser(NSData *data) {\n"
        "    NSXMLParser *parser = [[NSXMLParser alloc] initWithData:data];\n"
        "    parser.shouldResolveExternalEntities = NO;\n"
        "    return parser;\n"
        "}\n",
    ),
    good(
        "Sources/FeedParser.m",
        "NSXMLParser *Parser(NSData *data) {\n"
        "    return [[NSXMLParser alloc] initWithData:data];\n"
        "}\n",
    ),
    bad(
        "Sources/Feed/Parser.swift",
        "func parser(_ data: Data) -> XMLParser {\n"
        "    let parser = XMLParser(data: data)\n"
        "    parser.shouldResolveExternalEntities = true  // expect\n"
        "    return parser\n"
        "}\n",
    ),
    bad(
        "Sources/Feed/Parser.swift",
        "final class FeedParser: XMLParser {\n"
        "    func configure() {\n"
        "        shouldResolveExternalEntities = true  // expect\n"
        "    }\n"
        "}\n",
    ),
    good(
        "Sources/Feed/Parser.swift",
        "func parser(_ data: Data) -> XMLParser {\n"
        "    let parser = XMLParser(data: data)\n"
        "    parser.shouldResolveExternalEntities = false\n"
        "    return parser\n"
        "}\n",
    ),
    good(
        "Sources/Feed/Parser.swift",
        "func parser(_ data: Data) -> XMLParser {\n    XMLParser(data: data)\n}\n",
    ),
]

_WW_NEW = [
    bad(
        "app/tools/Publish.scala",
        "object Publish {\n"
        "  def open(f: java.io.File): Boolean = f.setWritable(true, false)  // expect\n"
        "}\n",
    ),
    good(
        "app/tools/Publish.scala",
        "object Publish {\n  def open(f: java.io.File): Boolean = f.setWritable(true, true)\n}\n",
    ),
    bad(
        "src/main/groovy/Publish.groovy",
        "def open(Path p) {\n"
        '    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxrwxrwx"))  '
        "// expect\n"
        "}\n",
    ),
    good(
        "src/main/groovy/Publish.groovy",
        "def open(Path p) {\n"
        '    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"))\n'
        "}\n",
    ),
    bad(
        "src/Deploy/Publish.cs",
        "class Publish {\n"
        "  void Open(string path) {\n"
        "    File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.OtherWrite);  "
        "// expect\n"
        "  }\n"
        "}\n",
    ),
    good(
        "src/Deploy/Publish.cs",
        "class Publish {\n"
        "  void Open(string path) {\n"
        "    File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);\n"
        "  }\n"
        "}\n",
    ),
    bad(
        "src/publish.c",
        "int publish(const char *path) {\n    return chmod(path, 0777);  // expect\n}\n",
    ),
    good(
        "src/publish.c",
        "int publish(const char *path) {\n"
        "    mkdir(path, 0777);\n"
        "    return chmod(path, 0755);\n"
        "}\n",
        note="C: mkdir's mode is masked by the umask.",
    ),
    bad(
        "src/publish.cpp",
        "void publish(const std::filesystem::path &p) {\n"
        "    std::filesystem::permissions(p, std::filesystem::perms::all);  // expect\n"
        "}\n",
    ),
    good(
        "src/publish.cpp",
        "void publish(const std::filesystem::path &p) {\n"
        "    std::filesystem::permissions(p, std::filesystem::perms::others_write,\n"
        "                                 std::filesystem::perm_options::remove);\n"
        "}\n",
    ),
    bad(
        "Sources/Publish.m",
        "int Publish(const char *path) {\n"
        "    return chmod(path, S_IRWXU | S_IRWXG | S_IRWXO);  // expect\n"
        "}\n",
    ),
    good(
        "Sources/Publish.m",
        "int Publish(const char *path) {\n"
        "    return chmod(path, S_IRWXU | S_IRGRP | S_IROTH);\n"
        "}\n",
    ),
    bad(
        "Sources/Store/Publish.swift",
        "func publish(_ path: String) throws {\n"
        "    try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: path)"
        "  // expect\n"
        "}\n",
    ),
    good(
        "Sources/Store/Publish.swift",
        "func publish(_ path: String) throws {\n"
        "    try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path)\n"
        "}\n",
    ),
    bad(
        "src/Publisher.php",
        "<?php\nfunction publish($path) {\n    chmod($path, 0777);  // expect\n}\n",
    ),
    good(
        "src/Publisher.php",
        "<?php\n"
        "function publish($path) {\n"
        "    chmod($path, 0644);\n"
        "    mkdir($path . '/cache', 0777, true);\n"
        "}\n",
    ),
    bad(
        "lib/publisher.rb",
        'def publish(path)\n  FileUtils.chmod("a+w", path)  # expect\nend\n',
        note="Ruby: a symbolic mode.",
    ),
    good(
        "lib/publisher.rb",
        "def publish(path)\n  File.chmod(0o644, path)\nend\n",
    ),
    bad(
        "lib/Publish.pm",
        "sub publish {\n    my ($file) = @_;\n    chmod 0666, $file;  # expect\n}\n",
    ),
    good(
        "lib/Publish.pm",
        "sub publish {\n    my ($file) = @_;\n    chmod 0644, $file;\n}\n",
    ),
    bad(
        "R/publish.R",
        'publish <- function(path) {\n  Sys.chmod(path, mode = "777")  # expect\n}\n',
    ),
    good(
        "R/publish.R",
        'publish <- function(path) {\n  Sys.chmod(path, mode = "755")\n}\n',
    ),
    bad(
        "lib/shop/publish.ex",
        "defmodule Shop.Publish do\n"
        "  def open(path), do: File.chmod!(path, 0o777)  # expect\n"
        "end\n",
    ),
    good(
        "lib/shop/publish.ex",
        "defmodule Shop.Publish do\n  def open(path), do: File.chmod!(path, 0o755)\nend\n",
    ),
    bad(
        "scripts/Publish.ps1",
        "function Publish($Path) {\n    icacls $Path /grant Everyone:F  # expect\n}\n",
    ),
    good(
        "scripts/Publish.ps1",
        "function Publish($Path) {\n    icacls $Path /grant Everyone:R\n}\n",
    ),
]

_ARCHIVE_NEW = [
    bad(
        "app/archive/Unpack.scala",
        "object Unpack {\n"
        "  def target(dest: File, entry: ZipEntry): File =\n"
        "    new File(dest, entry.getName())  // expect\n"
        "}\n",
    ),
    good(
        "app/archive/Unpack.scala",
        "object Unpack {\n"
        "  def target(dest: File, entry: ZipEntry): File = {\n"
        "    val f = new File(dest, entry.getName()).getCanonicalFile\n"
        '    require(f.getCanonicalPath.startsWith(dest.getCanonicalPath), "zip slip")\n'
        "    f\n"
        "  }\n"
        "}\n",
    ),
    bad(
        "src/main/groovy/Unpack.groovy",
        "def target(File dest, ZipEntry entry) {\n    new File(dest, entry.name)  // expect\n}\n",
    ),
    good(
        "src/main/groovy/Unpack.groovy",
        "def target(File dest, ZipEntry entry) {\n"
        "    def f = new File(dest, entry.name).canonicalFile\n"
        "    assert f.canonicalPath.startsWith(dest.canonicalPath)\n"
        "    f\n"
        "}\n",
    ),
    bad(
        "src/Tools/Unpack.cs",
        "class Unpack {\n"
        "  void Run(ZipArchive zip, string dest) {\n"
        "    foreach (var entry in zip.Entries)\n"
        "      entry.ExtractToFile(Path.Combine(dest, entry.FullName));  // expect\n"
        "  }\n"
        "}\n",
    ),
    good(
        "src/Tools/Unpack.cs",
        "class Unpack {\n"
        "  void Run(ZipArchive zip, string dest) {\n"
        "    foreach (var entry in zip.Entries) {\n"
        "      var path = Path.GetFullPath(Path.Combine(dest, entry.FullName));\n"
        "      if (!path.StartsWith(Path.GetFullPath(dest))) throw new IOException();\n"
        "      entry.ExtractToFile(path);\n"
        "    }\n"
        "  }\n"
        "}\n",
    ),
    bad(
        "lib/unpacker.rb",
        "def unpack(zip, dest)\n"
        "  Zip::File.open(zip) do |file|\n"
        "    file.each { |entry| entry.extract(File.join(dest, entry.name)) }  # expect\n"
        "  end\n"
        "end\n",
    ),
    good(
        "lib/unpacker.rb",
        "def unpack(zip, dest)\n"
        "  Zip::File.open(zip) do |file|\n"
        "    file.each do |entry|\n"
        "      path = File.expand_path(File.join(dest, entry.name))\n"
        "      raise 'zip slip' unless path.start_with?(File.expand_path(dest))\n"
        "      entry.extract(path)\n"
        "    end\n"
        "  end\n"
        "end\n",
    ),
]

_XSS_NEW = [
    bad(
        "src/Web/Helpers.cs",
        "static class Helpers {\n"
        "  public static IHtmlContent Bio(this IHtmlHelper html, string bio) =>\n"
        "    html.Raw(bio);  // expect\n"
        "}\n",
    ),
    good(
        "src/Web/Helpers.cs",
        "static class Helpers {\n"
        "  public static IHtmlContent Rule(this IHtmlHelper html) =>\n"
        '    html.Raw("<hr>");\n'
        "}\n",
    ),
    bad(
        "public/search.php",
        "<?php\necho 'Results for ' . $_GET['q'];  // expect\n",
    ),
    good(
        "public/search.php",
        "<?php\n"
        "echo 'Results for ' . htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');\n"
        "echo isset($_GET['q']) ? 'yes' : 'no';\n",
    ),
    bad(
        "public/search.php",
        "<?php\n$q = $_GET['q'];\necho \"Results for $q\";  // expect\n",
        note="PHP: a variable echoed is followed to the request input it holds.",
    ),
    good(
        "public/search.php",
        "<?php\n"
        "$q = htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');\n"
        "$page = (int) $_GET['page'];\n"
        "echo \"Results for $q, page \" . $page;\n",
    ),
    bad(
        "app/helpers/profile_helper.rb",
        "module ProfileHelper\n"
        "  def bio(user)\n"
        '    "<p>#{user.bio}</p>".html_safe  # expect\n'
        "  end\n"
        "end\n",
    ),
    good(
        "app/helpers/profile_helper.rb",
        "module ProfileHelper\n"
        "  def bio(user)\n"
        '    "<p>#{h(user.bio)}</p>".html_safe\n'
        "  end\n\n"
        '  def rule = "<hr>".html_safe\n'
        "end\n",
    ),
    bad(
        "lib/shop_web/helpers.ex",
        "defmodule ShopWeb.Helpers do\n  def bio(user), do: raw(user.bio)  # expect\nend\n",
    ),
    good(
        "lib/shop_web/helpers.ex",
        'defmodule ShopWeb.Helpers do\n  def rule, do: raw("<hr>")\nend\n',
    ),
]

_CSRF_NEW = [
    bad(
        "app/security/SecurityConfig.scala",
        "class SecurityConfig {\n"
        "  def chain(http: HttpSecurity) = http.csrf().disable().build()  // expect\n"
        "}\n",
    ),
    good(
        "app/security/SecurityConfig.scala",
        "class SecurityConfig {\n"
        "  def chain(http: HttpSecurity) = http.csrf(Customizer.withDefaults()).build()\n"
        "}\n",
    ),
    bad(
        "src/main/groovy/SecurityConfig.groovy",
        "SecurityFilterChain chain(HttpSecurity http) {\n"
        "    http.csrf().disable().build()  // expect\n"
        "}\n",
    ),
    good(
        "src/main/groovy/SecurityConfig.groovy",
        "SecurityFilterChain chain(HttpSecurity http) {\n    http.build()\n}\n",
    ),
    bad(
        "src/Web/Controllers/OrdersController.cs",
        "[IgnoreAntiforgeryToken]  // expect\npublic class OrdersController : Controller {\n}\n",
    ),
    good(
        "src/Web/Controllers/OrdersController.cs",
        "[AutoValidateAntiforgeryToken]\npublic class OrdersController : Controller {\n}\n",
    ),
    bad(
        "src/Form/CommentType.php",
        "<?php\n"
        "class CommentType {\n"
        "    public function configureOptions($resolver) {\n"
        "        $resolver->setDefaults(['csrf_protection' => false]);  // expect\n"
        "    }\n"
        "}\n",
    ),
    good(
        "src/Form/CommentType.php",
        "<?php\n"
        "class CommentType {\n"
        "    public function configureOptions($resolver) {\n"
        "        $resolver->setDefaults(['csrf_protection' => true]);\n"
        "    }\n"
        "}\n",
    ),
    bad(
        "app/controllers/orders_controller.rb",
        "class OrdersController < ApplicationController\n"
        "  skip_before_action :verify_authenticity_token  # expect\n"
        "end\n",
    ),
    good(
        "app/controllers/orders_controller.rb",
        "class OrdersController < ApplicationController\n"
        "  protect_from_forgery with: :exception\n"
        "end\n",
    ),
]

_COOKIE_NEW = [
    bad(
        "app/controllers/Session.scala",
        "object Session {\n"
        '  def cookie(v: String) = Cookie("session", v, secure = false)  // expect\n'
        "}\n",
    ),
    good(
        "app/controllers/Session.scala",
        "object Session {\n"
        '  def cookie(v: String) = Cookie("session", v, secure = true, httpOnly = true)\n'
        "}\n",
    ),
    bad(
        "src/main/groovy/Session.groovy",
        "def session(String v) {\n"
        '    def cookie = new Cookie("session", v)\n'
        "    cookie.setHttpOnly(false)  // expect\n"
        "    cookie\n"
        "}\n",
    ),
    good(
        "src/main/groovy/Session.groovy",
        "def session(String v) {\n"
        '    def cookie = new Cookie("session", v)\n'
        "    cookie.setHttpOnly(true)\n"
        "    cookie\n"
        "}\n",
    ),
    bad(
        "src/Web/Session.cs",
        "class Session {\n"
        "  static CookieOptions Options() => new CookieOptions { HttpOnly = false };  // expect\n"
        "}\n",
    ),
    good(
        "src/Web/Session.cs",
        "class Session {\n"
        "  static CookieOptions Options() => new CookieOptions { HttpOnly = true, Secure = true };\n"
        "}\n",
    ),
    bad(
        "public/login.php",
        "<?php\nsetcookie('session', $token, time() + 3600, '/', '', false, false);  // expect\n",
    ),
    good(
        "public/login.php",
        "<?php\n"
        "setcookie('session', $token, ['expires' => time() + 3600, 'secure' => true, "
        "'httponly' => true]);\n",
    ),
    bad(
        "config/initializers/session_store.rb",
        "Rails.application.config.session_store :cookie_store, key: '_shop', secure: false"
        "  # expect\n",
    ),
    good(
        "config/initializers/session_store.rb",
        "Rails.application.config.session_store :cookie_store, key: '_shop', secure: true\n",
    ),
    bad(
        "lib/shop_web/endpoint.ex",
        "defmodule ShopWeb.Endpoint do\n"
        '  plug Plug.Session, store: :cookie, key: "_shop", http_only: false  # expect\n'
        "end\n",
    ),
    good(
        "lib/shop_web/endpoint.ex",
        "defmodule ShopWeb.Endpoint do\n"
        '  plug Plug.Session, store: :cookie, key: "_shop", secure: true\n'
        "end\n",
    ),
]

_CORS_NEW = [
    bad(
        "app/web/OrdersController.scala",
        '@CrossOrigin(allowCredentials = "true")  // expect\n'
        "class OrdersController\n",
    ),
    good(
        "app/web/OrdersController.scala",
        '@CrossOrigin(origins = Array("https://shop.example.com"), allowCredentials = "true")\n'
        "class OrdersController\n",
    ),
    bad(
        "src/main/groovy/OrdersController.groovy",
        '@CrossOrigin(allowCredentials = "true")  // expect\n'
        "class OrdersController {}\n",
    ),
    good(
        "src/main/groovy/OrdersController.groovy",
        '@CrossOrigin(origins = "https://shop.example.com", allowCredentials = "true")\n'
        "class OrdersController {}\n",
    ),
    bad(
        "src/Web/Startup.cs",
        "class Startup {\n"
        "  void Cors(CorsPolicyBuilder p) =>\n"
        "    p.SetIsOriginAllowed(_ => true).AllowCredentials();  // expect\n"
        "}\n",
    ),
    good(
        "src/Web/Startup.cs",
        "class Startup {\n"
        "  void Cors(CorsPolicyBuilder p) =>\n"
        '    p.WithOrigins("https://shop.example.com").AllowCredentials();\n'
        "}\n",
    ),
    bad(
        "public/api.php",
        "<?php\n"
        "header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);  // expect\n"
        "header('Access-Control-Allow-Credentials: true');\n",
    ),
    good(
        "public/api.php",
        "<?php\nheader('Access-Control-Allow-Origin: https://shop.example.com');\n",
    ),
    bad(
        "app/controllers/api_controller.rb",
        "class ApiController < ApplicationController\n"
        "  before_action do\n"
        "    headers['Access-Control-Allow-Origin'] = request.origin  # expect\n"
        "  end\n"
        "end\n",
    ),
    good(
        "app/controllers/api_controller.rb",
        "class ApiController < ApplicationController\n"
        "  before_action do\n"
        "    headers['Access-Control-Allow-Origin'] = 'https://shop.example.com'\n"
        "  end\n"
        "end\n",
    ),
]

_DEBUG_NEW = [
    bad(
        "app/security/WebSecurity.scala",
        "@EnableWebSecurity(debug = true)  // expect\nclass WebSecurity\n",
    ),
    good(
        "app/security/WebSecurity.scala",
        "@EnableWebSecurity\nclass WebSecurity\n",
    ),
    bad(
        "src/main/groovy/WebSecurity.groovy",
        "@EnableWebSecurity(debug = true)  // expect\nclass WebSecurity {}\n",
    ),
    good(
        "src/main/groovy/WebSecurity.groovy",
        "@EnableWebSecurity\nclass WebSecurity {}\n",
    ),
    bad(
        "src/Web/Program.cs",
        "var app = builder.Build();\napp.UseDeveloperExceptionPage();  // expect\n",
    ),
    good(
        "src/Web/Program.cs",
        "var app = builder.Build();\n"
        "if (app.Environment.IsDevelopment()) {\n"
        "  app.UseDeveloperExceptionPage();\n"
        "}\n",
    ),
    bad(
        "public/index.php",
        "<?php\nini_set('display_errors', '1');  // expect\n",
    ),
    good(
        "public/index.php",
        "<?php\nini_set('display_errors', '0');\n",
    ),
    bad(
        "config/environments/production.rb",
        "Rails.application.configure do\n"
        "  config.consider_all_requests_local = true  # expect\n"
        "end\n",
    ),
    good(
        "config/environments/development.rb",
        "Rails.application.configure do\n  config.consider_all_requests_local = true\nend\n",
        note="Development settings.",
    ),
    bad(
        "config/prod.exs",
        "import Config\n\nconfig :shop, ShopWeb.Endpoint, debug_errors: true  # expect\n",
    ),
    good(
        "config/dev.exs",
        "import Config\n\nconfig :shop, ShopWeb.Endpoint, debug_errors: true\n",
    ),
]

_WEAK_HASH_NEW = [
    bad(
        "src/Auth/Passwords.cs",
        "class Passwords {\n"
        "  static byte[] Hash(string password) =>\n"
        "    MD5.HashData(Encoding.UTF8.GetBytes(password));  // expect\n"
        "}\n",
    ),
    good(
        "src/Auth/Passwords.cs",
        "class Passwords {\n  static byte[] Etag(byte[] body) => MD5.HashData(body);\n}\n",
        note="A checksum: nothing secret is named.",
    ),
    bad(
        "app/auth/Passwords.scala",
        "object Passwords {\n"
        '  def hash(password: String) = MessageDigest.getInstance("MD5").digest(password.getBytes)'
        "  // expect\n"
        "}\n",
    ),
    good(
        "app/auth/Passwords.scala",
        "object Passwords {\n"
        '  def etag(body: Array[Byte]) = MessageDigest.getInstance("MD5").digest(body)\n'
        "}\n",
    ),
    bad(
        "src/main/groovy/Passwords.groovy",
        "def hash(String password) {\n"
        '    MessageDigest.getInstance("SHA-1").digest(password.bytes)  // expect\n'
        "}\n",
    ),
    good(
        "src/main/groovy/Passwords.groovy",
        "def hash(String password) {\n"
        '    MessageDigest.getInstance("SHA-256").digest(password.bytes)\n'
        "}\n",
    ),
    bad(
        "Sources/Auth/Passwords.swift",
        "func hash(password: String) -> Insecure.MD5Digest {\n"
        "    Insecure.MD5.hash(data: Data(password.utf8))  // expect\n"
        "}\n",
    ),
    good(
        "Sources/Auth/Passwords.swift",
        "func etag(body: Data) -> Insecure.MD5Digest {\n    Insecure.MD5.hash(data: body)\n}\n",
    ),
    bad(
        "src/auth.c",
        "void hash_password(const char *password, unsigned char *out) {\n"
        "    MD5((const unsigned char *)password, strlen(password), out);  // expect\n"
        "}\n",
    ),
    good(
        "src/auth.c",
        "void checksum(const unsigned char *buf, size_t len, unsigned char *out) {\n"
        "    MD5(buf, len, out);\n"
        "}\n",
    ),
    bad(
        "src/auth.cpp",
        "void hashToken(const std::string &token, unsigned char *out) {\n"
        "    SHA1(reinterpret_cast<const unsigned char *>(token.data()), token.size(), out);  "
        "// expect\n"
        "}\n",
    ),
    good(
        "src/auth.cpp",
        "void hashToken(const std::string &token, unsigned char *out) {\n"
        "    SHA256(reinterpret_cast<const unsigned char *>(token.data()), token.size(), out);\n"
        "}\n",
    ),
    bad(
        "Sources/Auth.m",
        "void HashPassword(NSData *password, unsigned char *out) {\n"
        "    CC_MD5(password.bytes, (CC_LONG)password.length, out);  // expect\n"
        "}\n",
    ),
    good(
        "Sources/Auth.m",
        "void Checksum(NSData *body, unsigned char *out) {\n"
        "    CC_MD5(body.bytes, (CC_LONG)body.length, out);\n"
        "}\n",
    ),
    bad(
        "lib/auth.dart",
        "String hashPassword(String password) =>\n"
        "    md5.convert(utf8.encode(password)).toString();  // expect\n",
    ),
    good(
        "lib/auth.dart",
        "String etag(List<int> body) => md5.convert(body).toString();\n",
    ),
    bad(
        "src/Auth.php",
        "<?php\nfunction hash_password($password) {\n    return md5($password);  // expect\n}\n",
    ),
    good(
        "src/Auth.php",
        "<?php\n"
        "function hash_password($password) {\n"
        "    return password_hash($password, PASSWORD_DEFAULT);\n"
        "}\n",
    ),
    bad(
        "app/models/user.rb",
        "class User\n  def digest(password) = Digest::MD5.hexdigest(password)  # expect\nend\n",
    ),
    good(
        "app/models/user.rb",
        "class User\n  def etag(body) = Digest::MD5.hexdigest(body)\nend\n",
    ),
    bad(
        "lib/Auth.pm",
        "sub hash_password {\n"
        "    my ($password) = @_;\n"
        "    return md5_hex($password);  # expect\n"
        "}\n",
    ),
    good(
        "lib/Auth.pm",
        "sub etag {\n    my ($body) = @_;\n    return md5_hex($body);\n}\n",
    ),
    bad(
        "src/auth.lua",
        "local function hash_password(password)\n  return ngx.md5(password)  -- expect\nend\n",
    ),
    good(
        "src/auth.lua",
        "local function etag(body)\n  return ngx.md5(body)\nend\n",
    ),
    bad(
        "R/auth.R",
        "hash_password <- function(password) {\n"
        '  digest::digest(password, algo = "md5")  # expect\n'
        "}\n",
    ),
    good(
        "R/auth.R",
        'hash_password <- function(password) {\n  digest::digest(password, algo = "sha256")\n}\n',
    ),
    bad(
        "lib/shop/auth.ex",
        "defmodule Shop.Auth do\n"
        "  def hash_password(password), do: :crypto.hash(:md5, password)  # expect\n"
        "end\n",
    ),
    good(
        "lib/shop/auth.ex",
        "defmodule Shop.Auth do\n  def etag(body), do: :crypto.hash(:md5, body)\nend\n",
    ),
    bad(
        "scripts/Hash-Password.ps1",
        "function Hash-Password($Password) {\n"
        "    $md5 = [System.Security.Cryptography.MD5]::Create()  # expect\n"
        "    $md5.ComputeHash([Text.Encoding]::UTF8.GetBytes($Password))\n"
        "}\n",
    ),
    good(
        "scripts/Get-Checksum.ps1",
        "function Get-Checksum($Path) {\n    Get-FileHash -Path $Path -Algorithm MD5\n}\n",
    ),
]

_RANDOM_NEW = [
    bad(
        "src/Auth/Tokens.cs",
        "class Tokens {\n  static int ResetToken() => new Random().Next();  // expect\n}\n",
    ),
    good(
        "src/Auth/Tokens.cs",
        "class Tokens {\n"
        "  static int ResetToken() => RandomNumberGenerator.GetInt32(int.MaxValue);\n"
        "  static int Jitter() => new Random().Next(100);\n"
        "}\n",
    ),
    bad(
        "app/auth/Tokens.scala",
        "object Tokens {\n"
        "  def resetToken(): String = Random.alphanumeric.take(32).mkString  // expect\n"
        "}\n",
    ),
    good(
        "app/auth/Tokens.scala",
        "object Tokens {\n  def jitter(): Int = Random.nextInt(100)\n}\n",
    ),
    bad(
        "src/main/groovy/Tokens.groovy",
        "def resetToken() {\n    new Random().nextLong()  // expect\n}\n",
    ),
    good(
        "src/main/groovy/Tokens.groovy",
        "def resetToken() {\n    new SecureRandom().nextLong()\n}\n",
    ),
    bad(
        "src/token.c",
        "long session_token(void) {\n    return random();  // expect\n}\n",
    ),
    good(
        "src/token.c",
        "long backoff_jitter(void) {\n    return random() % 100;\n}\n",
    ),
    bad(
        "src/token.cpp",
        "unsigned sessionToken() {\n    std::mt19937 gen(42);  // expect\n    return gen();\n}\n",
    ),
    good(
        "src/token.cpp",
        "unsigned jitter() {\n    std::mt19937 gen(42);\n    return gen() % 100;\n}\n",
    ),
    bad(
        "Sources/Token.m",
        "long SessionToken(void) {\n    return rand();  // expect\n}\n",
    ),
    good(
        "Sources/Token.m",
        "uint32_t SessionToken(void) {\n    return arc4random();\n}\n",
    ),
    bad(
        "lib/tokens.dart",
        "int resetToken() => Random().nextInt(1 << 32);  // expect\n",
    ),
    good(
        "lib/tokens.dart",
        "int resetToken() => Random.secure().nextInt(1 << 32);\n",
    ),
    bad(
        "src/Tokens.php",
        "<?php\nfunction reset_token() {\n    return mt_rand();  // expect\n}\n",
    ),
    good(
        "src/Tokens.php",
        "<?php\nfunction reset_token() {\n    return bin2hex(random_bytes(16));\n}\n",
    ),
    bad(
        "app/models/invite.rb",
        "class Invite\n  def token = rand(10**12).to_s  # expect\nend\n",
    ),
    good(
        "app/models/invite.rb",
        "class Invite\n  def token = SecureRandom.hex(16)\nend\n",
    ),
    bad(
        "lib/Tokens.pm",
        "sub reset_token {\n    return int(rand(1_000_000));  # expect\n}\n",
    ),
    good(
        "lib/Tokens.pm",
        "sub jitter {\n    return int(rand(100));\n}\n",
    ),
    bad(
        "src/tokens.lua",
        "local function session_token()\n  return math.random(1e9)  -- expect\nend\n",
    ),
    good(
        "src/tokens.lua",
        "local function jitter()\n  return math.random(100)\nend\n",
    ),
    bad(
        "R/tokens.R",
        "reset_token <- function() {\n"
        '  paste(sample(letters, 16, replace = TRUE), collapse = "")  # expect\n'
        "}\n",
    ),
    good(
        "R/tokens.R",
        "pick_rows <- function(df) {\n  df[sample(nrow(df), 10), ]\n}\n",
    ),
    bad(
        "lib/shop/tokens.ex",
        "defmodule Shop.Tokens do\n"
        "  def reset_token, do: :rand.uniform(1_000_000_000)  # expect\n"
        "end\n",
    ),
    good(
        "lib/shop/tokens.ex",
        "defmodule Shop.Tokens do\n"
        "  def reset_token, do: :crypto.strong_rand_bytes(16) |> Base.encode16()\n"
        "end\n",
    ),
    bad(
        "scripts/New-ResetToken.ps1",
        "function New-ResetToken {\n    Get-Random -Minimum 100000 -Maximum 999999  # expect\n}\n",
    ),
    good(
        "scripts/Get-Jitter.ps1",
        "function Get-Jitter {\n    Get-Random -Maximum 100\n}\n",
    ),
]

_TMP_NEW = [
    bad(
        "app/export/Report.scala",
        'object Report {\n  def out() = new FileWriter("/tmp/report.csv")  // expect\n}\n',
    ),
    good(
        "app/export/Report.scala",
        'object Report {\n  def out() = java.nio.file.Files.createTempFile("report", ".csv")\n}\n',
    ),
    bad(
        "src/main/groovy/Report.groovy",
        'def out() {\n    new File("/tmp/report.csv")  // expect\n}\n',
    ),
    good(
        "src/main/groovy/Report.groovy",
        'def out() {\n    File.createTempFile("report", ".csv")\n}\n',
    ),
    bad(
        "src/Export/Report.cs",
        "class Report {\n"
        '  void Save(string csv) => File.WriteAllText("/tmp/report.csv", csv);  // expect\n'
        "}\n",
    ),
    good(
        "src/Export/Report.cs",
        "class Report {\n"
        "  void Save(string csv) => File.WriteAllText(Path.GetTempFileName(), csv);\n"
        "}\n",
    ),
    bad(
        "src/report.c",
        'FILE *report(void) {\n    return fopen("/tmp/report.csv", "w");  // expect\n}\n',
    ),
    bad(
        "src/report.c",
        "char *report_name(void) {\n    return tmpnam(NULL);  // expect\n}\n",
        note="tmpnam returns a name another process can create first.",
    ),
    good(
        "src/report.c",
        "FILE *report(void) {\n    return tmpfile();\n}\n",
    ),
    bad(
        "src/report.cpp",
        "std::ofstream report() {\n"
        '    int fd = open("/tmp/report.csv", O_WRONLY | O_CREAT, 0600);  // expect\n'
        "    return std::ofstream(fd_path(fd));\n"
        "}\n",
    ),
    good(
        "src/report.cpp",
        'int report() {\n    char name[] = "/tmp/reportXXXXXX";\n    return mkstemp(name);\n}\n',
    ),
    bad(
        "Sources/Report.m",
        'FILE *Report(void) {\n    return fopen("/tmp/report.csv", "w");  // expect\n}\n',
    ),
    good(
        "Sources/Report.m",
        "FILE *Report(void) {\n    return tmpfile();\n}\n",
    ),
    bad(
        "Sources/Export/Report.swift",
        'func reportURL() -> URL {\n    URL(fileURLWithPath: "/tmp/report.csv")  // expect\n}\n',
    ),
    good(
        "Sources/Export/Report.swift",
        "func reportURL() -> URL {\n"
        "    FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)\n"
        "}\n",
    ),
    bad(
        "lib/report.dart",
        "File reportFile() => File('/tmp/report.csv');  // expect\n",
    ),
    good(
        "lib/report.dart",
        "Future<Directory> reportDir() => Directory.systemTemp.createTemp('report');\n",
    ),
    bad(
        "src/Report.php",
        "<?php\n"
        "function save($csv) {\n"
        "    file_put_contents('/tmp/report.csv', $csv);  // expect\n"
        "}\n",
    ),
    good(
        "src/Report.php",
        "<?php\n"
        "function save($csv) {\n"
        "    file_put_contents(tempnam(sys_get_temp_dir(), 'report'), $csv);\n"
        "}\n",
    ),
    bad(
        "lib/report.rb",
        'def save(csv)\n  File.write("/tmp/report.csv", csv)  # expect\nend\n',
    ),
    good(
        "lib/report.rb",
        'def save(csv)\n  Tempfile.create("report") { |f| f.write(csv) }\nend\n',
    ),
    bad(
        "lib/Report.pm",
        "sub save {\n    open(my $fh, '>', '/tmp/report.csv') or die;  # expect\n}\n",
    ),
    good(
        "lib/Report.pm",
        "sub save {\n    my ($fh, $name) = File::Temp::tempfile();\n}\n",
    ),
    bad(
        "src/report.lua",
        "local function save(csv)\n"
        '  local f = io.open("/tmp/report.csv", "w")  -- expect\n'
        "  f:write(csv)\n"
        "end\n",
    ),
    good(
        "src/report.lua",
        "local function save(csv)\n  local f = io.tmpfile()\n  f:write(csv)\nend\n",
    ),
    bad(
        "lib/shop/report.ex",
        "defmodule Shop.Report do\n"
        '  def save(csv), do: File.write!("/tmp/report.csv", csv)  # expect\n'
        "end\n",
    ),
    good(
        "lib/shop/report.ex",
        "defmodule Shop.Report do\n"
        "  def save(csv), do: File.write!(Path.join(System.tmp_dir!(), unique_name()), csv)\n"
        "end\n",
    ),
]

_PATH_NEW = [
    bad(
        "app/controllers/Files.scala",
        "class Files {\n"
        "  def get(req: HttpServletRequest) =\n"
        '    new File(Root, req.getParameter("name"))  // expect\n'
        "}\n",
    ),
    good(
        "app/controllers/Files.scala",
        "class Files {\n"
        "  def get(req: HttpServletRequest) =\n"
        '    new File(Root, FilenameUtils.getName(req.getParameter("name")))\n'
        "}\n",
    ),
    bad(
        "src/main/groovy/Files.groovy",
        "def get(HttpServletRequest req) {\n"
        '    new File(ROOT, req.getParameter("name"))  // expect\n'
        "}\n",
    ),
    good(
        "src/main/groovy/Files.groovy",
        "def get(HttpServletRequest req) {\n"
        '    new File(ROOT, FilenameUtils.getName(req.getParameter("name")))\n'
        "}\n",
    ),
    bad(
        "src/Web/FilesController.cs",
        "class FilesController : Controller {\n"
        "  public IActionResult Get() =>\n"
        '    PhysicalFile(Path.Combine(Root, Request.Query["name"]), "text/plain");  // expect\n'
        "}\n",
    ),
    good(
        "src/Web/FilesController.cs",
        "class FilesController : Controller {\n"
        "  public IActionResult Get() =>\n"
        '    PhysicalFile(Path.Combine(Root, Path.GetFileName(Request.Query["name"])), '
        '"text/plain");\n'
        "}\n",
    ),
    bad(
        "public/download.php",
        "<?php\nreadfile(__DIR__ . '/files/' . $_GET['name']);  // expect\n",
    ),
    good(
        "public/download.php",
        "<?php\nreadfile(__DIR__ . '/files/' . basename($_GET['name']));\n",
    ),
    bad(
        "app/controllers/files_controller.rb",
        "class FilesController < ApplicationController\n"
        "  def show\n"
        "    send_file Rails.root.join('files', params[:name])  # expect\n"
        "  end\n"
        "end\n",
    ),
    good(
        "app/controllers/files_controller.rb",
        "class FilesController < ApplicationController\n"
        "  def show\n"
        "    send_file Rails.root.join('files', File.basename(params[:name]))\n"
        "  end\n"
        "end\n",
    ),
    bad(
        "lib/shop_web/controllers/file_controller.ex",
        "defmodule ShopWeb.FileController do\n"
        '  def show(conn, _), do: send_file(conn, 200, Path.join(@root, conn.params["name"]))'
        "  # expect\n"
        "end\n",
    ),
    good(
        "lib/shop_web/controllers/file_controller.ex",
        "defmodule ShopWeb.FileController do\n"
        '  def show(conn, _), do: send_file(conn, 200, Path.join(@root, "index.html"))\n'
        "end\n",
    ),
]

_NEW_EXAMPLES = {
    "security/sql-interpolation": _SQL_NEW,
    "security/shell-injection": _SHELL_NEW,
    "security/eval": _EVAL_NEW,
    "security/unsafe-deserialization": _DESER_NEW,
    "security/tls-verification-disabled": _TLS_NEW,
    "security/jwt-verification-disabled": _JWT_NEW,
    "security/xml-external-entities": _XXE,
    "security/world-writable": _WW_NEW,
    "security/archive-extraction": _ARCHIVE_NEW,
    "security/xss-sink": _XSS_NEW,
    "security/csrf-disabled": _CSRF_NEW,
    "security/insecure-cookie": _COOKIE_NEW,
    "security/permissive-cors": _CORS_NEW,
    "security/debug-enabled": _DEBUG_NEW,
    "security/weak-hash": _WEAK_HASH_NEW,
    "security/insecure-random": _RANDOM_NEW,
    "security/insecure-tempfile": _TMP_NEW,
    "security/request-path-traversal": _PATH_NEW,
}
for _rule, _added in _NEW_EXAMPLES.items():
    EXAMPLES[_rule] = [*EXAMPLES.get(_rule, []), *_added]
