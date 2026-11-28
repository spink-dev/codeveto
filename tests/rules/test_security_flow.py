"""The security pack's request-flow rules and the JVM sinks of ``security/eval``.

``ssrf``, ``open-redirect``, ``nosql-injection``, ``mass-assignment`` and
``template-injection`` follow a request value into a sink, directly or
through a binding in the same scope (the helper ``request-path-traversal``
shares). Each bad case must be reported by its rule; each good case pins a
precision guard. The engine tests run real old/new pairs, since anchoring and
evidence only matter there.
"""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()


def _review(path: str, new: str, old: str | None = None) -> EngineResult:
    changeset = Changeset(
        "range", None, None, None, None, "base", files=(FileChange.from_texts(path, old, new),)
    )
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule-")], result.issues
    return result


def _hits(path: str, new: str, old: str | None = None) -> list[tuple[str, int | None, str]]:
    return [
        (f.rule.removeprefix("security/"), f.line, str(f.severity))
        for f in _review(path, new, old).findings
        if f.rule.startswith("security/")
    ]


def _rules(path: str, new: str) -> set[str]:
    return {rule for rule, _, _ in _hits(path, new)}


def _partial(result: EngineResult) -> bool:
    return any(str(c.status) in ("partial", "CoverageStatus.PARTIAL") for c in result.coverage)


BAD = [
    (
        "ssrf",
        "app/v.py",
        "import requests\n"
        "from flask import request\n"
        "\n"
        "def f():\n"
        '    resp = requests.get(request.args["url"], timeout=5)\n',
    ),
    (
        "ssrf",
        "app/v.py",
        "import requests\n"
        "from flask import request\n"
        "\n"
        "def f():\n"
        '    u = request.args.get("u")\n'
        "    return requests.post(u, json={})\n",
    ),
    (
        "ssrf",
        "app/v.py",
        "import httpx\n"
        "\n"
        "async def f(request):\n"
        "    async with httpx.AsyncClient() as client:\n"
        '        r = await client.get(url=request.query_params["u"])\n',
    ),
    (
        "ssrf",
        "app/v.py",
        "from urllib.request import urlopen\n"
        "\n"
        "def f(request):\n"
        '    return urlopen(request.GET["feed"]).read()\n',
    ),
    (
        "ssrf",
        "app/v.py",
        "import requests\n"
        "\n"
        "def f(request):\n"
        '    resp = requests.get("https://" + request.args["host"] + "/x")\n',
    ),
    (
        "ssrf",
        "src/a.js",
        "app.get('/p', async (req, res) => {\n"
        "  const target = req.query.target;\n"
        "  const r = await fetch(target);\n"
        "});\n",
    ),
    (
        "ssrf",
        "src/a.js",
        "app.get('/p', async (req, res) => {\n"
        "  await axios({ method: 'get', url: req.body.url });\n"
        "});\n",
    ),
    (
        "ssrf",
        "src/a.js",
        "app.get('/p', async (req, res) => {\n"
        "  const r = await fetch(`https://${req.query.host}/x`);\n"
        "});\n",
    ),
    (
        "ssrf",
        "app/api/route.ts",
        "export async function GET(request: NextRequest) {\n"
        "  const url = request.nextUrl.searchParams.get('url');\n"
        "  const r = await fetch(url!);\n"
        "  return r;\n"
        "}\n",
    ),
    (
        "ssrf",
        "src/a.ts",
        "app.get('/p', async (c) => {\n  const r = await fetch(c.req.query('u'));\n});\n",
    ),
    (
        "ssrf",
        "main.go",
        "package main\n"
        "\n"
        "func h(w http.ResponseWriter, r *http.Request) {\n"
        '\tresp, err := http.Get(r.URL.Query().Get("url"))\n'
        "\t_ = resp\n"
        "\t_ = err\n"
        "}\n",
    ),
    (
        "ssrf",
        "main.go",
        "package main\n"
        "\n"
        "func h(c echo.Context) error {\n"
        '\tu := c.QueryParam("u")\n'
        '\treq, _ := http.NewRequest("GET", u, nil)\n'
        "\t_ = req\n"
        "\treturn nil\n"
        "}\n",
    ),
    (
        "ssrf",
        "src/main/java/A.java",
        "class A {\n"
        "  String f(HttpServletRequest request) {\n"
        '    return restTemplate.getForObject(request.getParameter("url"), String.class);\n'
        "  }\n"
        "}\n",
    ),
    (
        "ssrf",
        "src/main/java/A.java",
        "class A {\n"
        "  void f(HttpServletRequest request) throws Exception {\n"
        '    URL u = new URL(request.getParameter("url"));\n'
        "    u.openConnection().connect();\n"
        "  }\n"
        "}\n",
    ),
    (
        "ssrf",
        "src/main/kotlin/A.kt",
        "fun f(call: ApplicationCall) {\n"
        '    val u = call.parameters["u"]\n'
        "    val doc = Jsoup.connect(u).get()\n"
        "}\n",
    ),
    (
        "open-redirect",
        "app/v.py",
        "from flask import redirect, request\n"
        "\n"
        "def f():\n"
        '    return redirect(request.args.get("next"))\n',
    ),
    (
        "open-redirect",
        "app/v.py",
        "from flask import redirect, request, url_for\n"
        "\n"
        "def f():\n"
        '    return redirect(request.args.get("next") or url_for("index"))\n',
    ),
    (
        "open-redirect",
        "app/v.py",
        "def f(request):\n"
        '    target = request.POST.get("next", "/")\n'
        "    return HttpResponseRedirect(target)\n",
    ),
    (
        "open-redirect",
        "src/a.js",
        "app.get('/l', (req, res) => {\n  res.redirect(req.query.returnTo);\n});\n",
    ),
    (
        "open-redirect",
        "src/a.js",
        "app.get('/l', (req, res) => {\n  res.redirect(302, req.query.returnTo);\n});\n",
    ),
    (
        "open-redirect",
        "src/login.ts",
        "const params = new URLSearchParams(window.location.search);\n"
        "export function done() {\n"
        "  window.location.href = params.get('next');\n"
        "}\n",
    ),
    (
        "open-redirect",
        "src/login.ts",
        "export function done() {\n"
        "  const next = new URLSearchParams(location.search).get('next');\n"
        "  location.assign(next);\n"
        "}\n",
    ),
    (
        "open-redirect",
        "app/login/page.tsx",
        "import { redirect } from 'next/navigation';\n"
        "export default function P({ searchParams }) {\n"
        "  redirect(searchParams.get('next'));\n"
        "}\n",
    ),
    (
        "open-redirect",
        "middleware.ts",
        "export function middleware(request) {\n"
        "  const to = request.nextUrl.searchParams.get('to');\n"
        "  return NextResponse.redirect(new URL(to, request.url));\n"
        "}\n",
    ),
    (
        "open-redirect",
        "main.go",
        "package main\n"
        "\n"
        "func h(w http.ResponseWriter, r *http.Request) {\n"
        '\thttp.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)\n'
        "}\n",
    ),
    (
        "open-redirect",
        "main.go",
        "package main\n"
        "\n"
        "func h(c *gin.Context) {\n"
        '\tc.Redirect(http.StatusFound, c.Query("next"))\n'
        "}\n",
    ),
    (
        "open-redirect",
        "src/main/java/A.java",
        "class A {\n"
        "  void f(HttpServletRequest request, HttpServletResponse response)"
        " throws IOException {\n"
        '    response.sendRedirect(request.getParameter("url"));\n'
        "  }\n"
        "}\n",
    ),
    (
        "open-redirect",
        "src/main/java/A.java",
        "class A {\n"
        "  String f(HttpServletRequest request) {\n"
        '    String next = request.getParameter("next");\n'
        '    return "redirect:" + next;\n'
        "  }\n"
        "}\n",
    ),
    (
        "open-redirect",
        "src/main/kotlin/A.kt",
        "class A {\n"
        "  fun f(request: HttpServletRequest): String {\n"
        '    val next = request.getParameter("next")\n'
        '    return "redirect:$next"\n'
        "  }\n"
        "}\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "app.post('/login', async (req, res) => {\n"
        "  const user = await User.findOne({ email: req.body.email, password:"
        " req.body.password });\n"
        "});\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "app.get('/u', async (req, res) => {\n  res.json(await User.find(req.query));\n});\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "app.post('/login', async (req, res) => {\n"
        "  const { email } = req.body;\n"
        "  const user = await users.findOne({ email });\n"
        "});\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "function f(db, age) {\n"
        "  return db.collection('u').find({ $where: `this.age > ${age}` });\n"
        "}\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "function f(db, age) {\n"
        "  const code = 'this.age > ' + age;\n"
        "  return db.collection('u').find({ '$where': code });\n"
        "}\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "function f(db, field) {\n"
        "  return db.c.aggregate([{ $addFields: { x: { $function: { body:"
        " 'function(a) { return a.' + field + ' }', args: ['$a'], lang: 'js' } } } }]);\n"
        "}\n",
    ),
    (
        "nosql-injection",
        "app/a.py",
        'def f(db, age):\n    return db.users.find({"$where": f"this.age > {age}"})\n',
    ),
    (
        "nosql-injection",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(db):\n"
        '    return db.users.find_one({"email": request.json["email"], "pw":'
        ' request.json["pw"]})\n',
    ),
    (
        "nosql-injection",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(db):\n"
        "    return list(db.users.find(request.args.to_dict()))\n",
    ),
    (
        "nosql-injection",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(db):\n"
        "    q = request.get_json()\n"
        "    return db.users.find_one(q)\n",
    ),
    (
        "nosql-injection",
        "app/a.py",
        "from bson.code import Code\n"
        "\n"
        "def f(db, key):\n"
        '    return db.c.map_reduce(Code("function() { emit(this." + key + ",'
        ' 1) }"), REDUCE, "out")\n',
    ),
    (
        "mass-assignment",
        "src/a.ts",
        "export async function PUT(req, res) {\n"
        "  await prisma.user.update({ where: { id }, data: req.body });\n"
        "}\n",
    ),
    (
        "mass-assignment",
        "src/a.ts",
        "app.post('/u', async (req, res) => {\n"
        "  await prisma.user.create({ data: { ...req.body, ownerId:"
        " res.locals.user.id } });\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.post('/u', async (req, res) => {\n  const u = await User.create(req.body);\n});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.post('/u', async (req, res) => {\n"
        "  const body = req.body;\n"
        "  const u = new User(body);\n"
        "  await u.save();\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.put('/u/:id', async (req, res) => {\n"
        "  await User.findByIdAndUpdate(req.params.id, req.body);\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.put('/u/:id', async (req, res) => {\n"
        "  Object.assign(user, req.body);\n"
        "  await user.save();\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.put('/u/:id', async (req, res) => {\n"
        "  const { id, ...rest } = req.body;\n"
        "  await repo.update(id, rest);\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f():\n"
        "    user = User(**request.get_json())\n"
        "    db.session.add(user)\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "def f(request):\n    Item.objects.create(**request.POST.dict())\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(id):\n"
        "    data = request.json\n"
        "    User.query.filter_by(id=id).update(data)\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(user):\n"
        "    for k, v in request.json.items():\n"
        "        setattr(user, k, v)\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(user):\n"
        "    data = request.get_json()\n"
        "    for key, value in data.items():\n"
        "        setattr(user, key, value)\n",
    ),
    (
        "template-injection",
        "app/v.py",
        "from flask import render_template_string\n"
        "\n"
        "def f(name):\n"
        '    return render_template_string(f"<h1>Hello {name}</h1>")\n',
    ),
    (
        "template-injection",
        "app/v.py",
        "from flask import request, render_template_string\n"
        "\n"
        "def f():\n"
        '    return render_template_string(request.args["tpl"])\n',
    ),
    (
        "template-injection",
        "app/v.py",
        "from jinja2 import Template\n"
        "\n"
        "def f(name):\n"
        '    src = "Hello " + name\n'
        "    return Template(src).render()\n",
    ),
    (
        "template-injection",
        "app/v.py",
        "from jinja2 import Environment\n"
        "env = Environment()\n"
        "\n"
        "def f(src):\n"
        "    return env.from_string(src).render()\n",
    ),
    (
        "template-injection",
        "app/v.py",
        "from django import template\n"
        "\n"
        "def f(request):\n"
        '    return template.Template("Hi " +'
        ' request.GET["n"]).render(template.Context())\n',
    ),
    (
        "template-injection",
        "src/a.js",
        "app.post('/r', (req, res) => {\n"
        "  const html = ejs.render(req.body.template, { user });\n"
        "});\n",
    ),
    (
        "template-injection",
        "src/a.js",
        "function f(name) {\n  return pug.render('p Hello ' + name);\n}\n",
    ),
    (
        "template-injection",
        "main.go",
        "package main\n"
        "\n"
        'import "html/template"\n'
        "\n"
        "func h(w http.ResponseWriter, r *http.Request) {\n"
        '\tt, _ := template.New("x").Parse("<p>" + r.FormValue("n") + "</p>")\n'
        "\t_ = t\n"
        "}\n",
    ),
    (
        "template-injection",
        "src/main/java/A.java",
        "class A {\n"
        "  void f(HttpServletRequest request, Writer w) {\n"
        '    Velocity.evaluate(context, w, "tag", request.getParameter("t"));\n'
        "  }\n"
        "}\n",
    ),
    (
        "template-injection",
        "src/main/java/A.java",
        "import freemarker.template.Template;\n"
        "class A {\n"
        "  void f(String name) throws Exception {\n"
        '    Template t = new Template("x", new StringReader("Hi " + name), cfg);\n'
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "import org.springframework.expression.ExpressionParser;\n"
        "class A {\n"
        "  Object f(HttpServletRequest request) {\n"
        "    ExpressionParser parser = new SpelExpressionParser();\n"
        '    return parser.parseExpression(request.getParameter("expr")).getValue(ctx);\n'
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "import org.springframework.expression.ExpressionParser;\n"
        "class A {\n"
        "  Object f(String expr) {\n"
        "    return parser.parseExpression(expr).getValue(ctx);\n"
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "class A {\n"
        "  Object f(String name) throws Exception {\n"
        '    return Ognl.getValue("user." + name, ctx, root);\n'
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "class A {\n"
        "  Object f(HttpServletRequest req) {\n"
        '    String e = req.getParameter("e");\n'
        "    return MVEL.eval(e, vars);\n"
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "class A {\n"
        "  Object f(String code) throws Exception {\n"
        '    ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");\n'
        '    return engine.eval("var x = " + code);\n'
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/kotlin/A.kt",
        "fun f(call: ApplicationCall) {\n"
        "    val shell = GroovyShell()\n"
        '    shell.evaluate(call.parameters["script"])\n'
        "}\n",
    ),
    (
        "template-injection",
        "src/main/java/com/acme/A.java",
        "class A {\n"
        "  void f(HttpServletRequest request, Writer w) {\n"
        '    Velocity.evaluate(context, w, "tag", request.getParameter("t"));\n'
        "  }\n"
        "}\n",
    ),
    (
        "template-injection",
        "src/main/java/com/acme/A.java",
        "class A {\n"
        "  void f(String t, Writer w) {\n"
        "    GroovyShell g;\n"
        '    velocityEngine.evaluate(context, w, "tag", t);\n'
        "  }\n"
        "}\n",
    ),
]


GOOD = [
    (
        "ssrf",
        "app/v.py",
        "import requests\n"
        "\n"
        "def f(request):\n"
        "    resp = requests.get(f\"https://api.github.com/users/{request.args['"
        "user']}\", timeout=5)\n",
    ),
    (
        "ssrf",
        "app/v.py",
        "import requests\n"
        'BASE = "https://x"\n'
        "def f(request):\n"
        '    resp = requests.get(BASE + "/users/" + request.args["u"])\n',
    ),
    (
        "ssrf",
        "app/v.py",
        "import requests\n"
        "\n"
        "def f(request):\n"
        '    u = request.args["u"]\n'
        "    if urlparse(u).hostname not in ALLOWED_HOSTS:\n"
        "        abort(400)\n"
        "    return requests.get(u)\n",
    ),
    (
        "ssrf",
        "app/v.py",
        "import requests\n\ndef f(request):\n    return requests.get(API, params=request.args)\n",
    ),
    (
        "ssrf",
        "app/v.py",
        "from flask import session, request\n"
        "import requests\n"
        "\n"
        "def f():\n"
        '    return session.get(request.args["k"])\n',
    ),
    (
        "ssrf",
        "src/a.js",
        "app.get('/p', async (req, res) => {\n"
        "  await axios({ url: API, params: req.query });\n"
        "});\n",
    ),
    (
        "ssrf",
        "src/a.js",
        "app.get('/p', async (req, res) => {\n"
        "  const r = await fetch(`${API_BASE}/items/${req.params.id}`);\n"
        "});\n",
    ),
    (
        "ssrf",
        "main.go",
        "package main\n"
        "\n"
        "func h(w http.ResponseWriter, r *http.Request) {\n"
        '\tresp, _ := http.Get(fmt.Sprintf("https://api.example.com/u/%s",'
        ' r.FormValue("id")))\n'
        "\t_ = resp\n"
        "}\n",
    ),
    (
        "open-redirect",
        "app/v.py",
        "def f(request):\n"
        '    nxt = request.args.get("next", "/")\n'
        "    if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.host}):\n"
        '        nxt = "/"\n'
        "    return redirect(nxt)\n",
    ),
    (
        "open-redirect",
        "app/v.py",
        "def f(request):\n"
        '    if not is_safe_url(request.GET["next"]):\n'
        "        raise Http404\n"
        '    return HttpResponseRedirect(request.GET["next"])\n',
    ),
    (
        "open-redirect",
        "app/v.py",
        'def f(request):\n    return redirect(url_for("user", id=request.args["id"]))\n',
    ),
    (
        "open-redirect",
        "app/v.py",
        'def f(request):\n    return redirect("/users/" + request.args["id"])\n',
    ),
    (
        "open-redirect",
        "src/a.js",
        "app.get('/l', (req, res) => {\n  res.redirect('/dashboard');\n});\n",
    ),
    (
        "open-redirect",
        "src/a.js",
        "app.get('/l', (req, res) => {\n  res.redirect(`/users/${req.params.id}`);\n});\n",
    ),
    (
        "open-redirect",
        "src/a.js",
        "app.get('/l', (req, res) => {\n"
        "  const t = req.query.t;\n"
        "  if (!isSafeRedirect(t)) {\n"
        "    return res.redirect('/');\n"
        "  }\n"
        "  res.redirect(t);\n"
        "});\n",
    ),
    (
        "open-redirect",
        "src/a.js",
        "app.get('/l', (req, res) => {\n"
        "  const t = String(req.query.t);\n"
        "  res.redirect(t.startsWith('/') && !t.startsWith('//') ? t : '/');\n"
        "});\n",
    ),
    (
        "open-redirect",
        "main.go",
        "package main\n"
        "\n"
        "func h(w http.ResponseWriter, r *http.Request) {\n"
        "\thttp.Redirect(w, r,"
        ' "/login?next="+url.QueryEscape(r.URL.Query().Get("next")), http.StatusFound)\n'
        "}\n",
    ),
    (
        "open-redirect",
        "src/main/java/A.java",
        "class A {\n"
        "  String f(HttpServletRequest request) {\n"
        '    return "redirect:/users/" + request.getParameter("id");\n'
        "  }\n"
        "}\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "app.post('/login', async (req, res) => {\n"
        "  const user = await User.findOne({ email: String(req.body.email) });\n"
        "});\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "app.post('/login', async (req, res) => {\n"
        "  const user = await User.findOne({ email: { $eq: req.body.email } });\n"
        "});\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "app.get('/u/:id', async (req, res) => {\n"
        "  const user = await User.findOne({ _id: req.params.id });\n"
        "});\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "app.post('/login', async (req, res) => {\n"
        "  const user = await User.findOne({ where: { email: req.body.email } });\n"
        "});\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "function f(items, req) {\n  return items.find((i) => i.id === req.query.id);\n}\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "mongoose.set('sanitizeFilter', true);\n"
        "app.post('/login', async (req, res) => {\n"
        "  await User.findOne({ email: req.body.email });\n"
        "});\n",
    ),
    (
        "nosql-injection",
        "src/a.js",
        "function f(db) {\n  return db.collection('u').find({ $where: 'this.a > this.b' });\n}\n",
    ),
    (
        "nosql-injection",
        "app/a.py",
        'def f(db, age):\n    return db.users.find({"age": {"$gt": int(age)}})\n',
    ),
    (
        "nosql-injection",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(db):\n"
        '    return db.users.find_one({"email": request.args["email"]})\n',
    ),
    (
        "nosql-injection",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(db):\n"
        '    return db.users.find_one({"email": str(request.json["email"])})\n',
    ),
    (
        "nosql-injection",
        "app/a.py",
        'def f(s, request):\n    return s.find(request.json["needle"])\n',
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.put('/u/:id', async (req, res) => {\n"
        "  const { name, bio } = req.body;\n"
        "  await prisma.user.update({ where: { id }, data: { name, bio } });\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.post('/u', async (req, res) => {\n"
        "  const data = UserSchema.parse(req.body);\n"
        "  await User.create(data);\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.post('/u', async (req, res) => {\n  const copy = Object.assign({}, req.body);\n});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.post('/hook', (req, res) => {\n"
        "  const sig = crypto.createHmac('sha256',"
        " SECRET).update(req.body).digest('hex');\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.post('/f', (req, res) => {\n  const p = new URLSearchParams(req.body);\n});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.post('/f', (req, res) => {\n  res.set(req.body);\n});\n",
    ),
    (
        "mass-assignment",
        "src/a.js",
        "app.post('/u', async (req, res) => {\n"
        "  await User.create({ name: req.body.name });\n"
        "});\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "from flask import request\n"
        "\n"
        "def f(user):\n"
        "    data = UserUpdate.model_validate(request.get_json())\n"
        "    user.name = data.name\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "from flask import request\n\ndef f():\n    return User(name=request.json['name'])\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "from flask import request\n\ndef f(params):\n    params.update(request.json)\n",
    ),
    (
        "mass-assignment",
        "app/a.py",
        "import hashlib\n\ndef f(request):\n    h = hashlib.sha256()\n    h.update(request.data)\n",
    ),
    (
        "template-injection",
        "app/v.py",
        "from flask import render_template_string\n"
        "\n"
        "def f(name):\n"
        '    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)\n',
    ),
    (
        "template-injection",
        "app/v.py",
        "from jinja2 import Template\n"
        "\n"
        "def f(path):\n"
        "    return Template(open(path).read()).render()\n",
    ),
    (
        "template-injection",
        "app/v.py",
        "from string import Template\n\ndef f(s):\n    return Template(s).substitute(x=1)\n",
    ),
    (
        "template-injection",
        "app/v.py",
        "from jinja2.sandbox import SandboxedEnvironment\n"
        "env = SandboxedEnvironment()\n"
        "\n"
        "def f(src):\n"
        "    return env.from_string(src).render()\n",
    ),
    (
        "template-injection",
        "src/a.js",
        "app.post('/r', (req, res) => {\n"
        "  const html = ejs.render(PAGE_TEMPLATE, { user: req.body.name });\n"
        "});\n",
    ),
    (
        "template-injection",
        "src/a.js",
        "function f(p) {\n  return Handlebars.compile(fs.readFileSync(p, 'utf8'));\n}\n",
    ),
    (
        "template-injection",
        "main.go",
        "package main\n"
        "\n"
        'import "html/template"\n'
        "\n"
        "const page = `<p>{{.}}</p>`\n"
        "\n"
        'var t = template.Must(template.New("x").Parse(page))\n',
    ),
    (
        "eval",
        "src/main/java/A.java",
        "class A {\n"
        "  void f(HttpServletRequest request, Writer w) {\n"
        '    Velocity.evaluate(context, w, "tag", request.getParameter("t"));\n'
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "import org.springframework.expression.ExpressionParser;\n"
        "class A {\n"
        "  Object f() {\n"
        '    return parser.parseExpression("#root.name").getValue(ctx);\n'
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "class A {\n"
        "  void f(HttpServletRequest request, Writer w) {\n"
        '    Velocity.evaluate(context, w, "tag", request.getParameter("t"));\n'
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "class A {\n"
        "  void f(String t, Writer w) {\n"
        "    GroovyShell g;\n"
        '    velocityEngine.evaluate(context, w, "tag", t);\n'
        "  }\n"
        "}\n",
    ),
    (
        "eval",
        "src/main/java/com/acme/A.java",
        "class A {\n  Object f(String e) {\n    return myParser.parseExpression(e);\n  }\n}\n",
    ),
]


@pytest.mark.parametrize(("rule", "path", "text"), BAD)
def test_request_flow_is_reported(rule: str, path: str, text: str) -> None:
    assert rule in _rules(path, text)


@pytest.mark.parametrize(("rule", "path", "text"), GOOD)
def test_precision_guard_stays_silent(rule: str, path: str, text: str) -> None:
    assert rule not in _rules(path, text)


# --- Severities ----------------------------------------------------------------------------------


def test_nosql_query_code_is_an_error_and_an_operator_value_a_warning() -> None:
    text = (
        "async function f(db, req, age) {\n"
        "  await db.c.find({ $where: `this.age > ${age}` });\n"
        "  await db.c.findOne({ token: req.body.token });\n"
        "}\n"
    )
    assert _hits("src/q.js", text) == [
        ("nosql-injection", 2, "error"),
        ("nosql-injection", 3, "warning"),
    ]


def test_template_from_a_parameter_is_a_warning_and_a_built_one_an_error() -> None:
    text = (
        "from jinja2 import Environment\n\nenv = Environment()\n\n\n"
        "def f(source, name):\n"
        "    env.from_string(source)\n"
        '    env.from_string("Hi " + name)\n'
    )
    assert _hits("app/t.py", text) == [
        ("template-injection", 7, "warning"),
        ("template-injection", 8, "error"),
    ]


def test_jvm_eval_of_a_parameter_is_a_warning_and_of_a_request_value_an_error() -> None:
    text = (
        "class A {\n"
        "  void f(ScriptEngine engine, String code, HttpServletRequest request)\n"
        "      throws Exception {\n"
        "    engine.eval(code);\n"
        '    engine.eval(request.getParameter("c"));\n'
        '    engine.eval("1 + 1");\n'
        "  }\n"
        "}\n"
    )
    assert _hits("src/main/java/A.java", text) == [("eval", 4, "warning"), ("eval", 5, "error")]


def test_velocity_belongs_to_template_injection_only() -> None:
    text = (
        "class A {\n"
        "  void f(HttpServletRequest request, Writer w, GroovyShell shell) {\n"
        '    Velocity.evaluate(context, w, "tag", request.getParameter("t"));\n'
        "  }\n"
        "}\n"
    )
    assert _hits("src/main/java/A.java", text) == [("template-injection", 3, "error")]


def test_flow_rules_are_warnings_in_tests() -> None:
    text = "def f(db):\n    db.c.find({'$where': 'this.a > ' + a})\n"
    assert _hits("tests/test_q.py", text) == [("nosql-injection", 2, "warning")]


# --- Scopes, validators and the shared helper ----------------------------------------------------


def test_a_validator_only_clears_names_in_its_own_scope() -> None:
    text = (
        "app.get('/a', (req, res) => {\n"
        "  const t = req.query.t;\n"
        "  if (!isSafeRedirect(t)) {\n"
        "    return res.redirect('/');\n"
        "  }\n"
        "  res.redirect(t);\n"
        "});\n"
        "app.get('/b', (req, res) => {\n"
        "  const t = req.query.t;\n"
        "  res.redirect(t);\n"
        "});\n"
    )
    assert _hits("src/r.js", text) == [("open-redirect", 10, "warning")]


def test_a_validator_after_the_sink_does_not_clear_it() -> None:
    text = (
        "import requests\n\n\ndef f(request):\n"
        '    u = request.args["u"]\n'
        "    requests.get(u)\n"
        "    if not is_safe_url(u):\n"
        "        raise ValueError(u)\n"
    )
    assert _hits("app/f.py", text) == [("ssrf", 6, "warning")]


def test_a_member_named_like_a_binding_is_not_looked_up() -> None:
    text = (
        "app.get('/a', async (req, res) => {\n"
        "  const url = req.query.url;\n"
        "  await fetch(config.url);\n"
        "});\n"
    )
    assert "ssrf" not in _rules("src/f.js", text)


def test_request_path_traversal_still_looks_up_members() -> None:
    text = (
        "const fs = require('fs');\n"
        "app.get('/f', (req, res) => {\n"
        "  const name = req.query.name;\n"
        "  res.send(fs.readFileSync(opts.name));\n"
        "});\n"
    )
    assert "request-path-traversal" in _rules("src/f.js", text)


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (
            "app/api/files/route.ts",
            "export async function GET(request: Request) {\n"
            "  const name = new URL(request.url).searchParams.get('name');\n"
            "  return new Response(await readFile(`uploads/${name}`));\n"
            "}\nimport { readFile } from 'fs/promises';\n",
        ),
        (
            "src/files.ts",
            "app.get('/f', async (c) => {\n"
            "  return c.body(await fs.promises.readFile(c.req.param('name')));\n"
            "});\n",
        ),
        (
            "internal/files/h.go",
            "package files\n\nfunc H(c echo.Context) error {\n"
            '\treturn c.File(c.QueryParam("f"))\n}\n',
        ),
    ],
)
def test_new_request_sources_reach_path_traversal(path: str, text: str) -> None:
    assert "request-path-traversal" in _rules(path, text)


# --- Engine: anchoring, evidence, partial coverage -----------------------------------------------


@pytest.mark.parametrize(
    ("path", "old", "new", "rule", "line"),
    [
        (
            "src/p.js",
            "app.get('/p', async (req, res) => {\n  const target = API_URL;\n"
            "  await fetch(target);\n});\n",
            "app.get('/p', async (req, res) => {\n  const target = req.query.target;\n"
            "  await fetch(target);\n});\n",
            "ssrf",
            2,
        ),
        (
            "app/a.py",
            'from flask import redirect, request\n\n\ndef f():\n    nxt = "/"\n'
            "    return redirect(nxt)\n",
            'from flask import redirect, request\n\n\ndef f():\n    nxt = request.args["next"]\n'
            "    return redirect(nxt)\n",
            "open-redirect",
            5,
        ),
        (
            "app/t.py",
            "from jinja2 import Template\n\n\ndef f(name):\n    src = 'Hi {{ n }}'\n"
            "    return Template(src).render(n=name)\n",
            "from jinja2 import Template\n\n\ndef f(name):\n    src = 'Hi ' + name\n"
            "    return Template(src).render(n=name)\n",
            "template-injection",
            5,
        ),
    ],
)
def test_changed_binding_of_an_unchanged_sink_is_reported_there(
    path: str, old: str, new: str, rule: str, line: int
) -> None:
    findings = [f for f in _review(path, new, old).findings if f.rule == f"security/{rule}"]
    assert [f.line for f in findings] == [line]
    assert "(sink on line" in findings[0].message


def test_reindented_flow_is_not_reported_again() -> None:
    old = "app.get('/l', (req, res) => {\n  res.redirect(req.query.to);\n});\n"
    new = (
        "app.get('/l', (req, res) => {\n  if (req.user) {\n"
        "    res.redirect(req.query.to);\n  }\n});\n"
    )
    assert _hits("src/l.js", new, old) == []


def test_changed_argument_is_reported_again() -> None:
    old = "app.get('/l', (req, res) => {\n  res.redirect(req.query.to);\n});\n"
    new = "app.get('/l', (req, res) => {\n  res.redirect(req.query.next);\n});\n"
    assert _hits("src/l.js", new, old) == [("open-redirect", 2, "warning")]


def test_evidence_names_the_sink_and_the_argument() -> None:
    text = "app.get('/p', async (req, res) => {\n  await fetch(req.query.u);\n});\n"
    (finding,) = [f for f in _review("src/p.js", text).findings if f.rule == "security/ssrf"]
    assert finding.evidence == "fetch: req.query.u"
    assert finding.message == "Request value used as the URL of fetch()"


def test_an_unreadable_model_write_is_partial_only_where_a_request_body_is_read() -> None:
    write = "function f(m) {\n  m.create({ run: () => {\n    done();\n  } });\n}\n"
    assert not _partial(_review("dist/bundle.js", "document.body.append(x);\n" + write))
    assert _partial(_review("src/users.js", "const b = req.body;\n" + write))


def test_an_unreadable_sink_call_makes_the_file_partial() -> None:
    text = (
        "app.get('/p', async (req, res) => {\n"
        "  await fetch({ run: () => {\n    done();\n  } });\n"
        "});\n"
    )
    assert _partial(_review("src/p.js", text))
