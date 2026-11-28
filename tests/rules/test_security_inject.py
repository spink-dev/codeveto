"""Bypasses of the security pack's injection rules (shell, eval, SQL, XSS, paths, JWT).

Each bad case is a variant a bypass probe found the 0.1 rules missing; each
good case pins the precision guard next to it. The engine tests run real
old/new pairs, since evidence and binding anchoring only matter there.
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


CP = "const cp = require('child_process');\n"

BAD = [
    # 2.1 computed values and TypeScript assertions (JS/TS/Go)
    ("eval", "src/calc.js", "function f(p) {\n  return eval(atob(p));\n}\n"),
    (
        "eval",
        "src/calc.js",
        "function f(p) {\n  return eval(Buffer.from(p, 'base64').toString());\n}\n",
    ),
    ("eval", "src/calc.js", "function f(req) {\n  return Function(decode(req.body))();\n}\n"),
    (
        "eval",
        "src/calc.ts",
        "export function f(code: unknown) {\n  return eval(code as string);\n}\n",
    ),
    (
        "eval",
        "src/calc.ts",
        "export function f(o: { code?: string }) {\n  return eval(o.code!);\n}\n",
    ),
    ("eval", "src/calc.js", "function f(x) {\n  return eval(String(x));\n}\n"),
    (
        "shell-injection",
        "cmd/app/main.go",
        'package main\n\nimport (\n\t"os/exec"\n\t"strings"\n)\n\nfunc f(args []string) {\n'
        '\texec.Command("sh", "-c", strings.Join(args, " ")).Run()\n}\n',
    ),
    ("shell-injection", "src/run.js", CP + "function f(a) {\n  cp.execSync(buildCommand(a));\n}\n"),
    (
        "shell-injection",
        "src/run.js",
        CP + "function f(b) {\n  cp.execSync(['git', 'checkout', b].join(' '));\n}\n",
    ),
    (
        "shell-injection",
        "src/run.ts",
        CP + "export function f(c: unknown) {\n  cp.execSync(c as string);\n}\n",
    ),
    # 2.2 a callback block ends the statement inside the call
    (
        "shell-injection",
        "src/x.js",
        CP + "function f(n) {\n  cp.exec('ls ' + n, (err, out) => {\n    if (err) throw err;\n"
        "  });\n}\n",
    ),
    (
        "shell-injection",
        "src/x.js",
        "const { exec } = require('child_process');\nfunction f(n) {\n"
        "  exec(`git log ${n}`, function (err, stdout) {\n    done(stdout);\n  });\n}\n",
    ),
    (
        "sql-interpolation",
        "src/db.js",
        "function f(conn, id) {\n"
        "  conn.query('SELECT * FROM users WHERE id = ' + id, function (err, rows) {\n"
        "    cb(rows);\n  });\n}\n",
    ),
    (
        "sql-interpolation",
        "src/db.ts",
        "export function f(db: any, name: string) {\n"
        "  db.all(`SELECT * FROM users WHERE name = '${name}'`, "
        "async (err: Error, rows: unknown[]) => {\n"
        "    await use(rows);\n  });\n}\n",
    ),
    # 2.5 template held in a constant or variable
    (
        "shell-injection",
        "app/h.py",
        "import os\n\nCMD = 'tar czf {out} {src}'\n\ndef f(out, src):\n"
        "    os.system(CMD.format(out=out, src=src))\n",
    ),
    (
        "sql-interpolation",
        "app/db.py",
        "QUERY = \"SELECT * FROM users WHERE name = '{name}'\"\n\ndef f(cur, name):\n"
        "    cur.execute(QUERY.format(name=name))\n",
    ),
    (
        "sql-interpolation",
        "app/db.py",
        "def f(cur, uid):\n    q = 'SELECT * FROM orders WHERE user_id = {}'\n"
        "    cur.execute(q.format(uid))\n",
    ),
    (
        "sql-interpolation",
        "app/db.py",
        "def f(cur, name):\n    sql = \"SELECT * FROM users WHERE name = '%s'\"\n"
        "    cur.execute(sql % name)\n",
    ),
    (
        "eval",
        "app/calc.py",
        "TEMPLATE = '{lhs} + {rhs}'\n\ndef f(a, b):\n"
        "    return eval(TEMPLATE.format(lhs=a, rhs=b))\n",
    ),
    # 2.9 / 2.17 / 2.108 child_process under other names
    (
        "shell-injection",
        "src/run.ts",
        "import * as proc from 'child_process';\nexport function f(b: string) {\n"
        "  proc.execSync(`git checkout ${b}`);\n}\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "function f(n) {\n"
        "  return require('child_process').execSync(`git log ${n}`).toString();\n}\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const childProc = require('child_process');\nfunction f(cmd) {\n"
        "  childProc.exec(cmd);\n}\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const { exec: run } = require('child_process');\nfunction f(cmd) {\n  run(cmd);\n}\n",
    ),
    (
        "shell-injection",
        "src/run.ts",
        "import { execSync as sh } from 'child_process';\nexport function f(cmd: string) {\n"
        "  sh(cmd);\n}\n",
    ),
    (
        "shell-injection",
        "src/run.ts",
        "import { exec } from 'child_process';\nimport { promisify } from 'util';\n"
        "const execP = promisify(exec);\nexport async function f(d: string) {\n"
        "  await execP(`du -sh ${d}`);\n}\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const util = require('util');\n"
        "const execAsync = util.promisify(require('child_process').exec);\n"
        "async function f(d) {\n  await execAsync(`ls ${d}`);\n}\n",
    ),
    ("shell-injection", "src/run.js", CP + "function f(cmd) {\n  cp?.exec(cmd);\n}\n"),
    # 2.10 Python SQL sinks
    (
        "sql-interpolation",
        "app/db.py",
        "async def f(conn, name):\n"
        "    return await conn.fetch(f\"SELECT * FROM users WHERE name = '{name}'\")\n",
    ),
    (
        "sql-interpolation",
        "app/db.py",
        "async def f(conn, uid):\n"
        "    return await conn.fetchrow('SELECT * FROM users WHERE id = ' + uid)\n",
    ),
    (
        "sql-interpolation",
        "app/job.py",
        "def f(spark, day):\n    return spark.sql(f\"SELECT * FROM events WHERE day = '{day}'\")\n",
    ),
    (
        "sql-interpolation",
        "app/job.py",
        "def f(client, uid):\n"
        "    return client.query(f\"SELECT * FROM t WHERE uid = '{uid}'\").result()\n",
    ),
    (
        "sql-interpolation",
        "app/views.py",
        "def f(qs, name):\n    return qs.extra(where=[f\"name = '{name}'\"])\n",
    ),
    (
        "sql-interpolation",
        "app/db.py",
        "def f(db, name):\n"
        "    return db.execute_sql(f\"SELECT * FROM users WHERE name = '{name}'\")\n",
    ),
    # 2.16 shell and flag in an array argument
    (
        "shell-injection",
        "src/run.js",
        "const { execFile } = require('child_process');\nfunction f(cmd) {\n"
        "  execFile('/bin/bash', ['-c', cmd]);\n}\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const { spawn } = require('child_process');\nfunction f(cmd) {\n"
        "  spawn('sh', ['-c', cmd], { stdio: 'inherit' });\n}\n",
    ),
    # 2.18 ORM fragments
    (
        "sql-interpolation",
        "internal/db/db.go",
        "package db\n\nfunc f(db *gorm.DB, name string) {\n"
        "\tdb.Where(fmt.Sprintf(\"name = '%s'\", name)).Find(&users)\n}\n",
    ),
    (
        "sql-interpolation",
        "src/repo.ts",
        "export function f(repo: any, name: string) {\n"
        "  return repo.createQueryBuilder('u').where(`u.name = '${name}'`).getMany();\n}\n",
    ),
    (
        "sql-interpolation",
        "src/repo.ts",
        "export function f(name: string) {\n"
        "  return Sequelize.literal(`(SELECT id FROM users WHERE name = '${name}')`);\n}\n",
    ),
    # 2.26 PyJWT reached another way
    (
        "jwt-verification-disabled",
        "app/auth.py",
        "import jwt\n\nOPTS = {'verify_signature': False}\n\ndef f(t):\n"
        "    return jwt.decode(t, options=OPTS)\n",
    ),
    (
        "jwt-verification-disabled",
        "app/auth.py",
        "from jwt import decode\n\ndef f(t):\n"
        "    return decode(t, options={'verify_signature': False})\n",
    ),
    (
        "jwt-verification-disabled",
        "app/auth.py",
        "import jwt\n\ndef f(t):\n    return jwt.decode(t, options=dict(verify_signature=False))\n",
    ),
    (
        "jwt-verification-disabled",
        "app/auth.py",
        "from jwt import PyJWT\n\ndecoder = PyJWT()\n\ndef f(t):\n"
        "    return decoder.decode(t, options={'verify_signature': False})\n",
    ),
    # 2.30 exec-family APIs running sh -c
    (
        "shell-injection",
        "app/h.py",
        "import asyncio\n\nasync def f(cmd):\n"
        "    p = await asyncio.create_subprocess_exec('sh', '-c', cmd)\n    await p.wait()\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import os\n\ndef f(cmd):\n    os.execl('/bin/sh', 'sh', '-c', cmd)\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import os\n\ndef f(cmd):\n    os.execvp('bash', ['bash', '-c', cmd])\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import os\n\ndef f(cmd):\n    os.spawnlp(os.P_WAIT, 'sh', 'sh', '-c', cmd)\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import pty\n\ndef f(cmd):\n    pty.spawn(['/bin/sh', '-c', cmd])\n",
    ),
    # 2.31 other process APIs
    (
        "shell-injection",
        "src/main/java/App.java",
        "class App {\n  void f(String name) throws Exception {\n"
        '    Runtime rt = Runtime.getRuntime();\n    rt.exec("ls " + name);\n  }\n}\n',
    ),
    (
        "shell-injection",
        "src/main/java/App.java",
        "class App {\n  void f(String cmd) throws Exception {\n"
        '    ProcessBuilder pb = new ProcessBuilder();\n    pb.command("bash", "-c", cmd);\n'
        "    pb.start();\n  }\n}\n",
    ),
    (
        "shell-injection",
        "cmd/app/main.go",
        'package main\n\nimport "os/exec"\n\nfunc f(cmd string) {\n\tshell := "sh"\n'
        '\texec.Command(shell, "-c", cmd).Run()\n}\n',
    ),
    (
        "shell-injection",
        "cmd/app/main.go",
        'package main\n\nimport osexec "os/exec"\n\nfunc f(cmd string) {\n'
        '\tosexec.Command("sh", "-c", cmd).Run()\n}\n',
    ),
    (
        "shell-injection",
        "cmd/app/main.go",
        'package main\n\nimport (\n\t"os"\n\t"syscall"\n)\n\nfunc f(cmd string) {\n'
        '\tsyscall.Exec("/bin/sh", []string{"sh", "-c", cmd}, os.Environ())\n}\n',
    ),
    (
        "shell-injection",
        "src/run.ts",
        "import { execa } from 'execa';\nexport async function f(cmd: string) {\n"
        "  await execa(cmd, { shell: true });\n}\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const shelljs = require('shelljs');\nfunction f(d) {\n  shelljs.exec('rm -rf ' + d);\n}\n",
    ),
    (
        "shell-injection",
        "app/tasks.py",
        "from fabric import Connection\n\ndef f(c: Connection, path):\n"
        "    c.run(f'rm -rf {path}')\n",
    ),
    (
        "shell-injection",
        "app/remote.py",
        "def f(ssh, name, path):\n    ssh.exec_command(f'tar czf /tmp/{name}.tgz {path}')\n",
    ),
    # 2.33 raw-HTML sinks written differently
    ("xss-sink", "src/ui.js", "function f(view, data) {\n  view.$el.html(template(data));\n}\n"),
    ("xss-sink", "src/ui.js", "function f($list, html) {\n  $list.html(html);\n}\n"),
    (
        "xss-sink",
        "src/ui.jsx",
        "export function C({ html }) {\n  const markup = { __html: html };\n"
        "  return <div dangerouslySetInnerHTML={markup} />;\n}\n",
    ),
    (
        "xss-sink",
        "src/ui.jsx",
        "export function C({ h }) {\n"
        "  return <div dangerouslySetInnerHTML={createMarkup(h)} />;\n}\n",
    ),
    ("xss-sink", "src/ui.js", "function f(el, html) {\n  el['innerHTML'] = html;\n}\n"),
    (
        "xss-sink",
        "src/ui.js",
        "function f(h) {\n  return document.createRange().createContextualFragment(h);\n}\n",
    ),
    (
        "xss-sink",
        "src/ui.js",
        "function f(c) {\n  $('#list').append('<li>' + c.text + '</li>');\n}\n",
    ),
    ("xss-sink", "src/ui.js", "function f(el, h) {\n  el.setHTMLUnsafe(h);\n}\n"),
    (
        "xss-sink",
        "internal/web/h.go",
        'package web\n\nimport ht "html/template"\n\nfunc f(s string) ht.HTML {\n'
        "\treturn ht.HTML(s)\n}\n",
    ),
    (
        "xss-sink",
        "src/ui.js",
        "function f(el, sanitizeLater) {\n  el.innerHTML = sanitizeLater;\n}\n",
    ),
    (
        "xss-sink",
        "app/views.py",
        "from markupsafe import Markup as M\n\ndef f(name):\n    return M(f'<b>{name}</b>')\n",
    ),
    # V2 server-side responses
    (
        "xss-sink",
        "src/app.js",
        "app.get('/s', (req, res) => {\n  res.send(`<h1>Results for ${req.query.q}</h1>`);\n});\n",
    ),
    (
        "xss-sink",
        "internal/web/h.go",
        "package web\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n"
        '\tfmt.Fprintf(w, "<p>Hello %s</p>", r.URL.Query().Get("name"))\n}\n',
    ),
    (
        "xss-sink",
        "app/views.py",
        "from flask import request\n\ndef hello():\n"
        "    return f\"<p>Hello {request.args['name']}</p>\"\n",
    ),
    # 2.34 request values through destructuring or imported fs functions
    (
        "request-path-traversal",
        "src/routes.js",
        "const fs = require('fs');\napp.get('/f', (req, res) => {\n"
        "  const { file } = req.query;\n  res.send(fs.readFileSync(file));\n});\n",
    ),
    (
        "request-path-traversal",
        "src/routes.ts",
        "import { readFile } from 'fs/promises';\napp.get('/f', async (req, res) => {\n"
        "  res.send(await readFile(`uploads/${req.query.f}`));\n});\n",
    ),
    # 2.61 indirect and global eval, vm, string timers
    ("eval", "src/calc.js", "function f(code) {\n  return globalThis.eval(code);\n}\n"),
    (
        "eval",
        "src/calc.js",
        "const vm = require('vm');\nfunction f(code) {\n  return vm.runInThisContext(code);\n}\n",
    ),
    ("eval", "src/calc.js", "function f(code) {\n  return (0, eval)(code);\n}\n"),
    ("eval", "src/calc.js", "function f(name) {\n  setTimeout('handle(' + name + ')', 10);\n}\n"),
    # 2.62 jsonwebtoken verify reached another way
    (
        "jwt-verification-disabled",
        "src/auth.ts",
        "import { verify } from 'jsonwebtoken';\n"
        "export const f = (t: string, k: string) => verify(t, k, { algorithms: ['none'] });\n",
    ),
    (
        "jwt-verification-disabled",
        "src/auth.js",
        "const jwt = require('jsonwebtoken');\n"
        "const opts = { algorithms: ['HS256', 'none'] };\nfunction f(t, k) {\n"
        "  return jwt.verify(t, k, opts);\n}\n",
    ),
    # 2.66 / 2.67 / 2.68 shell switches and shells by base name
    (
        "shell-injection",
        "app/h.py",
        "import subprocess\n\ndef f(cmd):\n    opts = {'shell': True, 'check': True}\n"
        "    subprocess.run(cmd, **opts)\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import subprocess\n\nUSE_SHELL = True\n\ndef f(cmd):\n"
        "    subprocess.run(cmd, shell=USE_SHELL)\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import subprocess\n\ndef f(cmd):\n    subprocess.call(cmd, shell=1)\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const { spawn } = require('child_process');\nconst shell = true;\n"
        "function f(cmd) {\n  spawn(cmd, { shell });\n}\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const { spawn } = require('child_process');\nfunction f(cmd) {\n"
        "  spawn(cmd, { shell: '/bin/bash' });\n}\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import subprocess\n\ndef f(cmd):\n"
        "    subprocess.run(['/usr/local/bin/bash', '-c', cmd])\n",
    ),
    # 2.69 SQL text not recognised as SQL
    (
        "sql-interpolation",
        "app/db.py",
        'def f(cur, name):\n    cur.execute(f"-- fetch user\\n'
        "select * from users where name = '{name}'\")\n",
    ),
    (
        "sql-interpolation",
        "app/db.py",
        "def f(cur, name):\n    cur.execute(f\"CALL refresh_user('{name}')\")\n",
    ),
    (
        "sql-interpolation",
        "app/db.py",
        "class Repo:\n    def f(self, cur, name):\n        if True:\n            cur.execute(\n"
        '                f"""\n                    select * from users\n'
        '                    where name = \'{name}\'\n                """\n            )\n',
    ),
    # 2.77 / 2.78 Python sinks reached as attributes or aliases
    ("eval", "app/calc.py", "import builtins\n\ndef f(code):\n    builtins.exec(code)\n"),
    ("eval", "app/calc.py", "evaluate = eval\n\ndef f(expr):\n    return evaluate(expr)\n"),
    ("eval", "app/calc.py", "from builtins import exec\n\ndef f(code):\n    exec(code)\n"),
    ("eval", "app/calc.py", "import builtins\n\ndef f(src):\n    getattr(builtins, 'eval')(src)\n"),
    ("eval", "app/calc.py", "run_code = exec\nexec = exec\n\ndef f(code):\n    exec(code)\n"),
    (
        "shell-injection",
        "app/h.py",
        "import subprocess\n\nrun = subprocess.run\n\ndef f(cmd):\n    run(cmd, shell=True)\n",
    ),
    ("shell-injection", "app/h.py", "def f(cmd):\n    __import__('os').system(cmd)\n"),
    ("shell-injection", "app/h.py", "import os\n\ndef f(cmd):\n    getattr(os, 'system')(cmd)\n"),
    (
        "shell-injection",
        "app/h.py",
        "import importlib\n\ndef f(cmd):\n    importlib.import_module('os').system(cmd)\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "from subprocess import *\n\ndef f(cmd):\n    check_call(cmd, shell=True)\n",
    ),
    # 2.83 / 2.84 SQL from a builder, an array join or a string helper
    (
        "sql-interpolation",
        "internal/db/db.go",
        "package db\n\nfunc f(db *sql.DB, id string) {\n\tvar b strings.Builder\n"
        '\tb.WriteString("SELECT * FROM users WHERE id = ")\n\tb.WriteString(id)\n'
        "\tdb.Query(b.String())\n}\n",
    ),
    (
        "sql-interpolation",
        "src/db.js",
        "function f(db, id) {\n"
        "  return db.query(['SELECT * FROM users WHERE id =', id].join(' '));\n}\n",
    ),
    (
        "sql-interpolation",
        "app/db.py",
        "from textwrap import dedent\n\ndef f(cur, name):\n"
        "    cur.execute(dedent(f\"SELECT * FROM users WHERE name = '{name}'\"))\n",
    ),
    # 2.100 / 2.109
    (
        "insecure-cookie",
        "src/app.js",
        "res.cookie('sid', v, { 'httpOnly': false, 'secure': false });\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const { exec } = require('child_process');\nfunction f(req) {\n"
        "  exec(`ls ${req.query.DIR}`);\n}\n",
    ),
    # V3 / V5 / V6 additions
    (
        "sql-interpolation",
        "src/main/java/UserMapper.java",
        "interface UserMapper {\n  @Select(\"SELECT * FROM users WHERE name = '${name}'\")\n"
        "  User find(String name);\n}\n",
    ),
    (
        "xss-sink",
        "src/app.component.ts",
        "export class C {\n  f(s: DomSanitizer, html: string) {\n"
        "    return s.bypassSecurityTrustHtml(html);\n  }\n}\n",
    ),
]


@pytest.mark.parametrize(("rule", "path", "text"), BAD)
def test_bypass_variant_is_reported(rule: str, path: str, text: str) -> None:
    assert rule in _rules(path, text)


GOOD = [
    (
        "shell-injection",
        "src/run.js",
        "const { spawn } = require('child_process');\nfunction f(cmd, args) {\n"
        "  spawn(cmd, args, { shell: process.platform === 'win32' });\n}\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const { spawn } = require('child_process');\nfunction f(cmd) {\n"
        "  spawn(cmd, { shell: false });\n}\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import subprocess\n\nUSE_SHELL = False\n\ndef f(cmd):\n"
        "    subprocess.run(cmd, shell=USE_SHELL)\n",
    ),
    (
        "shell-injection",
        "app/h.py",
        "import shlex\nimport subprocess\n\ndef f(p):\n"
        "    subprocess.run(['sh', '-c', 'du -sh ' + shlex.quote(p)])\n",
    ),
    (
        "shell-injection",
        "app/tasks.py",
        "import asyncio\nfrom invoke import task\n\ndef f(main):\n    asyncio.run(main())\n",
    ),
    (
        "shell-injection",
        "src/run.js",
        "const { exec } = require('child_process');\nfunction f(file) {\n"
        "  exec(`cat ${shellQuote(file)}`);\n}\n",
    ),
    (
        "eval",
        "src/ui.js",
        "function f(x) {\n  setTimeout(() => update(x), 100);\n  setTimeout(tick, 10);\n}\n",
    ),
    ("eval", "src/calc.js", "function f() {\n  const code = '1 + 1';\n  return eval(code);\n}\n"),
    ("eval", "app/calc.py", "def eval(x):\n    return x\n\ndef f(e):\n    return eval(e)\n"),
    (
        "sql-interpolation",
        "src/repo.ts",
        "export function f(qb: any, alias: string, id: string) {\n"
        "  return qb.where(`${alias}.id = :id`, { id });\n}\n",
    ),
    (
        "sql-interpolation",
        "src/main/java/UserMapper.java",
        'interface UserMapper {\n  @Select("SELECT * FROM users WHERE name = #{name}")\n'
        "  User find(String name);\n}\n",
    ),
    (
        "sql-interpolation",
        "app/report.py",
        'def f(df, threshold):\n    return df.query(f"amount > {threshold}")\n',
    ),
    (
        "xss-sink",
        "src/ui.js",
        "function f(el) {\n  const html = '<b>ready</b>';\n  el.innerHTML = html;\n}\n",
    ),
    ("xss-sink", "src/ui.js", "function f(el, html) {\n  el.innerHTML = sanitizeHtml(html);\n}\n"),
    ("xss-sink", "src/ui.js", "function f(c) {\n  $('#list').append(c.node);\n}\n"),
    (
        "xss-sink",
        "src/app.js",
        "app.get('/s', (req, res) => {\n  res.render('results', { q: req.query.q });\n"
        "  res.send(`Results: ${count}`);\n});\n",
    ),
    (
        "jwt-verification-disabled",
        "src/auth.js",
        "const jwt = require('jsonwebtoken');\nconst opts = { algorithms: ['RS256'] };\n"
        "function f(t, k) {\n  return jwt.verify(t, k, opts);\n}\n",
    ),
]


@pytest.mark.parametrize(("rule", "path", "text"), GOOD)
def test_precision_guard_stays_silent(rule: str, path: str, text: str) -> None:
    assert rule not in _rules(path, text)


def test_vm_is_a_warning_and_string_timer_an_error() -> None:
    text = (
        "const vm = require('vm');\n"
        "function f(code, name) {\n"
        "  vm.runInNewContext(code, {});\n"
        "  setInterval(`poll(${name})`, 10);\n"
        "}\n"
    )
    assert _hits("src/run.js", text) == [("eval", 3, "warning"), ("eval", 4, "error")]


@pytest.mark.parametrize(
    "arg",
    [
        "() => reject(new Error(`Timeout of ${s} seconds`))",
        "async (x): Promise<void> => done(`${x}`)",
        "x => log(`tick ${x}`)",
        "function () { log(`tick ${s}`); }",
    ],
)
def test_a_timer_given_a_function_runs_no_string(arg: str) -> None:
    text = f"function f(s, reject) {{\n  setTimeout({arg}, s * 1000);\n}}\n"
    assert _hits("src/wait.ts", text) == []


def test_express_route_callbacks_do_not_make_the_file_partial() -> None:
    text = "app.get('/f', (req, res) => {\n  res.json({ ok: true });\n});\n"
    assert not _partial(_review("src/routes.js", text))


def test_a_sink_call_that_cannot_be_read_makes_the_file_partial() -> None:
    text = CP + "function f(name) {\n  cp.exec({ run: () => {\n    done();\n  } });\n}\n"
    result = _review("src/x.js", text)
    assert _partial(result)


def test_promise_all_is_no_sql_sink_even_when_it_cannot_be_read() -> None:
    # The empty arrow body ends the statement inside the call (astro-island.js).
    body = "([load(), x ? load(x) : Promise.resolve({ default: () => () => {} })]);\n}\n"
    text = "async function f(db, x) {\n  const [a, b] = await Promise.all" + body
    assert not _partial(_review("src/island.js", text))
    sql = text.replace("Promise.all([", "db.all(`SELECT ${x}`, [")
    assert _partial(_review("src/island.js", sql))


@pytest.mark.parametrize(
    "call",
    [
        "jQuery.each({\n  parent: function (elem) {\n    return elem;\n  },\n}, f);\n",
        "list.each((e) => (t) => {\n  use(t);\n});\n",
    ],
)
def test_an_unreadable_each_over_an_object_or_function_is_no_sql_call(call: str) -> None:
    assert not _partial(_review("src/lib.js", call))
    # the same call shape with a SQL string first stays unreadable, so partial
    sql = call.replace("{\n  parent:", "`SELECT ${x}`, {\n  parent:", 1)
    if sql != call:
        assert _partial(_review("src/lib.js", sql))


def test_a_callback_inside_the_last_argument_is_read_up_to_the_callback() -> None:
    text = CP + "function f(name) {\n  cp.exec(build(name, () => {\n    done();\n  }));\n}\n"
    result = _review("src/x.js", text)
    assert not _partial(result)
    assert [f.message for f in result.findings if f.rule == "security/shell-injection"] == [
        "Shell command built by call result reaches exec()"
    ]
    text = (
        "function f(paths) {\n  return Promise.all(paths.map((p) => {\n    return p;\n  }));\n}\n"
    )
    assert not _partial(_review("src/x.js", text))


def test_lone_cr_python_is_read_as_python_reads_it() -> None:
    text = "import os\n# harmless\ros.system('rm -rf ' + target)\nprint(eval(input()))\n"
    assert _hits("app/x.py", text) == [
        ("shell-injection", 2, "error"),
        ("eval", 3, "error"),
    ]


# --- Engine: evidence and binding anchoring -----------------------------------------------------


def test_changed_argument_on_the_same_line_is_reported() -> None:
    old = "def f(request, a):\n    return eval(a)\n"
    new = 'def f(request, a):\n    return eval(request.args["q"])\n'
    assert _hits("app/calc.py", new, old) == [("eval", 2, "error")]


def test_reindented_sink_is_not_reported_again() -> None:
    old = "import os\n\n\ndef f(cmd):\n    os.system(cmd)\n"
    new = "import os\n\n\ndef f(cmd):\n    if cmd:\n        os.system(cmd)\n"
    assert _hits("app/x.py", new, old) == []


def test_sink_swapped_within_one_hunk_is_reported() -> None:
    old = "import os\n\n\ndef f(path, req):\n    os.system(path)\n    return 1\n"
    new = "import os\n\n\ndef f(path, req):\n    os.system(req.args['cmd'])\n    return 1\n"
    assert _hits("app/x.py", new, old) == [("shell-injection", 5, "error")]


def test_js_sink_argument_change_is_reported() -> None:
    old = CP + "function f(a, b) {\n  cp.exec(a);\n}\n"
    new = CP + "function f(a, b) {\n  cp.exec('ls ' + b);\n}\n"
    assert _hits("src/x.js", new, old) == [("shell-injection", 3, "error")]


@pytest.mark.parametrize(
    ("path", "old", "new", "rule", "line"),
    [
        (
            "app/x.py",
            "import os\n\ndef f(name):\n    cmd = 'ls -l'\n    os.system(cmd)\n",
            "import os\n\ndef f(name):\n    cmd = 'ls -l ' + name\n    os.system(cmd)\n",
            "shell-injection",
            4,
        ),
        (
            "app/x.py",
            "def f(req):\n    expr = '1 + 1'\n    return eval(expr)\n",
            "def f(req):\n    expr = req.args['q']\n    return eval(expr)\n",
            "eval",
            2,
        ),
        (
            "src/x.js",
            CP + "function f(name) {\n  const cmd = 'ls -l';\n  return cp.execSync(cmd);\n}\n",
            CP
            + "function f(name) {\n  const cmd = `ls -l ${name}`;\n  return cp.execSync(cmd);\n}\n",
            "shell-injection",
            3,
        ),
        (
            "src/x.js",
            "function f(req) {\n  const code = '1';\n  return eval(code);\n}\n",
            "function f(req) {\n  const code = req.body.code;\n  return eval(code);\n}\n",
            "eval",
            2,
        ),
        (
            "app/x.py",
            "import subprocess\n\nSHELL = False\n\ndef f(cmd):\n"
            "    subprocess.run(cmd, shell=SHELL)\n",
            "import subprocess\n\nSHELL = True\n\ndef f(cmd):\n"
            "    subprocess.run(cmd, shell=SHELL)\n",
            "shell-injection",
            3,
        ),
    ],
)
def test_changed_binding_of_an_unchanged_sink_is_reported_there(
    path: str, old: str, new: str, rule: str, line: int
) -> None:
    findings = [f for f in _review(path, new, old).findings if f.rule == f"security/{rule}"]
    assert [(f.line, str(f.severity)) for f in findings] == [(line, "error")]
    sink_line = len(new.rstrip("\n").split("\n")) - (1 if new.rstrip().endswith("}") else 0)
    assert f"(sink on line {sink_line})" in findings[0].message


def test_secret_in_a_sink_argument_does_not_reach_the_evidence() -> None:
    token = "ghp" + "_" + "0123456789abcdef" * 2 + "abcd"
    new = (
        "import os\n\n\ndef f(url):\n"
        f"    os.system('curl -H \"Authorization: Bearer {token}\" ' + url)\n"
    )
    findings = [
        f for f in _review("app/x.py", new).findings if f.rule == "security/shell-injection"
    ]
    assert findings
    assert all(token not in (f.evidence or "") for f in findings)
    assert all(token not in f.message for f in findings)


_GO_HANDLER = "\nfunc h(w http.ResponseWriter, r *http.Request) {}\n"


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ('package p\n\nimport "text/template"\n' + _GO_HANDLER, 3),
        ('package p\n\nimport (\n\t"net/http"\n\t"text/template"\n)\n' + _GO_HANDLER, 5),
        ('package p\n\nimport (\n\ttt "text/template" // pages\n)\n' + _GO_HANDLER, 4),
        ('package p\n\nimport ("text/template"; "net/http")\n' + _GO_HANDLER, 3),
    ],
)
def test_go_text_template_import_next_to_a_handler_is_reported(text: str, line: int) -> None:
    assert ("xss-sink", line, "warning") in _hits("app/page.go", text)


def test_go_text_template_named_outside_an_import_is_not_reported() -> None:
    # A generated package manifest names both as map keys and strings.
    text = (
        "package stdlib\n\nvar PackageSymbols = map[string][]Symbol{\n"
        '\t"net/http": {\n\t\t{"ResponseWriter", Type, 0, "http.ResponseWriter"},\n\t},\n'
        '\t"text/template": {\n\t\t{"New", Func, 0, ""},\n\t},\n}\n'
        'var names = []string{"text/template", "html/template"}\n'
    )
    assert [h for h in _hits("internal/stdlib/manifest.go", text) if h[0] == "xss-sink"] == []


@pytest.mark.parametrize(
    ("path", "call"),
    [
        ("app/a.php", '$db->query("SELECT * FROM t WHERE id = " . $id)'),
        ("app/a.php", '$db->exec("DELETE FROM t WHERE id = " . $id)'),
        ("app/a.php", '$db->prepare("SELECT * FROM t WHERE id = " . $id)'),
        ("app/a.php", '$wpdb->get_results("SELECT * FROM t WHERE id = " . $id)'),
        ("app/a.php", '$db -> query ( "SELECT * FROM t WHERE id = " . $id )'),
        ("lib/a.pl", '$dbh->do("DELETE FROM t WHERE id = " . $id)'),
        ("lib/a.pl", '$dbh->prepare("SELECT * FROM t WHERE id = " . $id)'),
    ],
)
def test_arrow_method_sql_sink_reads_the_whole_argument(path: str, call: str) -> None:
    # ``->query(`` is a method call, not PowerShell's ``-Query`` parameter.
    php = path.endswith(".php")
    head = "<?php\nfunction f($db, $id) {\n" if php else "sub f {\n  my ($dbh, $id) = @_;\n"
    text = head + f"  {call};\n}}\n"
    assert ("sql-interpolation", 3, "error") in _hits(path, text)


def test_php_method_sql_sink_with_safe_values_stays_silent() -> None:
    text = (
        "<?php\nfunction f($db, $id) {\n"
        '  $db->query("SELECT * FROM t WHERE id = " . (int) $id);\n'
        '  $db->prepare("SELECT * FROM t WHERE id = ?");\n}\n'
    )
    assert [h for h in _hits("app/a.php", text) if h[0] == "sql-interpolation"] == []


def test_sink_wrapping_another_sink_reports_only_the_inner_one() -> None:
    text = (
        "<?php\nfunction f($wpdb, $t, $id) {\n"
        "  $n = $wpdb->get_var(\n"
        "    $wpdb->prepare(\"SELECT COUNT(1) FROM t WHERE a = '$t' AND id = %d\", $id)\n"
        "  );\n"
        "  $sql = $wpdb->prepare(\"SELECT x FROM t WHERE a = '$t' AND id = %d\", $id);\n"
        "  $r = $wpdb->get_var($sql);\n"
        '  $r = $wpdb->get_var($wpdb->prepare("SELECT x FROM t WHERE id = %d", $id) . " AND $t");\n'
        "}\n"
    )
    assert [h[1] for h in _hits("app/a.php", text) if h[0] == "sql-interpolation"] == [4, 6, 8]


_PHP_IN_LIST = (
    "<?php\nfunction f($wpdb, $ids) {\n"
    '  return $wpdb->get_results("SELECT * FROM t WHERE id IN (" . {value} . ")");\n}\n'
)


@pytest.mark.parametrize(
    "value",
    [
        "implode(',', array_map('intval', $ids))",
        "implode(',', array_map('absint', $ids))",
        "implode(',', array_fill(0, count($ids), '%d'))",
        "implode(\"', '\", esc_sql($ids))",
    ],
)
def test_php_lists_of_safe_values_are_silent(value: str) -> None:
    text = _PHP_IN_LIST.replace("{value}", value)
    assert [h for h in _hits("app/a.php", text) if h[0] == "sql-interpolation"] == []


@pytest.mark.parametrize("value", ["implode(',', $ids)", "implode(',', array_map('trim', $ids))"])
def test_php_lists_of_other_values_are_reported(value: str) -> None:
    text = _PHP_IN_LIST.replace("{value}", value)
    assert ("sql-interpolation", 3, "error") in _hits("app/a.php", text)


@pytest.mark.parametrize(
    ("binding", "echo"),
    [
        ("$q = $_GET['q'];", "echo $q;"),
        ("$q = wp_unslash($_GET['q']);", "echo '<b>' . $q . '</b>';"),
        ("$q = isset($_GET['q']) ? trim($_GET['q']) : '';", 'echo "<b>{$q}</b>";'),
        ("$q = ($_POST['q']);", "print $q;"),
        ("$q = $_COOKIE['q'];", "printf('<b>%s</b>', $q);"),
    ],
)
def test_php_echo_follows_a_variable_to_request_input(binding: str, echo: str) -> None:
    text = f"<?php\nif ($ok) {{\n  {binding}\n  {echo}\n}}\n"
    assert ("xss-sink", 4, "warning") in _hits("public/a.php", text)


@pytest.mark.parametrize(
    ("binding", "echo"),
    [
        ("$q = htmlspecialchars($_GET['q']);", "echo $q;"),
        ("$q = (int) $_GET['q'];", "echo $q;"),
        ("$q = isset($_GET['q']);", "echo $q;"),
        ("$q = $_GET['q'];", "echo esc_html($q);"),
        ("$q = $_GET['q'];", "echo 'Hi $q';"),
        ("$q = $_GET['q'];", "echo $labels[$q];"),
        ("$q = $_GET['q'];", 'echo apply_filters("label_{$q}", $id);'),
        ("$q = $_GET['q'];", "echo $q['name'];"),
        ("$api = fetch_info(array('slug' => $_GET['slug']));", "echo $api;"),
        ("$api = fetch_info(array('slug' => $_GET['slug']));", "echo $api->version;"),
    ],
)
def test_php_echo_of_a_variable_not_holding_request_input_is_quiet(binding: str, echo: str) -> None:
    text = f"<?php\nif ($ok) {{\n  {binding}\n  {echo}\n}}\n"
    assert [h for h in _hits("public/a.php", text) if h[0] == "xss-sink"] == []


@pytest.mark.parametrize(
    ("path", "decl", "call"),
    [
        ("src/a.c", "char *cmd = d;", "system(cmd)"),
        ("src/a.c", 'const char *cmd = getenv("CMD");', 'popen(cmd, "r")'),
        ("src/a.c", "char * const cmd = d;", "system(cmd)"),
        ("src/a.cpp", 'std::string cmd = std::string("ls ") + d;', "system(cmd.c_str())"),
        ("src/a.cpp", "const auto &cmd = d;", "std::system(cmd)"),
    ],
)
def test_c_typed_declaration_is_followed_to_its_value(path: str, decl: str, call: str) -> None:
    text = f"void f(char *d) {{\n  {decl}\n  {call};\n}}\n"
    assert ("shell-injection", 3, "error") in _hits(path, text)


@pytest.mark.parametrize(
    ("path", "decl", "call"),
    [
        ("src/a.c", 'const char *cmd = "ls -l";', "system(cmd)"),
        ("src/a.c", 'static char cmd[16] = "ls";', "system(cmd)"),
        ("src/a.cpp", 'const std::string cmd = "ls";', "system(cmd.c_str())"),
    ],
)
def test_c_typed_declaration_of_a_literal_is_quiet(path: str, decl: str, call: str) -> None:
    text = f"void f(char *d) {{\n  {decl}\n  {call};\n}}\n"
    assert [h for h in _hits(path, text) if h[0] == "shell-injection"] == []
