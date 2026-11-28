"""Examples for the python pack."""

from codeveto.rules.base import Change, Example, bad, good
from codeveto.rules.python import NEWEST_PYTHON as NEWEST

# Only the newest supported Python reports parse failures (SPEC 6.5); on older
# interpreters these bad examples make coverage partial and report nothing.

EXAMPLES = {
    "python/syntax-error": [
        bad(
            "src/geometry.py",
            "def area(width, height):\n    return (width * height  # expect\n",
            old="def area(width, height):\n    return width * height\n",
            note="An unclosed parenthesis on a changed line.",
            min_python=NEWEST,
        ),
        bad(
            "src/flags.py",
            "def enabled(flag):\n    if flag:  # expect\n    return False\n",
            old="def enabled(flag):\n    if flag:\n        return True\n    return False\n",
            note="Deleting the only statement of a block breaks the file; the hit sits at the "
            "deletion point.",
            min_python=NEWEST,
        ),
        bad(
            "src/setup_hooks.py",
            "def install():\n    pass\nreturn True  # expect\n",
            old="def install():\n    return True\n",
            note="The parser accepts this, the compiler rejects 'return' outside a function.",
            min_python=NEWEST,
        ),
        good(
            "src/geometry.py",
            "def area(width: float, height: float) -> float:\n    return width * height\n",
            old="def area(width, height):\n    return width * height\n",
        ),
        good(
            "src/legacy.py",
            "def broken(:\n    return 2\n",
            old="def broken(:\n    return 1\n",
            note="The old side already failed to parse: coverage is partial, nothing is reported.",
        ),
        good(
            "docs/conf.py",
            "project = 'demo'\nextensions = [\n",
            old="project = 'demo'\n",
            note="Language bug-pattern rules do not run on docs files.",
        ),
        good(
            "src/vectors.py",
            "type Vector = list[float]\n\n\ndef first[T](items: list[T]) -> T:\n"
            "    return items[0]\n",
            note="Python 3.12 syntax: older interpreters only make coverage partial.",
        ),
    ],
    "python/is-literal": [
        bad(
            "src/jobs.py",
            "def finished(job):\n    return job.status is 'done'  # expect\n",
            note="Equal strings are not guaranteed to be the same object.",
        ),
        bad(
            "src/codes.py",
            "def failed(code):\n    return code is not -1  # expect\n",
            old="def failed(code):\n    return code != -1\n",
            note="A negative number literal counts too.",
        ),
        bad(
            "src/filters.py",
            "def empty(items):\n    return items is []  # expect\n",
            note="A list display is a new object, so this is always False.",
        ),
        good(
            "src/jobs.py",
            "_MISSING = object()\n\n\ndef pick(value, default=_MISSING):\n"
            "    if value is None or value is True or default is _MISSING:\n"
            "        return default\n    return value\n",
            note="None, True and sentinels are singletons: 'is' is right.",
        ),
        good(
            "src/jobs.py",
            "def finished(job):\n    return job.status == 'done'\n",
            old="def finished(job):\n    return job.status == 'pending'\n",
        ),
        good(
            "tests/test_lists.py",
            "def test_displays_are_new_objects():\n    assert [] is not []\n"
            "    assert {} is not {}\n",
            note="Two displays compared with each other: a deliberate identity test.",
        ),
    ],
    "python/assert-tuple": [
        bad(
            "src/accounts.py",
            "def close(account):\n    assert (account.balance == 0, 'balance left')  # expect\n"
            "    account.closed = True\n",
            note="The parenthesised pair is a tuple, which is always true.",
        ),
        bad(
            "src/orders.py",
            "def ship(order):\n    assert (  # expect\n        order.paid,\n"
            "        'unpaid order',\n    )\n    order.ship()\n",
            note="Spread over lines: reported at the assert.",
        ),
        good(
            "src/accounts.py",
            "def close(account):\n    assert account.balance == 0, 'balance left'\n"
            "    account.closed = True\n",
        ),
        good(
            "src/points.py",
            "def check(point):\n    assert (point.x, point.y) == (0, 0)\n",
            note="Comparing two tuples is a real assertion.",
        ),
    ],
    "python/duplicate-dict-key": [
        bad(
            "src/settings.py",
            'DEFAULTS = {\n    "timeout": 30,\n    "retries": 3,\n    "timeout": 5,  # expect\n}\n',
            note="The first timeout is silently overwritten.",
        ),
        bad(
            "src/labels.py",
            'LABELS = {1: "one", True: "yes"}  # expect\n',
            note="1 and True are the same dict key.",
        ),
        good(
            "src/labels.py",
            'LABELS = {"1": "string one", 1: "number one", (1, 2): "pair"}\n',
            note="A string and a number are different keys.",
        ),
        good(
            "src/columns.py",
            'def columns(prefix):\n    return {f"{prefix}_id": int, f"{prefix}_name": str}\n',
            note="Computed keys are not compared.",
        ),
    ],
    "python/return-in-finally": [
        bad(
            "src/files.py",
            "def read(path):\n    handle = open(path)\n    try:\n        return handle.read()\n"
            "    finally:\n        handle.close()\n        return ''  # expect\n",
            note="Any read error is discarded and '' returned instead.",
        ),
        bad(
            "src/workers.py",
            "def drain(queue):\n    while True:\n        try:\n            queue.process()\n"
            "        finally:\n            break  # expect\n",
            note="break leaves the finally block too.",
        ),
        good(
            "src/files.py",
            "def read(path):\n    handle = open(path)\n    try:\n        return handle.read()\n"
            "    finally:\n        handle.close()\n",
        ),
        good(
            "src/hooks.py",
            "def shutdown(hooks):\n    try:\n        hooks.flush()\n    finally:\n"
            "        for hook in hooks:\n            if hook.done:\n                break\n"
            "            hook.close()\n",
            note="This break ends a loop inside the finally block.",
        ),
    ],
    "python/debugger": [
        bad(
            "src/worker.py",
            "import code\n"
            "import debugpy\n"
            "from IPython import embed\n\n"
            'debugpy.listen(("0.0.0.0", 5678))  # expect\n\n\n'
            "def run(job):\n"
            "    embed()  # expect\n"
            "    code.interact(local=locals())  # expect\n"
            "    return job()\n",
            note="A REPL or a remote debugger waiting for a client hangs a worker too; "
            "debugpy.listen also opens a debug port.",
        ),
        bad(
            "src/sync.py",
            "import pdb\n"
            "from django.conf import settings\n\n\n"
            "def sync(items):\n"
            "    pdb.Pdb().set_trace()  # expect\n"
            "    if settings.DEBUG or True:\n"
            "        breakpoint()  # expect\n"
            "    return items\n",
            note="A debugger object made on the spot, and a debug guard forced true.",
        ),
        good(
            "src/devtools.py",
            "import code\n"
            "import debugpy\n"
            "from django.conf import settings\n\n\n"
            "def start(args):\n"
            "    if args.debug:\n"
            '        debugpy.listen(("127.0.0.1", 5678))\n'
            "    if settings.DEBUG and args.shell:\n"
            "        code.interact(local={})\n"
            "    compiled = code.compile_command(args.src)\n"
            "    return compiled\n",
            note="Guarded by a debug flag, and other functions of the same modules.",
        ),
        bad(
            "src/billing.py",
            "def total(lines):\n    breakpoint()  # expect\n    return sum(lines)\n",
            old="def total(lines):\n    return sum(lines)\n",
        ),
        bad(
            "src/sync.py",
            "def sync(items):\n    import pdb; pdb.set_trace()  # expect\n    return items\n",
        ),
        bad(
            "src/views.py",
            "from ipdb import set_trace as st\n\n\ndef index(request):\n"
            "    st()  # expect\n    return request\n",
            note="An imported set_trace under another name.",
        ),
        good(
            "src/devtools.py",
            "import os\n\n\ndef maybe_break():\n    if os.environ.get('APP_DEBUGGER'):\n"
            "        breakpoint()\n",
            note="A breakpoint behind a debugging switch is developer tooling.",
        ),
        good(
            "src/runner.py",
            "import pdb\nimport sys\n\n\ndef run(main, post_mortem=False):\n    try:\n"
            "        main()\n    except Exception:\n        if not post_mortem:\n"
            "            raise\n        pdb.post_mortem(sys.exc_info()[2])\n",
            note="post_mortem on a --pdb style flag is deliberate.",
        ),
        good(
            "src/help.py",
            "HELP = 'Call breakpoint() where you want to stop.'\n",
            note="Mentioned in a string only.",
        ),
        good(
            "src/debugger.py",
            "import sys\n\n\ndef set_trace(header=None):\n    pdb = Debugger()\n"
            "    pdb.set_trace(sys._getframe().f_back)\n\n\ndef main():\n"
            "    import pdb\n    pdb.main()\n",
            note="A debugger's own set_trace on its debugger object, not the pdb module.",
        ),
    ],
    "python/missing-raise": [
        bad(
            "app/views.py",
            "import werkzeug.exceptions as wexc\n"
            "from django.core.exceptions import PermissionDenied\n"
            "from django.http import Http404\n\n\n"
            "def detail(request, obj):\n"
            "    if obj is None:\n"
            "        Http404('missing')  # expect\n"
            "    if not request.user.is_staff:\n"
            "        PermissionDenied('staff only')  # expect\n"
            "    if obj.locked:\n"
            "        wexc.Forbidden()  # expect\n"
            "    return obj\n",
            note="Framework exceptions whose names do not end in Error.",
        ),
        good(
            "app/views.py",
            "from django.core.exceptions import PermissionDenied\n"
            "from django.http import Http404\n\n\n"
            "def detail(request, obj, NotFound):\n"
            "    if obj is None:\n"
            "        raise Http404('missing')\n"
            "    if not request.user.is_staff:\n"
            "        raise PermissionDenied('staff only')\n"
            "    Conflict()\n"
            "    return obj\n",
            note="Raised; a Conflict that is not imported is not known to be an exception.",
        ),
        bad(
            "src/payments.py",
            "def refund(amount):\n    if amount < 0:\n"
            "        ValueError('negative refund')  # expect\n    return amount\n",
            note="The error case falls through to the return.",
        ),
        bad(
            "src/cards.py",
            "from payments.errors import CardDeclinedError\n\n\ndef charge(card):\n"
            "    if card.declined:\n        CardDeclinedError(card.id)  # expect\n"
            "    return card.charge()\n",
            note="An imported exception class.",
        ),
        good(
            "src/payments.py",
            "def refund(amount):\n    if amount < 0:\n"
            "        raise ValueError('negative refund')\n    return amount\n",
        ),
        good(
            "src/validation.py",
            "def collect(rows, errors):\n    for row in rows:\n        if not row:\n"
            "            errors.append(ValueError('empty row'))\n"
            "    self_check = Reporter()\n    self_check.ReportError('done')\n",
            note="An exception stored for later, and a CamelCase method call.",
        ),
        good(
            "tests/test_errors.py",
            "import pytest\n\n\ndef test_bad_keyword(self):\n"
            "    with pytest.raises(TypeError):\n        ImportError(invalid='keyword')\n"
            "    with self.assertRaisesRegex(TypeError, 'arguments'):\n"
            "        ExceptionGroup('no errors')\n",
            note="Inside pytest.raises or assertRaises the constructor call is what is tested.",
        ),
        bad(
            "src/jobs.py",
            "def run(job, lock):\n    with lock:\n        if job.done:\n"
            "            RuntimeError('job ran twice')  # expect\n        job.start()\n",
            note="A with block that expects nothing does not excuse the missing raise.",
        ),
    ],
    "python/mutable-default": [
        bad(
            "src/cart.py",
            "def add(item, basket=[]):  # expect\n    basket.append(item)\n    return basket\n",
            note="Every call without basket shares one list.",
        ),
        bad(
            "src/crawl.py",
            "def crawl(url, *, seen=set()):  # expect\n    seen.add(url)\n",
        ),
        bad(
            "src/cache.py",
            "from collections import defaultdict\n\n\n"
            "def index(rows, groups=defaultdict(list)):  # expect\n    return groups\n",
        ),
        good(
            "src/cart.py",
            "def add(item, basket=None):\n    if basket is None:\n        basket = []\n"
            "    basket.append(item)\n    return basket\n",
        ),
        good(
            "src/models.py",
            "from dataclasses import dataclass, field\n\n\n@dataclass\nclass Cart:\n"
            "    items: list[str] = field(default_factory=list)\n\n\n"
            "def tags(names=(), limit=10):\n    return names[:limit]\n",
            note="A default factory and an immutable tuple default.",
        ),
    ],
    "python/bare-except": [
        bad(
            "src/loader.py",
            "def load(path):\n    try:\n        return open(path).read()\n"
            "    except:  # expect\n        return None\n",
        ),
        bad(
            "src/notify.py",
            "def notify(client, msg):\n    try:\n        client.send(msg)\n"
            "    except:  # expect\n        log.warning('send failed')\n",
            old="def notify(client, msg):\n    try:\n        client.send(msg)\n"
            "    except ConnectionError:\n        log.warning('send failed')\n",
            note="Widening a handler to a bare except.",
        ),
        good(
            "src/tx.py",
            "def commit(tx):\n    try:\n        tx.commit()\n    except:\n"
            "        tx.rollback()\n        raise\n",
            note="Cleanup then a bare raise is the sound use.",
        ),
        good(
            "src/loader.py",
            "def load(path):\n    try:\n        return open(path).read()\n"
            "    except OSError:\n        return None\n",
        ),
    ],
    "python/swallowed-exception": [
        bad(
            "src/metrics.py",
            "def record(client, value):\n    try:\n        client.send(value)\n"
            "    except Exception:  # expect\n        pass\n",
        ),
        bad(
            "src/importer.py",
            "def rows(lines):\n    for line in lines:\n        try:\n"
            "            yield parse(line)\n"
            "        except (ValueError, Exception):  # expect\n            continue\n",
            note="A tuple containing Exception is just as broad.",
        ),
        good(
            "src/compat.py",
            "try:\n    import ujson as json\nexcept ImportError:\n    pass\n\n\n"
            "def get(d, key):\n    try:\n        return d[key]\n    except KeyError:\n"
            "        pass\n",
            note="Naming the expected exception is deliberate.",
        ),
        good(
            "src/metrics.py",
            "def record(client, value):\n    try:\n        client.send(value)\n"
            "    except Exception:\n        log.exception('metric dropped')\n",
            note="Logged, so it leaves a trace.",
        ),
    ],
    "python/unreachable-code": [
        bad(
            "src/report.py",
            "def total(rows):\n    return sum(rows)  # expect\n    print('total computed')\n",
            note="In an added file the hit sits at the return that makes the code dead.",
        ),
        bad(
            "src/report.py",
            "def total(rows):\n    result = sum(rows)\n    return result\n"
            "    log.info('total %s', result)  # expect\n",
            old="def total(rows):\n    result = sum(rows)\n    return result\n",
            note="Code added after an existing return.",
        ),
        good(
            "src/streams.py",
            "def nothing():\n    return\n    yield\n\n\ndef abstract():\n"
            "    raise NotImplementedError\n    yield\n",
            note="The empty-generator idiom.",
        ),
        good(
            "src/report.py",
            "def total(rows):\n    if not rows:\n        return 0\n    return sum(rows)\n",
        ),
    ],
    "python/redefined-function": [
        bad(
            "tests/test_cart.py",
            "def test_total():\n    assert total([1]) == 1\n\n\n"
            "def test_total():  # expect\n    assert total([]) == 0\n",
            note="The first test is replaced and never runs.",
        ),
        bad(
            "src/handlers.py",
            "def handle(event):\n    return event.id\n\n\nVERSION = 2\n\n\n"
            "def handle(event):  # expect\n    return event.key\n",
        ),
        good(
            "src/shapes.py",
            "class Box:\n    @property\n    def size(self):\n        return self._size\n\n"
            "    @size.setter\n    def size(self, value):\n        self._size = value\n",
            note="A property setter reuses the name on purpose.",
        ),
        good(
            "src/parse.py",
            "from typing import overload\n\n\n@overload\ndef parse(x: int) -> int: ...\n"
            "@overload\ndef parse(x: str) -> str: ...\ndef parse(x):\n    return x\n\n\n"
            "try:\n    from fast import speedup\nexcept ImportError:\n"
            "    def speedup(x):\n        return x\n",
            note="Overload stubs, and a fallback in another block.",
        ),
    ],
    "python/star-import": [
        bad("src/paths.py", "from os.path import *  # expect\n\nROOT = join('a', 'b')\n"),
        bad(
            "src/app/views.py",
            "from .models import *  # expect\n\n\ndef index():\n    return User\n",
            note="Relative star imports outside __init__.py count.",
        ),
        good(
            "src/app/__init__.py",
            "from .models import *\nfrom .views import *\n",
            note="Re-exports from a package's __init__.py.",
        ),
        good("src/paths.py", "from os.path import join\n\nROOT = join('a', 'b')\n"),
    ],
    "python/requests-without-timeout": [
        bad(
            "src/client.py",
            "import requests\n\n\ndef fetch(url):\n"
            "    return requests.get(url).json()  # expect\n",
        ),
        bad(
            "src/upload.py",
            "import requests\n\n\ndef upload(url, data):\n"
            "    with requests.Session() as session:\n"
            "        session.post(url, data=data, timeout=None)  # expect\n",
            note="A session call with timeout=None waits forever too.",
        ),
        bad(
            "src/feeds.py",
            "import httpx\n\n\ndef feed(url):\n    client = httpx.Client(timeout=None)\n"
            "    return client.get(url)  # expect\n",
            note="An httpx client whose default timeout was turned off.",
        ),
        good(
            "src/client.py",
            "import requests\n\nTIMEOUT = (3, 10)\n\n\ndef fetch(url, **options):\n"
            "    requests.post(url, **options)\n"
            "    return requests.get(url, timeout=TIMEOUT).json()\n",
            note="An explicit timeout, and **options that may carry one.",
        ),
        good(
            "src/feeds.py",
            "import httpx\n\n\ndef feed(url):\n    with httpx.Client(timeout=10) as client:\n"
            "        return client.get(url)\n\n\ndef ping(url):\n    return httpx.head(url)\n",
            note="httpx has a 5 s default timeout; a configured client counts as set.",
        ),
    ],
    "python/signature-break": [
        bad(
            "src/billing.py",
            "def charge(amount, customer):  # expect\n    return customer.pay(amount)\n",
            old="def charge(customer, amount):\n    return customer.pay(amount)\n",
            note="Swapped required parameters break positional callers.",
        ),
        bad(
            "src/mailer.py",
            "class Mailer:\n    def send(self, to, body, priority):  # expect\n"
            "        return (to, body, priority)\n",
            old="class Mailer:\n    def send(self, to, body):\n        return (to, body)\n",
            note="A new required parameter breaks every existing call.",
        ),
        bad(
            "src/users.py",
            "def rename(user, *, new_name):  # expect\n    user.name = new_name\n",
            old="def rename(user, *, name):\n    user.name = name\n",
            note="A renamed required keyword parameter.",
        ),
        good(
            "src/mailer.py",
            "class Mailer:\n    def send(self, to, body, priority=0):\n"
            "        return (to, body, priority)\n",
            old="class Mailer:\n    def send(self, to, body):\n        return (to, body)\n",
            note="A new optional parameter keeps old calls working.",
        ),
        good(
            "src/billing.py",
            "def _charge(amount, customer):\n    return customer.pay(amount)\n",
            old="def _charge(customer, amount):\n    return customer.pay(amount)\n",
            note="Private functions may change freely.",
        ),
        good(
            "tests/test_billing.py",
            "def make_customer(name, balance):\n    return (name, balance)\n",
            old="def make_customer(name):\n    return (name, 0)\n",
            note="Test helpers are not public API.",
        ),
    ],
    "python/loop-closure": [
        bad(
            "src/menu.py",
            "def build(menu, names):\n    for name in names:\n"
            "        menu.append(lambda: menu.open(name))  # expect\n",
            note="Every callback opens the last name.",
        ),
        bad(
            "src/scale.py",
            "SCALERS = [lambda x: x * factor for factor in range(3)]  # expect\n",
        ),
        bad(
            "src/jobs.py",
            "import threading\n\n\ndef start(jobs):\n    for job in jobs:\n"
            "        def work():  # expect\n            job.run()\n"
            "        threading.Thread(target=work).start()\n",
            note="The thread may run after the loop moved on.",
        ),
        good(
            "src/menu.py",
            "def build(menu, names):\n    for name in names:\n"
            "        menu.append(lambda name=name: menu.open(name))\n",
            note="Binding the value as a default fixes it.",
        ),
        good(
            "src/table.py",
            "def sort_columns(rows, columns):\n    for col in columns:\n"
            "        rows = sorted(rows, key=lambda row: row[col])\n    return rows\n",
            note="The lambda is used at once, inside the iteration.",
        ),
    ],
    "python/raise-without-from": [
        bad(
            "src/config.py",
            "def port(env):\n    try:\n        return int(env['PORT'])\n    except KeyError:\n"
            "        raise ConfigError('PORT is not set')  # expect\n",
        ),
        bad(
            "src/convert.py",
            "def to_int(text):\n    try:\n        return int(text)\n    except ValueError:\n"
            "        raise TypeError  # expect\n",
        ),
        good(
            "src/config.py",
            "def port(env):\n    try:\n        return int(env['PORT'])\n    except KeyError as exc:\n"
            "        raise ConfigError('PORT is not set') from exc\n",
        ),
        good(
            "src/main.py",
            "def main(run):\n    try:\n        run()\n    except KeyboardInterrupt:\n"
            "        raise SystemExit(130)\n    except OSError as exc:\n        log(exc)\n"
            "        raise\n",
            note="An exit and a bare re-raise.",
        ),
    ],
    "python/eq-none": [
        bad("src/users.py", "def anonymous(user):\n    return user.id == None  # expect\n"),
        bad(
            "src/orders.py",
            "def shipped(order):\n    if order.shipped_at != None:  # expect\n        return True\n"
            "    return False\n",
        ),
        good("src/users.py", "def anonymous(user):\n    return user.id is None\n"),
        good(
            "src/queries.py",
            "def active(session, User):\n"
            "    return session.query(User).filter(User.deleted_at == None).all()\n",
            note="SQLAlchemy filters need == None to build IS NULL.",
        ),
    ],
    "python/utcnow": [
        bad(
            "src/audit.py",
            "from datetime import datetime\n\n\ndef stamp():\n"
            "    return datetime.utcnow()  # expect\n",
        ),
        bad(
            "src/events.py",
            "import datetime\n\n\ndef when(ts):\n"
            "    return datetime.datetime.utcfromtimestamp(ts)  # expect\n",
        ),
        good(
            "src/audit.py",
            "from datetime import datetime, timezone\n\n\ndef stamp():\n"
            "    return datetime.now(timezone.utc)\n",
        ),
        good(
            "src/clock.py",
            "import arrow\n\n\ndef stamp():\n    return arrow.utcnow()\n",
            note="arrow returns an aware time.",
        ),
    ],
    "python/print-call": [
        bad(
            "src/app/service.py",
            "def charge(order):\n    print('charging', order.id)  # expect\n"
            "    return order.total\n",
            note="Opt-in: enable it in config.",
        ),
        bad(
            "src/app/cache.py",
            "def get(cache, key):\n    value = cache.get(key)\n"
            "    print(value)  # expect\n    return value\n",
            old="def get(cache, key):\n    value = cache.get(key)\n    return value\n",
        ),
        good(
            "scripts/release.py",
            "def main():\n    print('released')\n",
            note="Scripts print by design.",
        ),
        good(
            "src/app/report.py",
            "import argparse\nimport sys\n\n\ndef warn(msg):\n    print(msg, file=sys.stderr)\n\n\n"
            "def main():\n    parser = argparse.ArgumentParser()\n    parser.parse_args()\n"
            "    print('ok')\n",
            note="A module that imports argparse is a command-line module.",
        ),
        Example(
            kind="good",
            files={
                "src/app/__main__.py": Change(new="print('hello')\n"),
                "src/app/tools/fmt.py": Change(
                    new="import sys\n\n\ndef warn(msg):\n    print(msg, file=sys.stderr)\n"
                ),
            },
            note="__main__.py, and print with an explicit stream.",
        ),
    ],
}
