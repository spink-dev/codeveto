"""Examples for the php pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "php/preg-replace-eval": [
        bad(
            "lib/markup.php",
            "<?php\n"
            "function bbcode(string $text): string\n"
            "{\n"
            "    return preg_replace('/<b>(.*?)<\\/b>/e', 'ucfirst(\"$1\")', $text);  // expect\n"
            "}\n",
            note="The replacement runs as PHP with the matched text pasted in.",
        ),
        bad(
            "lib/slug.php",
            "<?php\n"
            "$patterns = ['/\\s+/', '#%([0-9a-f]{2})#ie'];\n"
            "$slug = preg_replace(  // expect\n"
            "    ['/\\s+/', '#%([0-9a-f]{2})#ie'],\n"
            "    ['-', 'chr(hexdec(\"$1\"))'],\n"
            "    $title\n"
            ");\n",
            note="An array of patterns: one with e is enough. The bare array is not a call.",
        ),
        good(
            "lib/markup.php",
            "<?php\n"
            "function bbcode(string $text): string\n"
            "{\n"
            "    return preg_replace_callback(\n"
            "        '/<b>(.*?)<\\/b>/',\n"
            "        fn (array $m): string => '<b>' . strtoupper($m[1]) . '</b>',\n"
            "        $text\n"
            "    );\n"
            "}\n",
            note="The fix: preg_replace_callback with a closure.",
        ),
        good(
            "lib/clean.php",
            "<?php\n"
            "// Never use preg_replace('/x/e', ...): the /e modifier evaluates code.\n"
            "$clean = preg_replace('/[^a-z0-9]+/i', '-', $slug);\n"
            "$name = preg_replace('{\\s+}u', ' ', $name);\n"
            "$help = \"preg_replace('/(.)/e', ...)\";\n",
            note="Modifiers without e, a brace delimiter, the construct in a comment or string.",
        ),
    ],
    "php/extract-superglobal": [
        bad(
            "public/search.php",
            "<?php\nextract($_GET);  // expect\n$results = $repository->search($q, (int) $page);\n",
            note="?isAdmin=1 now sets $isAdmin.",
        ),
        bad(
            "src/Controller/legacy.php",
            "<?php\n"
            "function handle(array $defaults): void\n"
            "{\n"
            "    extract(array_merge($defaults, $_POST), EXTR_SKIP);  // expect\n"
            "    render($template, compact('title', 'body'));\n"
            "}\n",
            note="EXTR_SKIP does not help: the client still creates variables.",
        ),
        good(
            "public/search.php",
            "<?php\n"
            "$q = (string) filter_input(INPUT_GET, 'q');\n"
            "$page = max(1, (int) ($_GET['page'] ?? 1));\n"
            "$results = $repository->search($q, $page);\n",
            note="Read the parameters by name.",
        ),
        good(
            "src/View/Renderer.php",
            "<?php\n"
            "final class Renderer\n"
            "{\n"
            "    public function render(string $file, array $vars): string\n"
            "    {\n"
            "        extract($vars, EXTR_SKIP);\n"
            "        ob_start();\n"
            "        include $file;\n"
            "        return (string) ob_get_clean();\n"
            "    }\n"
            "}\n",
            note="Template variables from the application, not the request.",
        ),
    ],
    "php/include-from-input": [
        bad(
            "public/index.php",
            "<?php\n"
            "$page = $_GET['page'] ?? 'home';\n"
            "include 'pages/' . $_GET['page'] . '.php';  // expect\n",
            note="?page=../../uploads/shell picks any file on disk.",
        ),
        bad(
            "public/view.php",
            "<p>Header</p>\n"
            "<?php require_once \"templates/{$_REQUEST['tpl']}.phtml\"; ?>  // expect\n"
            "<p>Footer</p>\n",
            note="Interpolated into the path inside a template.",
        ),
        good(
            "public/index.php",
            "<?php\n"
            "$pages = ['home' => 'home.php', 'about' => 'about.php'];\n"
            "$page = $pages[$_GET['page'] ?? 'home'] ?? 'home.php';\n"
            "include __DIR__ . '/pages/' . $page;\n"
            "require isset($_GET['debug']) ? 'debug.php' : 'quiet.php';\n",
            note="An allow-list lookup, and a superglobal used only in isset().",
        ),
        good(
            "public/bootstrap.php",
            "<?php\n"
            "require_once $_SERVER['DOCUMENT_ROOT'] . '/../vendor/autoload.php';\n"
            "// include $_GET['page'];\n"
            "$this->include($_GET['x']);\n",
            note="DOCUMENT_ROOT is server config; a comment and a method named include.",
        ),
    ],
    "php/removed-mysql-api": [
        bad(
            "includes/db.php",
            "<?php\n"
            "$link = mysql_connect($host, $user, $password);  // expect\n"
            "mysql_select_db($name, $link);  // expect\n",
        ),
        bad(
            "admin/users.php",
            "<?php\n"
            '$result = \\mysql_query("SELECT * FROM users WHERE id = $id");  // expect\n'
            "while ($row = mysql_fetch_assoc($result)) {  // expect\n"
            "    echo $row['name'];\n"
            "}\n",
            note="Fatal on PHP 7+, and the API has no prepared statements.",
        ),
        good(
            "includes/db.php",
            "<?php\n"
            "$link = mysqli_connect($host, $user, $password, $name);\n"
            "$stmt = mysqli_prepare($link, 'SELECT name FROM users WHERE id = ?');\n"
            "mysqli_stmt_bind_param($stmt, 'i', $id);\n",
            note="mysqli is the supported extension.",
        ),
        good(
            "src/Legacy/Shim.php",
            "<?php\n"
            "// mysql_query() was removed in PHP 7; this shim maps it to PDO.\n"
            "function mysql_escape(string $s): string { return addslashes($s); }\n"
            "$db->mysql_query($sql);\n"
            "$ok = function_exists('mysql_connect');\n",
            note="A declaration, a method, a comment and a string.",
        ),
    ],
    "php/debug-output": [
        bad(
            "app/Http/Controllers/OrderController.php",
            "<?php\n"
            "public function store(Request $request)\n"
            "{\n"
            "    $order = Order::create($request->validated());\n"
            "    dd($order);  // expect\n"
            "}\n",
            note="dd() stops the request and dumps the model.",
        ),
        bad(
            "public/checkout.php",
            "<?php\nvar_dump($cart);  // expect\nprint_r($_SESSION);  // expect\n",
        ),
        good(
            "app/Services/Payments.php",
            "<?php\n"
            "$this->logger->debug('payment', ['payload' => print_r($payload, true)]);\n"
            "$orders->dump();\n"
            "// var_dump($payload);\n"
            "$hint = 'call dd($x) to inspect';\n",
            note="print_r returning a string, a collection method, a comment and a string.",
        ),
        good(
            "src/Support/Dumpable.php",
            "<?php\n"
            "trait Dumpable\n"
            "{\n"
            "    public function dd(...$args): never\n"
            "    {\n"
            "        dd($this, ...$args);\n"
            "    }\n"
            "\n"
            "    public function dumpRawSql(): static\n"
            "    {\n"
            "        dump($this->toRawSql());\n"
            "        return $this;\n"
            "    }\n"
            "}\n",
            note="dd() and dump*() methods delegate to the helpers on purpose.",
        ),
    ],
    "php/error-suppression": [
        bad(
            "src/Cache/FileStore.php",
            "<?php\n$data = @file_get_contents($path);  // expect\n@unlink($path);  // expect\n",
        ),
        bad(
            "templates/footer.phtml",
            "<footer>\n  <?= @$this->escape($site->title()) ?>  // expect\n</footer>\n",
            note="A method call in a template's code region.",
        ),
        good(
            "src/Cache/FileStore.php",
            "<?php\n"
            "if (is_file($path)) {\n"
            "    $data = file_get_contents($path);\n"
            "}\n"
            "@trigger_error('FileStore::get() is deprecated.', E_USER_DEPRECATED);\n",
            note="Check first; the Symfony deprecation idiom is not reported.",
        ),
        good(
            "templates/contact.phtml",
            "<p>Write to team@example.com or @support(soon)</p>\n"
            "<?php\n"
            "/** @param string $to @see mail() */\n"
            "$mail = 'help@example.com';\n"
            "?>\n",
            note="An @ in markup, a docblock tag and a string.",
        ),
    ],
}
