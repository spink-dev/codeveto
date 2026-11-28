<?php

declare(strict_types=1);

/*
 * Front controller.
 *
 * Pages are looked up in a fixed map; the request never names a file.
 * (The legacy version did include $_GET['page'] . '.php' and extract($_GET).)
 */

require_once __DIR__ . '/../vendor/autoload.php';
require_once $_SERVER['DOCUMENT_ROOT'] . '/../config/bootstrap.php';

use App\Http\Request;
use App\Http\Response;
use App\View\Renderer;

const PAGES = [
    'home' => 'home.phtml',
    'about' => 'about.phtml',
    'contact' => 'contact.phtml',
    'search' => 'search.phtml',
];

$request = Request::fromGlobals();
$route = (string) ($_GET['page'] ?? 'home');
$template = PAGES[$route] ?? null;

if ($template === null) {
    (new Response(404, 'Not found'))->send();
    exit;
}

// Optional per-site overrides: a missing file is fine, so check first.
$overrides = __DIR__ . '/../config/overrides.php';
if (is_file($overrides)) {
    require $overrides;
}

$debug = isset($_GET['debug']) && getenv('APP_ENV') === 'dev';
require $debug ? __DIR__ . '/../config/debug.php' : __DIR__ . '/../config/quiet.php';

$query = trim((string) filter_input(INPUT_GET, 'q', FILTER_UNSAFE_RAW));
$page = max(1, (int) ($_GET['p'] ?? 1));

$renderer = new Renderer(__DIR__ . '/../templates');
$vars = [
    'title' => ucfirst($route),
    'query' => $query,
    'page' => $page,
    'user' => $request->user(),
];

$body = $renderer->render($template, $vars);

// Normalise whitespace in the generated HTML, case-insensitive and Unicode-aware.
$body = preg_replace('/>\s+</u', '> <', $body);
$body = preg_replace(['/\r\n?/', '#[ \t]+$#mi'], ["\n", ''], $body);
$slug = preg_replace('{[^a-z0-9]+}i', '-', strtolower($route));

$cache = sys_get_temp_dir() . '/page-' . $slug . '.html';
$stale = !is_file($cache) || filemtime($cache) < time() - 300;
if ($stale && file_put_contents($cache, $body, LOCK_EX) === false) {
    error_log('Could not write the page cache: ' . print_r(error_get_last(), true));
}

(new Response(200, $body, ['Content-Type' => 'text/html; charset=utf-8']))->send();
