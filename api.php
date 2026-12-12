<?php
/**
 * FuryShield — JSON API для веб-интерфейса.
 *
 *   POST action=start  mode=site|server  target=…  consent=1  [password=…]
 *        → { ok, token, target, modules: [{id,title}] }
 *   POST action=run    token=…  module=…
 *        → { ok, module, title, status, note, findings: [...] }
 *
 * Сервер не хранит состояние: между шагами передаётся подписанный токен.
 */
require __DIR__ . '/src/bootstrap.php';

use FuryShield\Config;
use FuryShield\Lang;
use FuryShield\RateLimit;
use FuryShield\Scanner;
use FuryShield\Token;
use FuryShield\Util;

@set_time_limit(90);
@ini_set('display_errors', '0');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

function fs_out(array $data, $code = 200)
{
    http_response_code($code);
    echo Util::json($data);
    exit;
}
function fs_fail($message, $code = 400)
{
    fs_out(['ok' => false, 'error' => $message], $code);
}

$ui = Lang::ui();
if (!isset($_SERVER['REQUEST_METHOD']) || $_SERVER['REQUEST_METHOD'] !== 'POST') {
    fs_fail($ui['err_method'], 405);
}
// запросы принимаются только со страницы самого FuryShield
if (!empty($_SERVER['HTTP_ORIGIN']) && !empty($_SERVER['HTTP_HOST'])) {
    $originHost = parse_url($_SERVER['HTTP_ORIGIN'], PHP_URL_HOST);
    $originPort = parse_url($_SERVER['HTTP_ORIGIN'], PHP_URL_PORT);
    $origin = $originHost . ($originPort ? ':' . $originPort : '');
    if (strcasecmp($origin, $_SERVER['HTTP_HOST']) !== 0) {
        fs_fail($ui['err_method'], 403);
    }
}

$action = isset($_POST['action']) ? (string) $_POST['action'] : '';
$ip = Util::clientIp();

// Без постоянного секрета токены можно было бы подделать, а без хранилища не работают ограничения:
// в таком случае веб-режим выключен (командная строка работает).
if (!Util::secretPersistent()) {
    fs_fail($ui['err_storage'], 503);
}

if ($action === 'start') {
    $mode = isset($_POST['mode']) && $_POST['mode'] === 'server' ? 'server' : 'site';
    $adminPass = (string) Config::get('admin_password', '');
    $needAuth = $mode === 'server' || !Config::get('public_site_scan', true);
    $given = isset($_POST['password']) ? (string) $_POST['password'] : '';
    $isAdmin = false;

    if ($needAuth && $adminPass === '') {
        fs_fail($ui['err_disabled'], 403);
    }
    if ($adminPass !== '' && ($needAuth || $given !== '')) {
        // после 6 неудач с одного адреса пароль не проверяется вовсе — иначе его можно перебирать
        if (!RateLimit::hit('auth', $ip, 6, 900, false)) {
            fs_fail($ui['err_auth_rate'], 429);
        }
        if (hash_equals($adminPass, $given)) {
            $isAdmin = true;
        } else {
            RateLimit::hit('auth', $ip, 6, 900);
            usleep(400000);
            fs_fail($ui['err_auth'], 403);
        }
    }

    if ($mode === 'site') {
        if (empty($_POST['consent'])) {
            fs_fail($ui['err_consent']);
        }
        $perHour = (int) Config::get('rate_limit_per_hour', 12);
        // попытки (включая неудачные подтверждения владения) и сами проверки считаются отдельно
        if (!RateLimit::hit('try', $ip, $perHour * 4, 3600) || !RateLimit::hit('scan', $ip, $perHour, 3600, false)) {
            fs_fail($ui['err_rate'], 429);
        }
        $start = Scanner::startSite(isset($_POST['target']) ? (string) $_POST['target'] : '');
        // посторонний посетитель может проверять только сайт, владение которым подтверждено
        if (!isset($start['error']) && !$isAdmin && Config::get('verify_ownership', true)) {
            $own = Scanner::ownership($start['target']);
            if (!$own['ok']) {
                unset($own['ok']);
                fs_out(['ok' => false, 'need_verify' => true, 'verify' => $own, 'can_password' => $adminPass !== '', 'error' => $ui['verify_needed']]);
            }
        }
        if (!isset($start['error']) && !RateLimit::hit('scan', $ip, $perHour, 3600)) {
            fs_fail($ui['err_rate'], 429);
        }
    } else {
        $start = Scanner::startServer();
    }
    if (isset($start['error'])) {
        fs_fail($start['error']);
    }
    $t = $start['target'];
    fs_out([
        'ok'      => true,
        'token'   => Token::make($t),
        'target'  => ['input' => $t['input'], 'url' => $t['url'], 'host' => $t['host'], 'ip' => $t['ip']],
        'mode'    => $mode,
        'modules' => Scanner::modules($mode),
        'version' => FS_VERSION,
    ]);
}

if ($action === 'run') {
    $t = Token::read(isset($_POST['token']) ? $_POST['token'] : '');
    if (!$t) {
        fs_fail($ui['err_token'], 403);
    }
    $module = isset($_POST['module']) ? preg_replace('/[^a-z]/', '', (string) $_POST['module']) : '';
    $allowed = array_column(Scanner::modules($t['mode']), 'id');
    if (!in_array($module, $allowed, true)) {
        fs_fail($ui['err_method']);
    }
    // каждый модуль выполняется один раз на токен: повторно использовать токен нельзя
    if (empty($t['jti']) || !RateLimit::claimRun($t['jti'], $module)) {
        fs_fail($ui['err_token'], 403);
    }
    // общий предел запросов на один адрес — защита от использования API в обход интерфейса
    if (!RateLimit::hit('run', $ip, max(60, (int) Config::get('rate_limit_per_hour', 12) * 8), 3600)) {
        fs_fail($ui['err_rate'], 429);
    }
    fs_out(['ok' => true] + Scanner::runModule($t, $module));
}

fs_fail($ui['err_method']);
