<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Http;
use FuryShield\VulnDb;

/** Заголовки безопасности, cookie, CORS, лишние сведения о сервере. */
class SiteHeaders
{
    public static function run(array $t, Findings $f)
    {
        $url = $t['url'] . $t['path'];
        $res = Http::fetch($url, ['max_body' => 4000]);
        if ($res['error'] || !$res['status']) {
            return ['status' => 'skipped', 'note' => (string) $res['error']];
        }
        $https = stripos($res['url'], 'https://') === 0;

        // ── Content-Security-Policy ──
        $csp = Http::header($res, 'content-security-policy');
        if ($csp === null) {
            $ro = Http::header($res, 'content-security-policy-report-only');
            $f->add('csp_missing', [], $ro !== null ? 'Content-Security-Policy-Report-Only: ' . $ro : '');
        } else {
            $scriptSrc = self::directive($csp, 'script-src');
            if ($scriptSrc === null) {
                $scriptSrc = self::directive($csp, 'default-src');
            }
            $weak = $scriptSrc === null
                || (stripos($scriptSrc, "'unsafe-inline'") !== false && !preg_match("/'(nonce|sha\\d+)-/i", $scriptSrc))
                || stripos($scriptSrc, "'unsafe-eval'") !== false
                || preg_match('/(^|\s)\*(\s|$)/', $scriptSrc);
            if ($weak) {
                $f->add('csp_unsafe', [], $csp);
            } else {
                $f->add('csp_ok', [], $csp);
            }
        }

        // ── защита от встраивания во фрейм ──
        $xfo = Http::header($res, 'x-frame-options');
        if ($xfo === null && ($csp === null || self::directive($csp, 'frame-ancestors') === null)) {
            $f->add('clickjacking');
        } else {
            $f->add('clickjacking_ok');
        }

        $nosniff = Http::header($res, 'x-content-type-options');
        if ($nosniff === null || stripos($nosniff, 'nosniff') === false) {
            $f->add('nosniff_missing');
        }
        $ref = Http::header($res, 'referrer-policy');
        if ($ref === null || stripos($ref, 'unsafe-url') !== false) {
            $f->add('referrer_missing', [], $ref !== null ? 'Referrer-Policy: ' . $ref : '');
        }
        if (Http::header($res, 'permissions-policy') === null && Http::header($res, 'feature-policy') === null) {
            $f->add('permissions_missing');
        }

        // ── лишние сведения ──
        $server = Http::header($res, 'server');
        if ($server !== null && preg_match('/\d+\.\d+/', $server)) {
            $f->add('server_version', ['value' => $server], 'Server: ' . $server);
        }
        if ($server !== null && ($v = VulnDb::webServer($server))) {
            $f->add('vuln_webserver', $v + ['date' => VulnDb::date()], 'Server: ' . $server);
        }
        $xpb = (string) Http::header($res, 'x-powered-by');
        if (preg_match('~PHP/(\d+\.\d+)\.(\d+)~i', $xpb, $pm)) {
            $phpVer = $pm[1] . '.' . $pm[2];
            $end = LocalPhp::eolTime($pm[1]);
            $distroPkg = (bool) preg_match('~ubuntu|deb\d|\+deb|\.el\d~i', $xpb);
            if ($end !== null && $end < time() && $distroPkg) {
                // пакет дистрибутива: исправления выходят, пока поддерживается сама система
                $f->add('php_distro_remote', ['version' => $phpVer, 'branch' => $pm[1]], 'X-Powered-By: ' . $xpb);
            } elseif ($distroPkg) {
                // по номеру версии пакета дистрибутива судить об уязвимостях нельзя
            } elseif ($end !== null && $end < time()) {
                $f->add('php_eol_remote', ['version' => $phpVer, 'branch' => $pm[1]], 'X-Powered-By: ' . $xpb);
            } elseif ($pv = VulnDb::php($phpVer)) {
                $f->add('vuln_php', ['version' => $phpVer, 'fixed' => $pv['fixed'], 'cve' => $pv['cve'], 'date' => VulnDb::date()],
                    'X-Powered-By: ' . $xpb, $pv['level'] === 'exploited' ? 'high' : 'medium');
            }
        }
        $leaks = [];
        foreach (['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator'] as $h) {
            $v = Http::header($res, $h);
            if ($v !== null) {
                $leaks[] = $h . ': ' . $v;
            }
        }
        if ($leaks) {
            $f->add('powered_by', [], implode("\n", $leaks));
        }

        // ── cookie (значения в отчёт не попадают) ──
        $cookies = [];
        foreach (isset($res['headers']['set-cookie']) ? $res['headers']['set-cookie'] : [] as $line) {
            $parts = explode(';', $line);
            $name = trim(explode('=', $parts[0], 2)[0]);
            if ($name === '') {
                continue;
            }
            $flags = strtolower(implode(';', array_slice($parts, 1)));
            $life = 0;
            if (preg_match('/max-age\s*=\s*(\d+)/', $flags, $mm)) {
                $life = (int) $mm[1];
            } elseif (preg_match('/expires\s*=\s*([^;]+)/', $flags, $mm) && ($ts = strtotime($mm[1]))) {
                $life = $ts - time();
            }
            $cookies[$name] = [
                'secure'   => (bool) preg_match('/(^|;)\s*secure\s*(;|$)/', $flags),
                'httponly' => (bool) preg_match('/(^|;)\s*httponly\s*(;|$)/', $flags),
                'samesite' => strpos($flags, 'samesite') !== false,
                'days'     => (int) floor($life / 86400),
                'session'  => (bool) preg_match('/sess|sid$|^sid|auth|token|login|user|jwt|remember|csrf|xsrf/i', $name),
            ];
        }
        if ($cookies) {
            $noSecure = $noHttp = $noSame = [];
            $sessNoHttp = false;
            foreach ($cookies as $name => $c) {
                if ($https && !$c['secure']) {
                    $noSecure[] = $name;
                }
                // CSRF-токены часто намеренно читаются скриптом — их не считаем
                if (!$c['httponly'] && !preg_match('/csrf|xsrf/i', $name)) {
                    $noHttp[] = $name;
                    $sessNoHttp = $sessNoHttp || $c['session'];
                }
                if (!$c['samesite']) {
                    $noSame[] = $name;
                }
            }
            if ($noSecure) {
                $f->add('cookie_no_secure', [], implode(', ', $noSecure));
            }
            if ($noHttp) {
                $f->add('cookie_no_httponly', [], implode(', ', $noHttp), $sessNoHttp ? 'medium' : 'low');
            }
            if ($noSame) {
                $f->add('cookie_no_samesite', [], implode(', ', $noSame));
            }
            $long = [];
            foreach ($cookies as $name => $c) {
                if ($c['session'] && $c['days'] > 30 && !preg_match('/csrf|xsrf/i', $name)) {
                    $long[] = $name . ' — ' . $c['days'];
                }
            }
            if ($long) {
                $f->add('cookie_long_life', [], implode("\n", $long));
            }
            $hasSession = false;
            foreach ($cookies as $c) {
                $hasSession = $hasSession || $c['session'];
            }
            $cc = strtolower((string) Http::header($res, 'cache-control'));
            if ($hasSession && !preg_match('/no-store|private|no-cache/', $cc)) {
                $f->add('cache_sensitive', [], 'Cache-Control: ' . ($cc !== '' ? $cc : '—'));
            }
            if (!$noSecure && !$noHttp && !$noSame) {
                $f->add('cookies_ok', [], implode(', ', array_keys($cookies)));
            }
        }

        // ── CORS ──
        $probe = 'https://furyshield-cors-check.example';
        $fakeHost = 'fs-host-check.example';
        $reqs = [
            'cors'  => [$res['url'], ['max_body' => 500, 'headers' => ['Origin: ' . $probe]]],
            'null'  => [$res['url'], ['max_body' => 500, 'headers' => ['Origin: null']]],
            'trace' => [$res['url'], ['max_body' => 2000, 'method' => 'TRACE']],
            'xfh'   => [$res['url'], ['max_body' => 300000, 'headers' => ['X-Forwarded-Host: ' . $fakeHost]]],
        ];
        // небольшая серия одновременных запросов: есть ли ограничение частоты
        for ($i = 0; $i < 12; $i++) {
            $reqs['burst' . $i] = [$res['url'], ['max_body' => 300, 'timeout' => 8]];
        }
        $extra = Http::multi($reqs, 16);

        $nullCors = $extra['null'];
        if (trim((string) Http::header($extra['cors'], 'access-control-allow-origin')) !== $probe
            && trim((string) Http::header($nullCors, 'access-control-allow-origin')) === 'null'
            && strtolower(trim((string) Http::header($nullCors, 'access-control-allow-credentials'))) === 'true') {
            $f->add('cors_reflect_creds', [], "Access-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: true");
        }
        $xfh = $extra['xfh'];
        if (!$xfh['error'] && (stripos((string) Http::header($xfh, 'location'), $fakeHost) !== false || stripos($xfh['body'], $fakeHost) !== false)) {
            $f->add('host_header_injection', [], 'X-Forwarded-Host: ' . $fakeHost);
        }
        $okBurst = 0;
        $limited = false;
        for ($i = 0; $i < 12; $i++) {
            $b = $extra['burst' . $i];
            if (in_array($b['status'], [429, 503], true)) {
                $limited = true;
            } elseif (!$b['error'] && $b['status'] === $res['status']) {
                $okBurst++;
            }
        }
        if (!$limited && $okBurst === 12) {
            $f->add('no_rate_limit');
        }

        // ── защита от DDoS / CDN ──
        $shield = false;
        foreach (['cf-ray', 'x-sucuri-id', 'x-qrator-ip', 'x-amz-cf-id', 'x-iinfo', 'x-akamai-transformed', 'x-ddos-protection', 'x-cdn', 'x-fastly-request-id', 'x-served-by', 'x-yandex-req-id', 'x-ngenix-id'] as $h) {
            $shield = $shield || Http::header($res, $h) !== null;
        }
        if (!$shield && $server !== null && preg_match('/cloudflare|ddos-guard|qrator|variti|stormwall|akamai|sucuri|imperva|incapsula|fastly|cloudfront|servicepipe|curator|ngenix|g-core|gcore/i', $server)) {
            $shield = true;
        }
        if (!$shield) {
            $f->add('no_ddos_protection');
        }
        if (Http::header($res, 'cross-origin-opener-policy') === null) {
            $f->add('coop_missing');
        }
        $cors = $extra['cors'];
        $acao = Http::header($cors, 'access-control-allow-origin');
        if ($acao !== null && trim($acao) === $probe) {
            $creds = Http::header($cors, 'access-control-allow-credentials');
            if ($creds !== null && strtolower(trim($creds)) === 'true') {
                $f->add('cors_reflect_creds', [], "Access-Control-Allow-Origin: $acao\nAccess-Control-Allow-Credentials: true");
            } else {
                $f->add('cors_reflect', [], 'Access-Control-Allow-Origin: ' . $acao);
            }
        }
        $trace = $extra['trace'];
        if (!$trace['error'] && $trace['status'] === 200 && stripos($trace['body'], 'TRACE /') === 0) {
            $f->add('trace_enabled');
        }

        return ['status' => 'done'];
    }

    private static function directive($csp, $name)
    {
        foreach (explode(';', $csp) as $part) {
            $part = trim($part);
            if (stripos($part, $name . ' ') === 0 || strtolower($part) === $name) {
                return trim(substr($part, strlen($name)));
            }
        }
        return null;
    }
}
