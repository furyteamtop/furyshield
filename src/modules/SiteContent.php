<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Http;

/** Содержимое страницы: смешанный контент, формы, библиотеки, режим отладки, CMS. */
class SiteContent
{
    public static function run(array $t, Findings $f)
    {
        $res = Http::fetch($t['url'] . $t['path']);
        if ($res['error'] || !$res['status']) {
            return ['status' => 'skipped', 'note' => (string) $res['error']];
        }
        $html = $res['body'];
        $https = stripos($res['url'], 'https://') === 0;
        $pageHost = strtolower((string) parse_url($res['url'], PHP_URL_HOST));

        // ── смешанный контент ──
        if ($https) {
            $active = $passive = [];
            if (preg_match_all('~<(script|iframe|embed|object|link|img|audio|video|source)\b[^>]*?\b(?:src|href|data)\s*=\s*["\']?(http://[^"\'\s>]+)~i', $html, $m, PREG_SET_ORDER)) {
                foreach ($m as $hit) {
                    $tag = strtolower($hit[1]);
                    if ($tag === 'link' && !preg_match('~rel\s*=\s*["\']?[^"\'>]*stylesheet~i', $hit[0])) {
                        continue;
                    }
                    if (in_array($tag, ['img', 'audio', 'video', 'source'], true)) {
                        $passive[$hit[2]] = 1;
                    } else {
                        $active[$hit[2]] = 1;
                    }
                }
            }
            if ($active) {
                $f->add('mixed_active', [], implode("\n", array_slice(array_keys($active), 0, 6)));
            }
            if ($passive) {
                $f->add('mixed_passive', [], implode("\n", array_slice(array_keys($passive), 0, 6)));
            }
            if (preg_match('~<form\b[^>]*\baction\s*=\s*["\']?(http://[^"\'\s>]+)~i', $html, $m)) {
                $f->add('form_http_action', [], $m[1]);
            }
        } elseif (preg_match('~<input\b[^>]*\btype\s*=\s*["\']?password~i', $html)) {
            $f->add('password_over_http');
        }

        // ── внешние скрипты без контроля целостности ──
        $scripts = [];
        $noSri = [];
        if (preg_match_all('~<script\b[^>]*\bsrc\s*=\s*["\']?([^"\'\s>]+)[^>]*>~i', $html, $m, PREG_SET_ORDER)) {
            foreach ($m as $hit) {
                $src = html_entity_decode($hit[1]);
                $scripts[] = $src;
                if (preg_match('~^(?:https?:)?//([^/:?#]+)~i', $src, $h)) {
                    $sh = strtolower($h[1]);
                    $same = $sh === $pageHost || $sh === 'www.' . $pageHost || 'www.' . $sh === $pageHost;
                    if (!$same && stripos($hit[0], 'integrity') === false) {
                        $noSri[$sh] = 1;
                    }
                }
            }
        }
        if ($noSri) {
            $f->add('sri_missing', ['count' => count($noSri)], implode(', ', array_slice(array_keys($noSri), 0, 10)));
        }

        // ── устаревшие библиотеки ──
        foreach ($scripts as $src) {
            if (preg_match('~jquery[/@.\-]v?(\d+\.\d+(?:\.\d+)?)(?:[/.\-]|$)~i', $src, $v) && stripos($src, 'jquery-ui') === false && stripos($src, 'migrate') === false) {
                if (version_compare($v[1], '3.5.0', '<')) {
                    $f->add('jquery_old', ['version' => $v[1]], $src);
                    break;
                }
            }
        }
        foreach ($scripts as $src) {
            if (preg_match('~bootstrap[/@.\-]v?(\d+\.\d+\.\d+)~i', $src, $v)) {
                $ver = $v[1];
                if (version_compare($ver, '3.4.1', '<') || (version_compare($ver, '4.0.0', '>=') && version_compare($ver, '4.3.1', '<'))) {
                    $f->add('bootstrap_old', ['version' => $ver], $src);
                    break;
                }
            }
        }

        // ── сообщения об ошибках прямо на странице ──
        if (preg_match('~<b>(?:Fatal error|Parse error|Warning|Notice|Deprecated)</b>:\s+.{0,200}? on line <b>\d+</b>|You have an error in your SQL syntax|Stack trace:\s*#0 |Uncaught (?:Exception|Error|PDOException)~is', $html, $m)) {
            $f->add('errors_visible', [], trim(strip_tags($m[0])));
        }

        // ── режим отладки на странице ошибки ──
        $probe = Http::get($t['url'] . '/fs-check-' . substr(md5(uniqid('', true)), 0, 10), ['max_body' => 200000]);
        if (!$probe['error'] && $probe['status'] >= 400) {
            $fw = self::debugFramework($probe['body']);
            if ($fw) {
                $f->add('debug_mode', ['framework' => $fw]);
            }
        }

        // ── отражение ввода без экранирования (безвредная метка, один запрос) ──
        $names = ['q' => 1, 's' => 1, 'search' => 1, 'query' => 1];
        if (preg_match_all('~<input\b[^>]*\bname\s*=\s*["\']?([a-zA-Z0-9_\-]{1,30})~', $html, $im)) {
            foreach (array_slice($im[1], 0, 6) as $n) {
                if (!preg_match('/pass|token|csrf|nonce/i', $n)) {
                    $names[$n] = 1;
                }
            }
        }
        $mark = 'fs' . substr(md5(uniqid('', true)), 0, 6);
        $payload = $mark . '"><i ' . $mark . '>';
        $qs = [];
        foreach (array_keys($names) as $n) {
            $qs[] = rawurlencode($n) . '=' . rawurlencode($payload);
        }
        $base = strtok($res['url'], '?#');
        $echo = Http::get($base . '?' . implode('&', $qs), ['max_body' => 600000]);
        if (!$echo['error'] && strpos($echo['body'], '"><i ' . $mark . '>') !== false) {
            $ctype = (string) Http::header($echo, 'content-type');
            if ($ctype === '' || stripos($ctype, 'html') !== false) {
                $f->add('reflected_input', [], implode(', ', array_keys($names)));
            }
        }

        // ── CMS ──
        $cms = null;
        $generator = null;
        if (preg_match('~<meta\b[^>]*name\s*=\s*["\']?generator["\']?[^>]*content\s*=\s*["\']([^"\']+)~i', $html, $m)
            || preg_match('~<meta\b[^>]*content\s*=\s*["\']([^"\']+)["\'][^>]*name\s*=\s*["\']?generator~i', $html, $m)) {
            $generator = trim(html_entity_decode($m[1]));
        }
        if (($generator && stripos($generator, 'WordPress') !== false) || preg_match('~/wp-(?:content|includes)/~i', $html)) {
            $cms = 'WordPress';
        } elseif (($generator && stripos($generator, 'Joomla') !== false) || preg_match('~/media/(?:jui|system)/js/~i', $html)) {
            $cms = 'Joomla';
        } elseif (($generator && stripos($generator, 'Drupal') !== false) || preg_match('~/sites/(?:default|all)/(?:files|themes|modules)/~i', $html)) {
            $cms = 'Drupal';
        } elseif (preg_match('~/bitrix/(?:js|templates|cache)/~i', $html)) {
            $cms = '1C-Bitrix';
        } elseif (preg_match('~/(?:catalog/view/theme|index\.php\?route=)~i', $html)) {
            $cms = 'OpenCart';
        } elseif ($generator && preg_match('~^(MODX|Tilda|Wix|TYPO3|PrestaShop|Shopify|Ghost|Hugo|Webflow)~i', $generator, $g)) {
            $cms = $g[1];
        }
        if ($cms) {
            $f->add('cms_detected', ['name' => $cms], $generator ? 'generator: ' . $generator : '');
        }
        if ($generator && preg_match('/\d+\.\d+/', $generator)) {
            $f->add('generator_version', ['value' => $generator], '<meta name="generator" content="' . $generator . '">');
        }

        // ── публичные страницы входа и особенности WordPress ──
        $reqs = [];
        foreach (['/wp-login.php', '/administrator/', '/bitrix/admin/', '/admin/', '/user/login', '/admin/login'] as $p) {
            $reqs['login:' . $p] = [$t['url'] . $p, ['max_body' => 60000, 'timeout' => 7]];
        }
        if ($cms === 'WordPress') {
            $reqs['wp:xmlrpc'] = [$t['url'] . '/xmlrpc.php', ['max_body' => 2000, 'timeout' => 7]];
            $reqs['wp:users'] = [$t['url'] . '/wp-json/wp/v2/users', ['max_body' => 60000, 'timeout' => 7]];
            $reqs['wp:readme'] = [$t['url'] . '/readme.html', ['max_body' => 20000, 'timeout' => 7]];
        }
        $out = Http::multi($reqs, 6);
        $logins = [];
        foreach ($out as $key => $r) {
            if (strncmp($key, 'login:', 6) === 0 && !$r['error'] && $r['status'] === 200
                && preg_match('~<input\b[^>]*\btype\s*=\s*["\']?password~i', $r['body'])) {
                $logins[] = substr($key, 6);
            }
        }
        if ($logins) {
            $f->add('admin_public', [], implode("\n", $logins));
        }
        if ($cms === 'WordPress') {
            $x = $out['wp:xmlrpc'];
            if (!$x['error'] && ($x['status'] === 405 || stripos($x['body'], 'XML-RPC server accepts POST requests only') !== false)) {
                $f->add('wp_xmlrpc');
            }
            $u = $out['wp:users'];
            if (!$u['error'] && $u['status'] === 200) {
                $list = json_decode($u['body'], true);
                if (is_array($list) && isset($list[0]['slug'])) {
                    $slugs = [];
                    foreach (array_slice($list, 0, 5) as $user) {
                        $slugs[] = (string) $user['slug'];
                    }
                    $f->add('wp_user_enum', [], implode(', ', $slugs));
                }
            }
            $rd = $out['wp:readme'];
            if (!$rd['error'] && $rd['status'] === 200 && stripos($rd['body'], 'WordPress') !== false && stripos($rd['body'], '<h1') !== false) {
                $f->add('wp_readme');
            }
        }

        if (!$f->hasIssues()) {
            $f->add('content_ok');
        }
        return ['status' => 'done'];
    }

    private static function debugFramework($body)
    {
        $marks = [
            'Laravel'  => '~Illuminate\\\\|laravel/framework|window\.ignite|Whoops! There was an error|flare-?client~i',
            'Symfony'  => '~Symfony\\\\Component\\\\.{0,400}(?:Stack Trace|Exception)|sf-toolbar|symfony/profiler~is',
            'Django'   => '~You\'re seeing this error because you have <code>DEBUG = True</code>|Django tried these URL patterns~i',
            'Flask / Werkzeug' => '~Werkzeug Debugger|Traceback \(most recent call last\)~i',
            'Ruby on Rails'    => '~Rails\.root:|Action Controller: Exception caught~i',
            'ASP.NET'  => '~Server Error in \'[^\']*\' Application\..{0,3000}Stack Trace:~is',
            'Yii'      => '~yii\\\\base\\\\|Yii Framework/\d|yii-debug-toolbar~i',
            'CodeIgniter' => '~CodeIgniter\\\\.{0,300}(?:Backtrace|SYSTEMPATH)~is',
        ];
        foreach ($marks as $name => $re) {
            if (preg_match($re, $body)) {
                return $name;
            }
        }
        return null;
    }
}
