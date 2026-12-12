<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Http;
use FuryShield\VulnDb;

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

        // ── ключи и токены прямо в коде страницы ──
        $secretPatterns = [
            'AWS access key'        => '~\b(AKIA|ASIA)[0-9A-Z]{16}\b~',
            'Google API key'        => '~\bAIza[0-9A-Za-z_\-]{35}\b~',
            'Stripe secret key'     => '~\b[sr]k_live_[0-9a-zA-Z]{20,}~',
            'GitHub token'          => '~\b(ghp|gho|ghs|ghu|github_pat)_[0-9A-Za-z_]{30,}~',
            'Slack token'           => '~\bxox[baprs]-[0-9A-Za-z\-]{20,}~',
            'Telegram bot token'    => '~\b\d{8,10}:AA[0-9A-Za-z_\-]{33}\b~',
            'OpenAI / Anthropic key' => '~\bsk-(?:proj-|ant-)?[0-9A-Za-z_\-]{40,}~',
            'SendGrid key'          => '~\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b~',
            'Private key'           => '~-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----~',
            'JWT / service token in script' => '~(?:secret|private)[_-]?key["\']?\s*[:=]\s*["\'][0-9A-Za-z_\-/+=]{24,}["\']~i',
            'Database password in script'   => '~(?:db|database|mysql)[_-]?pass(?:word)?["\']?\s*[:=]\s*["\'][^"\'\s]{4,}["\']~i',
        ];
        $found = [];
        foreach ($secretPatterns as $label => $re) {
            if (preg_match($re, $html, $sm)) {
                $found[] = $label . ': ' . substr($sm[0], 0, 8) . '…';
            }
        }
        if ($found) {
            $f->add('secret_in_html', [], implode("\n", $found));
        }

        // ── токены и идентификаторы сессии в адресах ссылок ──
        if (preg_match_all('~(?:href|src|action)\s*=\s*["\'][^"\']*[?&](csrf[_-]?token|_token|access_token|auth_token|api_?key|token|secret|passw(?:or)?d|session_?id|sessid|PHPSESSID|jsessionid)=[^&"\'\s]{6,}~i', $html, $tm)) {
            $f->add('token_in_url', [], implode(', ', array_slice(array_unique(array_map('strtolower', $tm[1])), 0, 8)));
        }

        // ── формы без защиты от подделки запроса (CSRF) ──
        if (preg_match_all('~<form\b[^>]*\bmethod\s*=\s*["\']?post[^>]*>(.*?)</form>~is', $html, $fm)) {
            $unprotected = 0;
            foreach ($fm[1] as $inner) {
                if (!preg_match('~name\s*=\s*["\']?[^"\'>\s]*(csrf|token|nonce|authenticity|sessid|RequestVerification|form_build_id|form_key|_wpnonce|captcha)~i', $inner)) {
                    $unprotected++;
                }
            }
            if ($unprotected) {
                $f->add('form_no_csrf', ['count' => $unprotected]);
            }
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

        // ── открытая переадресация ──
        $evil = 'https://fs-redirect-check.example/';
        $rq = [];
        foreach (['next', 'url', 'redirect', 'redirect_to', 'redirect_uri', 'return', 'returnUrl', 'return_to', 'goto', 'continue', 'dest', 'destination', 'back', 'backurl', 'r', 'u', 'to'] as $n) {
            $rq[] = $n . '=' . rawurlencode($evil);
        }
        $redir = Http::get($base . '?' . implode('&', $rq), ['max_body' => 3000]);
        if (!$redir['error'] && stripos((string) Http::header($redir, 'location'), 'fs-redirect-check.example') !== false) {
            $f->add('open_redirect', [], 'Location: ' . Http::header($redir, 'location'));
        }

        // ── GraphQL: открытая схема API ──
        $gq = ['max_body' => 3000, 'timeout' => 7, 'method' => 'POST', 'headers' => ['Content-Type: application/json'], 'body' => '{"query":"{__schema{queryType{name}}}"}'];
        $gql = Http::multi(['/graphql' => [$t['url'] . '/graphql', $gq], '/api/graphql' => [$t['url'] . '/api/graphql', $gq]], 2);
        foreach ($gql as $gpath => $gr) {
            if (!$gr['error'] && $gr['status'] === 200 && strpos($gr['body'], '"__schema"') !== false) {
                $f->add('graphql_introspection', [], $gpath);
                break;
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

        if ($cms === 'WordPress' && $generator && preg_match('/WordPress (\d+\.\d+(?:\.\d+)?)/i', $generator, $wv)) {
            $wpVersion = $wv[1];
        }
        if ($cms === '1C-Bitrix') {
            $f->add('advisory_bitrix', ['date' => VulnDb::date()]);
        }

        // ── публичные страницы входа и особенности WordPress ──
        $reqs = [];
        if ($cms === 'Joomla') {
            $reqs['joomla:xml'] = [$t['url'] . '/administrator/manifests/files/joomla.xml', ['max_body' => 8000, 'timeout' => 7]];
        }
        if ($cms === 'Drupal') {
            $reqs['drupal:install'] = [$t['url'] . '/core/install.php', ['max_body' => 60000, 'timeout' => 7]];
        }
        if ($cms === 'WordPress') {
            $reqs['wp:feed'] = [$t['url'] . '/feed/', ['max_body' => 6000, 'timeout' => 7]];
            $reqs['wp:author'] = [$t['url'] . '/?author=1', ['max_body' => 500, 'timeout' => 7]];
            foreach (array_merge(array_keys(VulnDb::get('wp_plugins')), array_keys(VulnDb::get('wp_malicious'))) as $slug) {
                $reqs['wpp:' . $slug] = [$t['url'] . '/wp-content/plugins/' . $slug . '/readme.txt', ['max_body' => 6000, 'timeout' => 7, 'range' => '0-5999']];
            }
        }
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
        if ($cms === 'Joomla') {
            $jx = $out['joomla:xml'];
            if (!$jx['error'] && $jx['status'] === 200 && preg_match('~<version>(\d+\.\d+\.\d+)~', $jx['body'], $jm)) {
                $jv = VulnDb::joomla($jm[1]);
                if ($jv) {
                    $f->add('vuln_cms', ['name' => 'Joomla', 'version' => $jm[1], 'fixed' => $jv['fixed'], 'cve' => $jv['cve'], 'date' => VulnDb::date()], '/administrator/manifests/files/joomla.xml');
                } else {
                    $f->add('cms_version_public', ['name' => 'Joomla', 'version' => $jm[1]], '/administrator/manifests/files/joomla.xml');
                }
            }
        }
        if ($cms === 'Drupal') {
            $di = $out['drupal:install'];
            if (!$di['error'] && $di['status'] === 200 && stripos($di['body'], 'install') !== false && stripos($di['body'], 'drupal') !== false) {
                $f->add('drupal_installer', ['date' => VulnDb::date()], '/core/install.php');
            }
            $dd = VulnDb::get('drupal');
            $f->add('advisory_drupal', ['fixed' => implode(' / ', $dd['fixed']), 'cve' => $dd['cve'], 'date' => VulnDb::date()]);
        }
        if ($cms === 'WordPress') {
            $feed = $out['wp:feed'];
            if (empty($wpVersion) && !$feed['error'] && preg_match('~wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)?)~i', $feed['body'], $wv)) {
                $wpVersion = $wv[1];
            }
            if (!empty($wpVersion)) {
                $full = substr_count($wpVersion, '.') === 1 ? $wpVersion . '.0' : $wpVersion;
                if ($wpv = VulnDb::wordpress($full)) {
                    $f->add('vuln_cms', ['name' => 'WordPress', 'version' => $wpVersion, 'fixed' => $wpv['fixed'], 'cve' => $wpv['cve'], 'date' => VulnDb::date()], '', 'critical');
                }
            }
            foreach ($out as $key => $pr) {
                if (strncmp($key, 'wpp:', 4) !== 0 || $pr['error'] || !in_array($pr['status'], [200, 206], true)) {
                    continue;
                }
                if (!preg_match('~^\s*Stable tag:\s*([0-9][0-9.]*)~mi', $pr['body'], $st)) {
                    continue;
                }
                $slug = substr($key, 4);
                $mal = VulnDb::get('wp_malicious');
                if (isset($mal[$slug]) && $mal[$slug][1] === $st[1]) {
                    $f->add('wp_plugin_malicious', ['name' => $mal[$slug][0], 'version' => $st[1]], '/wp-content/plugins/' . $slug . '/');
                } elseif ($pv = VulnDb::wpPlugin($slug, $st[1])) {
                    $f->add('vuln_wp_plugin', ['name' => $pv['name'], 'version' => $st[1], 'fixed' => $pv['fixed'], 'cve' => $pv['cve'], 'date' => VulnDb::date()],
                        '/wp-content/plugins/' . $slug . '/readme.txt', $pv['exploited'] ? 'critical' : 'high');
                }
            }
            $au = $out['wp:author'];
            if (!$au['error'] && preg_match('~/author/([^/?#]+)~', (string) Http::header($au, 'location'), $am)) {
                $authorSlug = $am[1];
            }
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
                    $authorSlug = null;
                }
            }
            if (!empty($authorSlug)) {
                $f->add('wp_user_enum', [], '/?author=1 → ' . $authorSlug);
            }
            $rd = $out['wp:readme'];
            if (!$rd['error'] && $rd['status'] === 200 && stripos($rd['body'], 'WordPress') !== false && stripos($rd['body'], '<h1') !== false) {
                $f->add('wp_readme');
            }
        }

        // ── картинки сайта со спрятанным кодом (PHP или скрипт внутри файла-изображения) ──
        self::hiddenCodeInImages($html, $res['url'], $pageHost, $f);

        if (!$f->hasIssues()) {
            $f->add('content_ok');
        }
        return ['status' => 'done'];
    }

    /**
     * Скачивает картинки своего сайта, на которые ссылается страница, и ищет внутри серверный код или скрипт.
     * Так выглядят следы атаки на загрузку файлов: «картинку» с PHP заливают через форму, аватар или конструктор,
     * а потом пытаются заставить сервер её выполнить. Короткий маркер «<?=» не ищем: он случайно встречается в байтах фото.
     */
    private static function hiddenCodeInImages($html, $pageUrl, $pageHost, Findings $f)
    {
        $bare = preg_replace('~^www\.~', '', $pageHost);
        $cands = [];
        $take = function ($u) use (&$cands, $pageUrl, $bare) {
            $u = html_entity_decode(trim($u), ENT_QUOTES | ENT_HTML5, 'UTF-8');
            if ($u === '' || stripos($u, 'data:') === 0) {
                return;
            }
            $abs = Http::absolute($pageUrl, $u);
            $p = $abs ? parse_url($abs) : null;
            if (!$p || empty($p['host']) || empty($p['path'])) {
                return;
            }
            $h = preg_replace('~^www\.~', '', strtolower($p['host']));
            // только свой сайт и его поддомены: чужие CDN и счётчики не проверяем
            if ($h !== $bare && substr($h, -strlen('.' . $bare)) !== '.' . $bare) {
                return;
            }
            if (!preg_match('~\.(jpe?g|png|gif|webp|ico|bmp)$~i', $p['path'])) {
                return;
            }
            $abs = preg_replace('~#.*$~', '', $abs);
            $cands[$abs] = preg_match('~(upload|avatar|user|media|files?|quiz|form|attach|photo)~i', $p['path']) ? 0 : 1;
        };
        if (preg_match_all('~<(?:img|source|input)\b[^>]*>~i', $html, $tags)) {
            foreach ($tags[0] as $tag) {
                if (preg_match_all('~\b(?:src|data-src|data-lazy-src|data-original)\s*=\s*["\']([^"\']+)~i', $tag, $m)) {
                    foreach ($m[1] as $u) {
                        $take($u);
                    }
                }
                if (preg_match_all('~\b(?:srcset|data-srcset)\s*=\s*["\']([^"\']+)~i', $tag, $m)) {
                    foreach ($m[1] as $set) {
                        foreach (explode(',', $set) as $item) {
                            $take(preg_replace('~\s.*$~s', '', trim($item)));
                        }
                    }
                }
            }
        }
        if (preg_match_all('~<link\b[^>]*\brel\s*=\s*["\']?[^"\'>]*icon[^>]*>~i', $html, $tags)) {
            foreach ($tags[0] as $tag) {
                if (preg_match('~\bhref\s*=\s*["\']([^"\']+)~i', $tag, $m)) {
                    $take($m[1]);
                }
            }
        }
        if (preg_match_all('~<meta\b[^>]*\b(?:property|name)\s*=\s*["\'](?:og:image|twitter:image)["\'][^>]*>~i', $html, $tags)) {
            foreach ($tags[0] as $tag) {
                if (preg_match('~\bcontent\s*=\s*["\']([^"\']+)~i', $tag, $m)) {
                    $take($m[1]);
                }
            }
        }
        if (preg_match_all('~url\(\s*["\']?([^"\')\s]+)~i', $html, $m)) {
            foreach ($m[1] as $u) {
                $take($u);
            }
        }
        if (!$cands) {
            return;
        }
        asort($cands); // сначала загрузки пользователей: аватары, файлы форм, медиатека
        $reqs = [];
        foreach (array_slice(array_keys($cands), 0, 30) as $i => $u) {
            $reqs[$i] = [$u, ['max_body' => 3000000, 'timeout' => 8, 'headers' => ['Accept: image/*,*/*;q=0.5']]];
        }
        $hits = [];
        foreach (Http::multi($reqs, 6) as $i => $r) {
            if ($r['error'] || $r['status'] !== 200 || $r['body'] === '') {
                continue;
            }
            $b = $r['body'];
            $what = null;
            if (preg_match('~<\?php[\s(]|<\?=\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)~i', $b)) {
                $what = 'PHP';
            } elseif (preg_match('~<script[\s>]~i', $b)) {
                $what = 'script';
            }
            if ($what) {
                $p = parse_url($reqs[$i][0]);
                $hits[] = $p['path'] . ' — ' . $what;
            }
        }
        if ($hits) {
            $f->add('img_hidden_code', ['count' => count($hits)], implode("\n", array_slice($hits, 0, 10)) . (count($hits) > 10 ? "\n… +" . (count($hits) - 10) : ''));
        }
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
