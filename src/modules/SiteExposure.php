<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Http;

/**
 * Файлы и папки, которые не должны быть доступны из интернета.
 * Каждая находка подтверждается содержимым ответа, а не только кодом 200,
 * поэтому «мягкие 404» ложных срабатываний не дают.
 */
class SiteExposure
{
    public static function run(array $t, Findings $f)
    {
        $host = preg_replace('/^www\./', '', $t['host']);
        $short = explode('.', $host)[0];

        $text = function ($re) {
            return function ($r) use ($re) {
                return !self::looksHtml($r['body']) && preg_match($re, $r['body']);
            };
        };
        $any = function ($re) {
            return function ($r) use ($re) {
                return (bool) preg_match($re, $r['body']);
            };
        };
        $archive = function ($r) {
            $b = $r['body'];
            return strncmp($b, "PK\x03\x04", 4) === 0 || strncmp($b, "\x1f\x8b", 2) === 0
                || strncmp($b, 'Rar!', 4) === 0 || strncmp($b, "7z\xBC\xAF", 4) === 0
                || (strlen($b) > 262 && substr($b, 257, 5) === 'ustar');
        };
        $sql = $text('~^\s*(--|/\*|CREATE\s|INSERT\s|DROP\s|SET\s|USE\s|LOCK\s).{0,4000}(CREATE TABLE|INSERT INTO|DROP TABLE|MySQL dump|PostgreSQL database dump)~is');
        $env = $text('~^\s*(?:#[^\n]*\n\s*)*[A-Z][A-Z0-9_]{2,}\s*=~');
        $phpSrc = $any('~<\?php|DB_PASSWORD|\$db(?:pass|_pass|password)|[\'"]password[\'"]\s*=>~i');
        $log = $text('~PHP (?:Warning|Fatal error|Notice|Deprecated|Parse error)|\[\d{2}-[A-Z][a-z]{2}-\d{4} |^\[\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\] \w+\.[A-Z]+:~m');
        $listing = $any('~<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|\[To Parent Directory\]~i');

        // [путь, id находки, проверка содержимого, только начало файла?]
        $checks = [
            ['/.git/HEAD', 'exp_git', $text('~^(ref: refs/|[0-9a-f]{40}\s*$)~'), false],
            ['/.git/config', 'exp_git', $text('~\[core\]~'), false],
            ['/.svn/entries', 'exp_svn', $text('~^\d+\s*$~m'), false],
            ['/.svn/wc.db', 'exp_svn', $any('~^SQLite format 3~'), true],
            ['/.hg/requires', 'exp_svn', $text('~^(revlogv1|store|dotencode|fncache)~m'), false],
            ['/.env', 'exp_env', $env, false],
            ['/.env.bak', 'exp_env', $env, false],
            ['/.env.local', 'exp_env', $env, false],
            ['/.env.production', 'exp_env', $env, false],
            ['/.env.example', 'exp_devfiles', $env, false],
            ['/.DS_Store', 'exp_dsstore', $any('~^\x00\x00\x00\x01Bud1~'), true],
            ['/phpinfo.php', 'exp_phpinfo', $any('~phpinfo\(\)|<title>PHP \d+\.\d+\.\d+ - phpinfo~'), false],
            ['/info.php', 'exp_phpinfo', $any('~phpinfo\(\)|<title>PHP \d+\.\d+\.\d+ - phpinfo~'), false],
            ['/test.php', 'exp_phpinfo', $any('~phpinfo\(\)|<title>PHP \d+\.\d+\.\d+ - phpinfo~'), false],
            ['/i.php', 'exp_phpinfo', $any('~phpinfo\(\)|<title>PHP \d+\.\d+\.\d+ - phpinfo~'), false],
            ['/wp-config.php.bak', 'exp_config_bak', $phpSrc, false],
            ['/wp-config.php~', 'exp_config_bak', $phpSrc, false],
            ['/wp-config.php.old', 'exp_config_bak', $phpSrc, false],
            ['/wp-config.old', 'exp_config_bak', $phpSrc, false],
            ['/wp-config.txt', 'exp_config_bak', $phpSrc, false],
            ['/config.php.bak', 'exp_config_bak', $phpSrc, false],
            ['/config.php~', 'exp_config_bak', $phpSrc, false],
            ['/configuration.php.bak', 'exp_config_bak', $phpSrc, false],
            ['/bitrix/.settings.php.bak', 'exp_config_bak', $phpSrc, false],
            ['/.htpasswd', 'exp_htpasswd', $text('~^[^:\s<]{1,64}:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$\d\$|[A-Za-z0-9./]{13}\s*$)~m'), false],
            ['/.vscode/sftp.json', 'exp_creds', $text('~"(password|passphrase|privateKeyPath)"\s*:~i'), false],
            ['/sftp-config.json', 'exp_creds', $text('~"(password|host)"\s*:~i'), false],
            ['/.ftpconfig', 'exp_creds', $text('~"(pass|password)"\s*:~i'), false],
            ['/id_rsa', 'exp_creds', $text('~-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----~'), false],
            ['/.ssh/id_rsa', 'exp_creds', $text('~-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----~'), false],
            ['/.aws/credentials', 'exp_creds', $text('~aws_secret_access_key~i'), false],
            ['/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', 'exp_phpunit', function ($r) {
                return $r['status'] === 200 && trim($r['body']) === '';
            }, false],
            ['/adminer.php', 'exp_dbadmin', $any('~adminer\.org|<title>[^<]*Adminer~i'), false],
            ['/phpmyadmin/', 'exp_dbadmin', $any('~phpMyAdmin|pma_username~'), false],
            ['/pma/', 'exp_dbadmin', $any('~phpMyAdmin|pma_username~'), false],
            ['/server-status', 'exp_server_status', $any('~Apache Server Status for|Server uptime:~i'), false],
            ['/server-info', 'exp_server_status', $any('~Apache Server Information~i'), false],
            ['/nginx_status', 'exp_server_status', $text('~^Active connections:~'), false],
            ['/actuator/env', 'exp_actuator', $text('~"(activeProfiles|propertySources)"~'), false],
            ['/_profiler/', 'exp_profiler', $any('~Symfony Profiler|sf-profiler~i'), false],
            ['/telescope/requests', 'exp_profiler', $any('~<title>[^<]*Telescope~i'), false],
            ['/error_log', 'exp_logs', $log, true],
            ['/php_errors.log', 'exp_logs', $log, true],
            ['/debug.log', 'exp_logs', $log, true],
            ['/wp-content/debug.log', 'exp_logs', $log, true],
            ['/storage/logs/laravel.log', 'exp_logs', $log, true],
            ['/composer.json', 'exp_manifest', $text('~"require(-dev)?"\s*:~'), false],
            ['/composer.lock', 'exp_manifest', $text('~"packages"\s*:~'), true],
            ['/package.json', 'exp_manifest', $text('~"(dependencies|devDependencies|scripts)"\s*:~'), false],
            ['/docker-compose.yml', 'exp_devfiles', $text('~^\s*(services|version)\s*:~m'), false],
            ['/Dockerfile', 'exp_devfiles', $text('~^\s*FROM\s+\S+~m'), false],
            ['/.gitlab-ci.yml', 'exp_devfiles', $text('~^\s*(stages|script|image)\s*:~m'), false],
            ['/.env.dev', 'exp_env', $env, false],
            ['/.env.prod', 'exp_env', $env, false],
            ['/.env.old', 'exp_env', $env, false],
            ['/.env.save', 'exp_env', $env, false],
            ['/index.php.bak', 'exp_source_bak', $phpSrc, false],
            ['/index.php~', 'exp_source_bak', $phpSrc, false],
            ['/wp-config.php.save', 'exp_config_bak', $phpSrc, false],
            ['/wp-config.php.orig', 'exp_config_bak', $phpSrc, false],
            ['/settings.php.bak', 'exp_config_bak', $phpSrc, false],
            ['/bitrix/php_interface/dbconn.php.bak', 'exp_config_bak', $phpSrc, false],
            ['/.git-credentials', 'exp_creds', $text('~https?://[^:\s/]+:[^@\s]+@~'), false],
            ['/.npmrc', 'exp_creds', $text('~_authToken\s*=|_password\s*=~'), false],
            ['/.netrc', 'exp_creds', $text('~machine\s+\S+\s+login\s+\S+~'), false],
            ['/.pgpass', 'exp_creds', $text('~^[^:\s]+:\d+:[^:]+:[^:]+:.+~m'), false],
            ['/.my.cnf', 'exp_creds', $text('~^\s*password\s*=~mi'), false],
            ['/appsettings.json', 'exp_creds', $text('~"ConnectionStrings"\s*:~'), false],
            ['/config/database.yml', 'exp_creds', $text('~^\s*password\s*:~mi'), false],
            ['/database.yml', 'exp_creds', $text('~^\s*password\s*:~mi'), false],
            ['/config.json', 'exp_creds', $text('~"(password|secret|api_?key|token)"\s*:\s*"[^"]{4,}"~i'), false],
            ['/config.yml', 'exp_creds', $text('~^\s*(password|secret|api_?key|token)\s*:\s*\S{4,}~mi'), false],
            ['/.bash_history', 'exp_history', $text('~^(cd|ls|sudo|mysql|ssh|vim?|nano|cat|git|apt|php|scp|wget|curl)\b~m'), false],
            ['/.mysql_history', 'exp_history', $text('~(select|insert|update|show|use|grant)\s~i'), false],
            ['/.idea/workspace.xml', 'exp_ide', $any('~<project version=~'), false],
            ['/.vscode/settings.json', 'exp_ide', $text('~^\s*\{~'), false],
            ['/nbproject/project.xml', 'exp_ide', $any('~netbeans~i'), false],
            ['/phpunit.xml', 'exp_devfiles', $any('~<phpunit~'), false],
            ['/web.config', 'exp_devfiles', $any('~<configuration~'), false],
            ['/WEB-INF/web.xml', 'exp_devfiles', $any('~<web-app~'), false],
            ['/vendor/composer/installed.json', 'exp_manifest', $text('~"(packages|name)"\s*:~'), true],
            ['/install.php', 'exp_installer', $any('~<form.{0,4000}(password|database|db_|базы)~is'), false],
            ['/install/', 'exp_installer', $any('~<form.{0,4000}(password|database|db_|базы)~is'), false],
            ['/setup.php', 'exp_installer', $any('~<form.{0,4000}(password|database|db_|базы)~is'), false],
            ['/installation/', 'exp_installer', $any('~<form.{0,4000}(password|database|db_|базы)~is'), false],
            ['/wp-admin/install.php', 'exp_installer', $any('~id="setup"|name="weblog_title"~'), false],
            ['/cgi-bin/printenv', 'exp_cgi', $any('~SERVER_SOFTWARE|DOCUMENT_ROOT~'), false],
            ['/cgi-bin/test-cgi', 'exp_cgi', $any('~SERVER_SOFTWARE|DOCUMENT_ROOT~'), false],
            ['/elmah.axd', 'exp_profiler', $any('~Error Log for~i'), false],
            ['/trace.axd', 'exp_profiler', $any('~Application Trace~i'), false],
            ['/debug/default/view', 'exp_profiler', $any('~Yii Debugger~i'), false],
            ['/_debugbar/open', 'exp_profiler', $text('~^\s*\[\s*\{.*"(utime|datetime|uri)"~s'), false],
            ['/actuator', 'exp_actuator', $text('~"_links"\s*:~'), false],
            ['/metrics', 'exp_metrics', $text('~^# (HELP|TYPE) \S+~m'), true],
            ['/status', 'exp_server_status', $text('~^pool:\s+\S+.{0,200}process manager:~s'), false],
            ['/fpm-status', 'exp_server_status', $text('~^pool:\s+\S+.{0,200}process manager:~s'), false],
            ['/crossdomain.xml', 'crossdomain_open', $any('~allow-access-from\s+domain\s*=\s*["\']\*["\']~i'), false],
            ['/swagger.json', 'api_docs_public', $text('~"(swagger|openapi)"\s*:~'), true],
            ['/openapi.json', 'api_docs_public', $text('~"(swagger|openapi)"\s*:~'), true],
            ['/v2/api-docs', 'api_docs_public', $text('~"(swagger|openapi)"\s*:~'), true],
            ['/swagger-ui/', 'api_docs_public', $any('~swagger-ui~i'), false],
            ['/api/docs', 'api_docs_public', $any('~swagger-ui|redoc|"openapi"~i'), false],
            ['/.well-known/security.txt', 'security_txt', $text('~^Contact:~mi'), false],
        ];
        foreach (array_unique(['backup', 'site', 'www', $host, $short]) as $n) {
            foreach (['.zip', '.tar.gz'] as $ext) {
                $checks[] = ['/' . $n . $ext, 'exp_backup', $archive, true];
            }
        }
        foreach (array_unique(['backup', 'dump', 'db', 'database', $host, $short]) as $n) {
            $checks[] = ['/' . $n . '.sql', 'exp_sql', $sql, true];
        }
        $checks[] = ['/dump.sql.gz', 'exp_sql', $archive, true];
        $checks[] = ['/backup.sql.gz', 'exp_sql', $archive, true];
        foreach (['latest', 'site', 'mysql', 'data'] as $n) {
            $checks[] = ['/' . $n . '.sql', 'exp_sql', $sql, true];
        }
        foreach (['/uploads/', '/upload/', '/files/', '/images/', '/img/', '/assets/', '/backup/', '/backups/', '/storage/', '/tmp/', '/logs/', '/log/', '/wp-content/uploads/', '/wp-content/plugins/', '/includes/', '/core/', '/modules/', '/app/', '/src/', '/config/', '/vendor/', '/bitrix/backup/', '/old/', '/test/', '/dev/'] as $d) {
            $checks[] = [$d, 'dir_listing', $listing, false];
        }

        // ── копии файлов (.bak, .old, ~ …): имена берём со страниц сайта и из типовых шаблонов ──
        $rnd = substr(md5(uniqid('', true)), 0, 10);
        $pre = Http::multi([
            'home' => [$t['url'] . $t['path'], ['timeout' => 8, 'max_body' => 400000]],
            'b1'   => [$t['url'] . '/fs-' . $rnd . '.php.bak', ['timeout' => 5, 'max_body' => 3000]],
            'b2'   => [$t['url'] . '/fs-' . $rnd . '.bak', ['timeout' => 5, 'max_body' => 3000]],
            'b3'   => [$t['url'] . '/fs-' . $rnd . '.css.old', ['timeout' => 5, 'max_body' => 3000]],
        ], 4);
        // если сайт на несуществующий адрес отвечает «200 OK», копии подтверждаем только по содержимому
        $soft404 = false;
        foreach (['b1', 'b2', 'b3'] as $k) {
            if ($pre[$k]['error'] || in_array($pre[$k]['status'], [200, 206], true)) {
                $soft404 = true;
            }
        }
        $homeBody = $pre['home']['error'] ? '' : (string) $pre['home']['body'];
        $srcCopy = $any('~<\?(php|=)\s~i');
        $plainCopy = function ($r) use ($soft404) {
            return !$soft404 && !self::looksHtml($r['body']) && strlen(trim($r['body'])) > 5;
        };
        $htmlCopy = function ($r) use ($soft404, $homeBody) {
            return !$soft404 && strlen($r['body']) > 200 && self::looksHtml($r['body'])
                && md5(substr($r['body'], 0, 1500)) !== md5(substr($homeBody, 0, 1500));
        };
        $dataCopy = function ($r) use ($archive, $sql, $plainCopy) {
            return $archive($r) || $sql($r) || $plainCopy($r);
        };

        // Источники имён: ссылки главной страницы, sitemap.xml, пути из скриптов сайта
        $files = [];   // файлы с расширением
        $pages = [];   // страницы без расширения и папки
        $dirs = ['/' => true];
        $take = function ($u, $baseUrl) use (&$files, &$pages, &$dirs, $host) {
            $abs = Http::absolute($baseUrl, html_entity_decode(trim($u)));
            $pu = $abs ? parse_url($abs) : null;
            if (!$pu || empty($pu['host']) || empty($pu['path'])) {
                return;
            }
            if (preg_replace('/^www\./', '', strtolower($pu['host'])) !== strtolower($host)) {
                return;
            }
            $path = $pu['path'];
            if (strlen($path) > 140 || strpos($path, '..') !== false || !preg_match('~^[\w\-./%@+]+$~', $path)) {
                return;
            }
            if (preg_match('~\.(php|phtml|html?|js|mjs|css|json|xml|txt|inc|zip|tgz|gz|rar|7z|csv|sql|yml|yaml|ini|conf|md)$~i', $path)) {
                $files[$path] = true;
            } elseif ($path !== '/' && !preg_match('~\.[a-z0-9]{2,5}$~i', $path)) {
                $pages[rtrim($path, '/') . (substr($path, -1) === '/' ? '/' : '')] = true;
            }
            $d = substr($path, 0, strrpos($path, '/') + 1);
            // сама папка и все папки выше неё
            while ($d !== '' && $d !== '/') {
                if (substr_count($d, '/') <= 6) {
                    $dirs[$d] = true;
                }
                $d = preg_replace('~[^/]+/$~', '', $d);
            }
        };
        $homeUrl = $t['url'] . $t['path'];
        $jsUrls = [];
        if ($homeBody !== '' && preg_match_all('~(?:href|src|action|data-src)\s*=\s*["\']([^"\'#\s>]+)~i', $homeBody, $lm)) {
            foreach ($lm[1] as $u) {
                $take($u, $homeUrl);
                if (preg_match('~\.m?js(\?|$)~i', $u) && count($jsUrls) < 4) {
                    $abs = Http::absolute($homeUrl, html_entity_decode($u));
                    if ($abs && preg_replace('/^www\./', '', strtolower((string) parse_url($abs, PHP_URL_HOST))) === strtolower($host) && !preg_match('~\.min\.|jquery|bootstrap|vendor~i', $abs)) {
                        $jsUrls[] = $abs;
                    }
                }
            }
        }
        $src = ['sm' => [$t['url'] . '/sitemap.xml', ['timeout' => 8, 'max_body' => 500000]]];
        foreach ($jsUrls as $i => $u) {
            $src['js' . $i] = [$u, ['timeout' => 6, 'max_body' => 300000]];
        }
        $srcRes = Http::multi($src, 5);
        $smBody = (!$srcRes['sm']['error'] && $srcRes['sm']['status'] === 200) ? (string) $srcRes['sm']['body'] : '';
        // индекс карт сайта: читаем до трёх вложенных карт
        if ($smBody !== '' && stripos($smBody, '<sitemapindex') !== false && preg_match_all('~<loc>\s*([^<\s]+)\s*</loc>~i', $smBody, $sm)) {
            $sub = [];
            foreach (array_slice($sm[1], 0, 3) as $i => $u) {
                if (preg_replace('/^www\./', '', strtolower((string) parse_url($u, PHP_URL_HOST))) === strtolower($host)) {
                    $sub['s' . $i] = [html_entity_decode($u), ['timeout' => 8, 'max_body' => 500000]];
                }
            }
            $smBody = '';
            foreach (Http::multi($sub, 3) as $r) {
                if (!$r['error'] && $r['status'] === 200) {
                    $smBody .= $r['body'];
                }
            }
        }
        if ($smBody !== '' && preg_match_all('~<loc>\s*([^<\s]+)\s*</loc>~i', $smBody, $sm)) {
            foreach (array_slice($sm[1], 0, 2000) as $u) {
                $take($u, $homeUrl);
            }
        }
        // пути к данным, которые загружают скрипты: fetch('/api/changelog.json') и подобные
        $scripts = $homeBody;
        foreach ($srcRes as $k => $r) {
            if ($k !== 'sm' && !$r['error'] && $r['status'] === 200) {
                $scripts .= "\n" . $r['body'];
            }
        }
        if (preg_match_all('~["\'`]((?:\.?/)?[\w\-][\w\-./]{1,90}\.(?:json|php|html?|zip|xml|txt|csv|js))(?:\?[^"\'`]*)?["\'`]~i', $scripts, $qm)) {
            foreach (array_slice(array_unique($qm[1]), 0, 150) as $u) {
                $take($u, $t['url'] . '/');
            }
        }

        // сначала PHP, HTML, архивы и данные; библиотечные файлы — в конец; из каждого раздела понемногу
        $rank = function ($p) {
            $r = preg_match('~\.(php|phtml|inc|zip|tgz|gz|rar|7z|sql)$~i', $p) ? 0 : (preg_match('~\.(html?|json|xml|csv|yml|yaml|ini|conf)$~i', $p) ? 1 : 2);
            return $r + (preg_match('~\.min\.|/(wp-includes|vendor|node_modules|bitrix/js)/~i', $p) ? 5 : 0);
        };
        $spread = function (array $paths, $limit) use ($rank) {
            usort($paths, function ($x, $y) use ($rank) {
                return $rank($x) - $rank($y) ?: strlen($x) - strlen($y);
            });
            // по очереди из разных разделов сайта, чтобы один большой раздел (блог) не занял весь список
            $groups = [];
            foreach ($paths as $p) {
                $seg = explode('/', ltrim($p, '/'));
                $groups[count($seg) > 1 ? $seg[0] : ''][] = $p;
            }
            $out = [];
            while ($groups && count($out) < $limit) {
                foreach (array_keys($groups) as $g) {
                    $out[] = array_shift($groups[$g]);
                    if (!$groups[$g]) {
                        unset($groups[$g]);
                    }
                    if (count($out) >= $limit) {
                        break;
                    }
                }
            }
            return $out;
        };
        $fileList = $spread(array_keys($files), 40);
        $pageList = $spread(array_keys($pages), 30);

        $copyChecks = [];
        $addCopy = function ($orig, array $suffixes) use (&$copyChecks, $srcCopy, $plainCopy, $htmlCopy) {
            $isPhp = (bool) preg_match('~\.(php|phtml|inc)$~i', $orig) || basename($orig) === '.htaccess';
            $isHtml = (bool) preg_match('~\.html?$~i', $orig);
            $base = preg_replace('~\.[a-z0-9]+$~i', '', $orig);
            $ext = substr($orig, strlen($base));
            foreach ($suffixes as $sx) {
                if ($sx === '=bak') {
                    $cand = $base . '.bak';
                } elseif ($sx === '=_bak') {
                    $cand = $base . '_bak' . $ext;
                } elseif ($sx === '=-old') {
                    $cand = $base . '-old' . $ext;
                } else {
                    $cand = $orig . $sx;
                }
                // имя_bak.php и имя-old.php сервер выполняет как PHP — исходный код не отдаётся, пропускаем
                if ($isPhp && ($sx === '=_bak' || $sx === '=-old')) {
                    continue;
                }
                if (basename($orig) === '.htaccess') {
                    $copyChecks[$cand] = [$cand, 'exp_source_bak', function ($r) {
                        return !self::looksHtml($r['body']) && preg_match('~Rewrite(Engine|Rule|Cond)|Require |Deny from|Options |AuthType|php_(value|flag)|<IfModule~i', $r['body']);
                    }, true];
                } elseif ($isPhp) {
                    $copyChecks[$cand] = [$cand, 'exp_source_bak', $srcCopy, true];
                } elseif (preg_match('~\.(zip|tgz|gz|rar|7z|sql)$~i', $orig)) {
                    $copyChecks[$cand] = [$cand, 'exp_backup', $dataCopy, true];
                } else {
                    $copyChecks[$cand] = [$cand, 'exp_file_bak', $isHtml ? $htmlCopy : $plainCopy, true];
                }
            }
        };
        foreach ($fileList as $p0) {
            $addCopy($p0, ['.bak', '~', '.old', '.orig', '.save', '=bak']);
        }
        // страницы с «красивыми» адресами: /download → /download.html.bak, /blog/post/ → /blog/post/index.html.bak
        foreach ($pageList as $p0) {
            $bare = rtrim($p0, '/');
            $addCopy($bare . '/index.html', ['.bak', '.old']);
            $addCopy($bare . '/index.php', ['.bak']);
            $addCopy($bare . '.html', ['.bak']);
        }
        foreach (array_unique(['backup', 'site', 'www', $host, $short]) as $n) {
            foreach (['.zip.bak', '.zip.old', '.tar.gz.bak'] as $ext) {
                $copyChecks['/' . $n . $ext] = ['/' . $n . $ext, 'exp_backup', $dataCopy, true];
            }
        }
        // типовые имена в корне и в папках, найденных на странице
        $common = ['index.php', 'config.php', 'db.php', 'database.php', 'settings.php', 'connect.php', 'conn.php', 'config.inc.php',
            'functions.php', 'common.php', 'init.php', 'admin.php', 'login.php', 'api.php', 'mail.php', 'send.php', 'form.php',
            'header.php', 'footer.php', 'local.php', '.htaccess', 'index.html'];
        foreach ($common as $n) {
            $addCopy('/' . $n, ['.bak', '.old', '~', '=bak']);
        }
        if (preg_match('~/wp-content/themes/([\w\-.]+)/~', $homeBody, $tm)) {
            foreach (['functions.php', 'header.php', 'footer.php', 'style.css'] as $n) {
                $addCopy('/wp-content/themes/' . $tm[1] . '/' . $n, ['.bak', '.old', '~']);
            }
        }
        $dirList = array_slice(array_diff(array_keys($dirs), ['/']), 0, 6);
        foreach ($dirList as $d) {
            foreach (['index.php', 'config.php', 'functions.php'] as $n) {
                $addCopy($d . $n, ['.bak', '.old']);
            }
        }
        foreach (array_unique(['backup', 'db', 'database', 'dump', 'site', 'www', 'data', $host, $short]) as $n) {
            $copyChecks['/' . $n . '.bak'] = ['/' . $n . '.bak', 'exp_backup', $dataCopy, true];
        }
        foreach (['public_html', 'html', 'archive', 'old', 'backup_old', 'bak', $short . '_backup', $short . '-backup'] as $n) {
            foreach (['.zip', '.tar.gz'] as $ext) {
                $copyChecks['/' . $n . $ext] = ['/' . $n . $ext, 'exp_backup', $archive, true];
            }
        }
        foreach (['.rar', '.7z', '.tar', '.tgz'] as $ext) {
            $copyChecks['/backup' . $ext] = ['/backup' . $ext, 'exp_backup', $archive, true];
            $copyChecks['/' . $host . $ext] = ['/' . $host . $ext, 'exp_backup', $archive, true];
        }
        $have = [];
        foreach ($checks as $c) {
            $have[$c[0]] = true;
        }
        foreach (array_slice($copyChecks, 0, 520, true) as $cand => $c) {
            if (!isset($have[$cand])) {
                $checks[] = $c;
            }
        }

        // скрытые служебные файлы в разделах сайта (расписания публикаций, журналы сборки)
        $hiddenDirs = array_keys($dirs);
        usort($hiddenDirs, function ($x, $y) {
            return substr_count($x, '/') - substr_count($y, '/') ?: strcmp($x, $y);
        });
        $hiddenDirs = array_slice($hiddenDirs, 0, 12);
        foreach ($hiddenDirs as $d) {
            foreach (['.publish.log', '.schedule.tsv', '.deploy.log', '.build.log', '.debug.log', '.error.log'] as $n) {
                if (!$soft404) {
                    $checks[] = [$d . $n, 'exp_hidden_file', $plainCopy, true];
                }
            }
        }
        $checks[] = ['/robots.txt', 'robots', $text('~^\s*(Disallow|Allow|User-agent)\s*:~mi'), false];
        $reqs = [];
        foreach ($checks as $i => $c) {
            $opts = ['timeout' => 5, 'max_body' => $c[3] ? 6000 : 60000];
            if ($c[3]) {
                $opts['range'] = '0-5999';
            }
            $reqs[$i] = [$t['url'] . $c[0], $opts];
        }
        $out = Http::multi($reqs, 8);

        $hits = [];
        $failed = 0;
        foreach ($checks as $i => $c) {
            $r = $out[$i];
            if ($r['error']) {
                $failed++;
                continue;
            }
            if (($r['status'] === 200 || $r['status'] === 206) && $r['body'] !== '' || ($c[1] === 'exp_phpunit' && $r['status'] === 200)) {
                if (call_user_func($c[2], $r)) {
                    $hits[$c[1]][] = $c[0];
                    if ($c[1] === 'robots') {
                        $robots = $r['body'];
                    }
                }
            }
        }
        if ($failed > count($checks) / 2) {
            return ['status' => 'skipped', 'note' => \FuryShield\Lang::ui('note_blocked')];
        }

        if ($soft404) {
            unset($hits['exp_phpunit']);
        }
        $securityTxt = isset($hits['security_txt']);
        unset($hits['security_txt'], $hits['robots']);
        $sensitive = [];
        if (isset($robots) && preg_match_all('~^\s*Disallow\s*:\s*(\S*(?:admin|backup|bak|private|secret|config|dump|\.sql|old|test|dev|staging|internal|panel|manage|cgi-bin|phpmyadmin|logs?)\S*)~mi', $robots, $rm)) {
            $sensitive = array_slice(array_unique($rm[1]), 0, 12);
        }
        $apiDocs = isset($hits['api_docs_public']) ? $hits['api_docs_public'] : null;
        unset($hits['api_docs_public']);
        foreach ($hits as $id => $paths) {
            $f->add($id, [], implode("\n", $paths));
        }
        if ($apiDocs) {
            $f->add('api_docs_public', [], implode("\n", $apiDocs));
        }
        if (!$hits) {
            $f->add('exposure_clean', ['count' => count($checks)]);
        }
        if ($sensitive) {
            $f->add('robots_sensitive', [], implode("\n", $sensitive));
        }
        $f->add($securityTxt ? 'security_txt_ok' : 'security_txt_missing');

        return ['status' => 'done'];
    }

    private static function looksHtml($body)
    {
        return (bool) preg_match('~^\s*(<!DOCTYPE|<html|<head|<body|<\?xml)~i', substr($body, 0, 300));
    }
}
