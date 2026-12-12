<?php
namespace FuryShield;

/** Оркестратор: запуск проверки, выполнение модулей, итоговая оценка. */
class Scanner
{
    private static $map = [
        'site' => [
            'tls'      => 'SiteTls',
            'headers'  => 'SiteHeaders',
            'content'  => 'SiteContent',
            'exposure' => 'SiteExposure',
            'dns'      => 'SiteDns',
            'ports'    => 'SitePorts',
        ],
        'server' => [
            'php'    => 'LocalPhp',
            'files'   => 'LocalFiles',
            'apps'    => 'LocalApps',
            'system'  => 'LocalSystem',
            'network' => 'LocalNetwork',
        ],
    ];

    public static function modules($mode)
    {
        $out = [];
        foreach (self::$map[$mode] as $id => $class) {
            if ($id === 'ports' && !Config::get('port_check', true)) {
                continue;
            }
            $out[] = ['id' => $id, 'title' => Lang::module($id)];
        }
        return $out;
    }

    /**
     * Начало проверки сайта: разбор адреса и проверка доступности.
     * Возвращает ['error' => текст] либо ['target' => данные цели].
     */
    public static function startSite($input)
    {
        $ui = Lang::ui();
        $t = Net::parseTarget($input);
        if (!$t) {
            return ['error' => $ui['err_bad_target']];
        }
        list($ip, $err) = Net::resolveChecked($t['host']);
        if (!$ip) {
            return ['error' => $err];
        }
        if ($t['port'] && !Net::portAllowed($t['port'])) {
            return ['error' => $ui['err_port']];
        }
        $tries = $t['scheme'] ? [$t['scheme']] : ['https', 'http'];
        $res = null;
        foreach ($tries as $scheme) {
            $url = Net::origin($scheme, $t['host'], $t['port']) . $t['path'];
            $res = Http::fetch($url, ['max_body' => 2000, 'timeout' => 12]);
            if (!$res['error'] && $res['status'] > 0) {
                break;
            }
        }
        if (!$res || $res['error'] || !$res['status']) {
            return ['error' => Lang::fmt($ui['err_unreachable'], ['host' => $t['host']])];
        }
        $final = parse_url($res['url']);
        $scheme = strtolower($final['scheme']);
        $host = strtolower($final['host']);
        $port = isset($final['port']) ? (int) $final['port'] : ($scheme === 'https' ? 443 : 80);
        list($finalIp) = Net::resolveChecked($host);
        return ['target' => [
            'mode'   => 'site',
            'input'  => $input,
            'orig'   => $t['host'],
            'scheme' => $scheme,
            'host'   => $host,
            'port'   => $port,
            'path'   => isset($final['path']) && $final['path'] !== '' ? $final['path'] : '/',
            'ip'     => $finalIp ?: $ip,
            'url'    => Net::origin($scheme, $host, $port),
        ]];
    }

    /** Домен, на котором TXT-запись подтверждает владение всеми поддоменами. */
    public static function baseDomain($host)
    {
        $labels = explode('.', strtolower(trim($host, '.')));
        $n = count($labels);
        if ($n <= 2 || filter_var($host, FILTER_VALIDATE_IP)) {
            return strtolower($host);
        }
        $second = $labels[$n - 2];
        $three = strlen($labels[$n - 1]) === 2 && in_array($second, ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'msk', 'spb'], true);
        return implode('.', array_slice($labels, $three ? -3 : -2));
    }

    /**
     * Подтверждение владения сайтом: файл, мета-тег или TXT-запись с кодом.
     * Код зависит от установки FuryShield и домена, поэтому его нельзя подобрать заранее.
     */
    public static function ownership(array $t)
    {
        $host = $t['host'];
        $base = self::baseDomain($host);
        $code = 'fs-' . substr(hash_hmac('sha256', 'own|' . $base, Util::secret()), 0, 24);
        $info = [
            'ok'   => false,
            'host' => $host,
            'code' => $code,
            'file' => $t['url'] . '/furyshield-verify.txt',
            'meta' => '<meta name="furyshield-verify" content="' . $code . '">',
            'txt'  => 'furyshield-verify=' . $code,
            'txt_host' => $base,
        ];
        $res = Http::multi([
            'f1' => [$t['url'] . '/furyshield-verify.txt', ['timeout' => 6, 'max_body' => 300]],
            'f2' => [$t['url'] . '/.well-known/furyshield-verify.txt', ['timeout' => 6, 'max_body' => 300]],
            'home' => [$t['url'] . '/', ['timeout' => 8, 'max_body' => 200000]],
        ], 3);
        foreach (['f1', 'f2'] as $k) {
            if (!$res[$k]['error'] && $res[$k]['status'] === 200 && trim($res[$k]['body']) === $code) {
                $info['ok'] = true;
                return $info;
            }
        }
        if (!$res['home']['error'] && $res['home']['status'] === 200
            && preg_match_all('~<meta\b[^>]*>~i', (string) preg_replace('~<body\b.*~is', '', $res['home']['body']), $mm)) {
            foreach ($mm[0] as $tag) {
                if (stripos($tag, 'furyshield-verify') !== false && strpos($tag, $code) !== false) {
                    $info['ok'] = true;
                    return $info;
                }
            }
        }
        if (function_exists('dns_get_record') && !filter_var($host, FILTER_VALIDATE_IP)) {
            foreach (array_unique([$host, $base]) as $name) {
                foreach ((array) @dns_get_record($name, DNS_TXT) as $rec) {
                    $txt = isset($rec['txt']) ? $rec['txt'] : (isset($rec['entries']) ? implode('', (array) $rec['entries']) : '');
                    if (trim($txt) === $info['txt']) {
                        $info['ok'] = true;
                        return $info;
                    }
                }
            }
        }
        return $info;
    }

    public static function startServer($path = '')
    {
        $root = $path !== '' ? $path : (string) Config::get('server_scan_path', '');
        if ($root === '') {
            $root = !empty($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : dirname(FS_ROOT);
        }
        $real = @realpath($root);
        $host = php_uname('n');
        return ['target' => [
            'mode'  => 'server',
            'input' => $host,
            'host'  => $host,
            'ip'    => isset($_SERVER['SERVER_ADDR']) ? $_SERVER['SERVER_ADDR'] : '',
            'url'   => $host,
            'root'  => $real ?: $root,
        ]];
    }

    /** Выполняет один модуль. $target — данные из startSite()/startServer(). */
    public static function runModule(array $target, $module)
    {
        $mode = isset($target['mode']) ? $target['mode'] : '';
        if (!isset(self::$map[$mode][$module])) {
            return ['module' => $module, 'title' => $module, 'status' => 'error', 'note' => 'unknown module', 'findings' => []];
        }
        $class = __NAMESPACE__ . '\\Modules\\' . self::$map[$mode][$module];
        $f = new Findings($module);
        $status = 'done';
        $note = '';
        try {
            $r = call_user_func([$class, 'run'], $target, $f);
            if (is_array($r)) {
                $status = isset($r['status']) ? $r['status'] : 'done';
                $note = isset($r['note']) ? $r['note'] : '';
            }
        } catch (\Throwable $e) {
            $status = 'error';
            $note = Lang::ui('err_module');
            error_log('FuryShield module ' . $module . ': ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine());
        }
        return ['module' => $module, 'title' => Lang::module($module), 'status' => $status, 'note' => $note, 'findings' => $f->items];
    }

    /** Защищённость в процентах (0–100). Та же формула продублирована в assets/report.js. */
    public static function score(array $findings)
    {
        $weights = ['critical' => 30, 'high' => 15, 'medium' => 7, 'low' => 2];
        $counts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0, 'ok' => 0];
        $penalty = 0;
        foreach ($findings as $f) {
            $s = $f['severity'];
            if (isset($counts[$s])) {
                $counts[$s]++;
            }
            if (isset($weights[$s])) {
                $penalty += $weights[$s];
            }
        }
        $score = max(0, 100 - $penalty);
        if ($counts['critical'] > 0) {
            $score = min($score, 39);
        } elseif ($counts['high'] > 0) {
            $score = min($score, 74);
        }
        // уровень нужен только для цвета в отчёте; оценка показывается в процентах
        $level = $score >= 75 ? 'good' : ($score >= 60 ? 'mid' : ($score >= 40 ? 'weak' : 'bad'));
        // пояснение зависит от находок, а не только от балла: низкий процент могут дать и одни мелкие замечания
        if ($counts['critical'] > 0) {
            $verdict = ['verdict_crit', $counts['critical']];
        } elseif ($counts['high'] > 0) {
            $verdict = ['verdict_high', $counts['high']];
        } elseif ($score < 75) {
            $verdict = ['verdict_many', 0];
        } elseif ($counts['medium'] + $counts['low'] > 0) {
            $verdict = ['verdict_some', 0];
        } else {
            $verdict = ['verdict_clean', 0];
        }
        return ['score' => $score, 'level' => $level, 'counts' => $counts, 'verdict' => Lang::fmt(Lang::ui($verdict[0]), ['n' => $verdict[1]])];
    }

    /** Полная проверка одним вызовом (для командной строки и встраивания). */
    public static function full($mode, $input = '', $progress = null)
    {
        $start = $mode === 'server' ? self::startServer($input) : self::startSite($input);
        if (isset($start['error'])) {
            return $start;
        }
        $target = $start['target'];
        $report = [
            'tool'     => 'FuryShield',
            'version'  => FS_VERSION,
            'mode'     => $mode,
            'target'   => ['input' => $target['input'], 'url' => $target['url'], 'host' => $target['host'], 'ip' => $target['ip']],
            'date'     => date('c'),
            'modules'  => [],
            'findings' => [],
        ];
        foreach (self::modules($mode) as $m) {
            if ($progress) {
                call_user_func($progress, $m);
            }
            $r = self::runModule($target, $m['id']);
            $report['modules'][] = ['id' => $r['module'], 'title' => $r['title'], 'status' => $r['status'], 'note' => $r['note']];
            foreach ($r['findings'] as $f) {
                $report['findings'][] = $f;
            }
        }
        $report += self::score($report['findings']);
        return $report;
    }

    public static function author()
    {
        $a = (array) Config::get('author', []);
        $links = [];
        foreach (isset($a['links']) ? (array) $a['links'] : [] as $l) {
            if (is_array($l) && !empty($l['url']) && preg_match('~^(https?://|mailto:)~i', $l['url'])) {
                $links[] = ['label' => isset($l['label']) ? (string) $l['label'] : $l['url'], 'url' => (string) $l['url']];
            }
        }
        return [
            'name'  => isset($a['name']) ? (string) $a['name'] : '',
            'role'  => isset($a['role']) ? (string) $a['role'] : '',
            'about' => isset($a['about']) ? (string) $a['about'] : '',
            'links' => $links,
        ];
    }

    /** Самодостаточный HTML-файл отчёта (всё встроено, ничего не грузится извне). */
    public static function standaloneHtml(array $report)
    {
        $css = file_get_contents(FS_ROOT . '/assets/style.css');
        $js = file_get_contents(FS_ROOT . '/assets/report.js');
        $data = Util::jsonForHtml(['report' => $report, 'ui' => Lang::ui(), 'author' => self::author()]);
        $title = htmlspecialchars('FuryShield — ' . $report['target']['host'], ENT_QUOTES, 'UTF-8');
        return '<!DOCTYPE html><html lang="' . htmlspecialchars((string) Config::get('lang', 'ru')) . '"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1"><title>' . $title . '</title>'
            . '<style>' . $css . '</style></head><body class="fs-standalone"><main class="fs-wrap"><div id="fs-report"></div></main>'
            . '<script type="application/json" id="fs-data">' . $data . '</script>'
            . '<script>' . $js . '</script>'
            . '<script>(function(){var d=JSON.parse(document.getElementById("fs-data").textContent);'
            . 'FuryReport.render(d.report,d.ui,d.author,document.getElementById("fs-report"),{standalone:true});})();</script>'
            . '</body></html>';
    }
}
