<?php
namespace FuryShield;

/** Настройки: config.php + необязательный config.local.php. */
class Config
{
    private static $data = null;

    public static function all()
    {
        if (self::$data === null) {
            $base = require FS_ROOT . '/config.php';
            $local = FS_ROOT . '/config.local.php';
            if (is_file($local)) {
                $over = require $local;
                if (is_array($over)) {
                    $base = array_replace_recursive($base, $over);
                    // списки заменяем целиком, а не сливаем по индексам
                    foreach (['allowed_ports'] as $k) {
                        if (isset($over[$k])) {
                            $base[$k] = $over[$k];
                        }
                    }
                    if (isset($over['author']['links'])) {
                        $base['author']['links'] = $over['author']['links'];
                    }
                }
            }
            self::$data = $base;
        }
        return self::$data;
    }

    public static function get($key, $default = null)
    {
        $all = self::all();
        return array_key_exists($key, $all) ? $all[$key] : $default;
    }

    public static function set($key, $value)
    {
        self::all();
        self::$data[$key] = $value;
    }
}

/** Тексты интерфейса и описания находок. */
class Lang
{
    private static $cat = null;

    public static function cat()
    {
        if (self::$cat === null) {
            $lang = preg_replace('/[^a-z]/', '', (string) Config::get('lang', 'ru'));
            $file = FS_ROOT . '/lang/' . $lang . '.php';
            if (!is_file($file)) {
                $file = FS_ROOT . '/lang/ru.php';
            }
            self::$cat = require $file;
        }
        return self::$cat;
    }

    public static function ui($key = null)
    {
        $c = self::cat();
        if ($key === null) {
            return $c['ui'];
        }
        return isset($c['ui'][$key]) ? $c['ui'][$key] : $key;
    }

    public static function module($id)
    {
        $c = self::cat();
        return isset($c['modules'][$id]) ? $c['modules'][$id] : $id;
    }

    public static function finding($id)
    {
        $c = self::cat();
        if (isset($c['findings'][$id])) {
            return $c['findings'][$id];
        }
        return ['sev' => 'info', 'title' => $id, 'why' => '', 'fix' => ''];
    }

    public static function fmt($text, array $params)
    {
        if (!$params) {
            return $text;
        }
        $map = [];
        foreach ($params as $k => $v) {
            $map['{' . $k . '}'] = (string) $v;
        }
        return strtr($text, $map);
    }
}

/** Список находок одного модуля. */
class Findings
{
    public $module;
    public $items = [];

    public function __construct($module)
    {
        $this->module = $module;
    }

    public function add($id, array $params = [], $evidence = '', $sev = null)
    {
        $def = Lang::finding($id);
        $this->items[] = [
            'id'       => $id,
            'module'   => $this->module,
            'severity' => $sev !== null ? $sev : $def['sev'],
            'title'    => Lang::fmt($def['title'], $params),
            'why'      => Lang::fmt($def['why'], $params),
            'fix'      => Lang::fmt($def['fix'], $params),
            'evidence' => Util::clip((string) $evidence, 1500),
        ];
    }

    /** Есть ли хоть одна проблема (не «ок» и не «инфо»). */
    public function hasIssues()
    {
        foreach ($this->items as $it) {
            if ($it['severity'] !== 'ok' && $it['severity'] !== 'info') {
                return true;
            }
        }
        return false;
    }
}

class Util
{
    public static function clip($s, $max)
    {
        if (function_exists('mb_substr')) {
            $s = @mb_convert_encoding($s, 'UTF-8', 'UTF-8');
            return mb_strlen($s) > $max ? mb_substr($s, 0, $max) . '…' : $s;
        }
        return strlen($s) > $max ? substr($s, 0, $max) . '...' : $s;
    }

    public static function json($data)
    {
        $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;
        return json_encode($data, $flags);
    }

    /** JSON, который безопасно вставлять внутрь <script>. */
    public static function jsonForHtml($data)
    {
        $flags = JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_HEX_TAG | JSON_HEX_AMP;
        return json_encode($data, $flags);
    }

    public static function storageDir()
    {
        static $dir = null;
        if ($dir === null) {
            $dir = FS_ROOT . '/storage';
            if (!is_dir($dir) || !is_writable($dir)) {
                $dir = rtrim(sys_get_temp_dir(), '/\\') . '/furyshield-' . substr(md5(FS_ROOT), 0, 12);
                if (!is_dir($dir)) {
                    @mkdir($dir, 0700, true);
                }
            }
        }
        return $dir;
    }

    public static function secret()
    {
        static $secret = null;
        if ($secret !== null) {
            return $secret;
        }
        $cfg = (string) Config::get('secret', '');
        if ($cfg !== '') {
            return $secret = $cfg;
        }
        $file = self::storageDir() . '/secret.php';
        if (is_file($file)) {
            $val = include $file;
            if (is_string($val) && strlen($val) >= 32) {
                return $secret = $val;
            }
        }
        $val = bin2hex(random_bytes(32));
        if (@file_put_contents($file, "<?php return '" . $val . "';\n", LOCK_EX) !== false) {
            @chmod($file, 0600);
            return $secret = $val;
        }
        // Хранилище недоступно для записи. Предсказуемый секрет позволил бы подделать токен,
        // поэтому используем случайный на один запрос: веб-режим при этом отключается (см. secretPersistent).
        self::$volatile = true;
        return $secret = $val;
    }

    private static $volatile = false;

    /** true, если секрет сохранён между запросами (иначе подписанные токены работать не могут). */
    public static function secretPersistent()
    {
        self::secret();
        return !self::$volatile;
    }

    /**
     * Адрес посетителя. Заголовкам прокси верим, только если запрос пришёл с адреса
     * из списка trusted_proxies (или из сети Cloudflare при trust_cloudflare).
     */
    public static function clientIp()
    {
        $remote = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : 'cli';
        if ($remote === 'cli') {
            return $remote;
        }
        $proxies = (array) Config::get('trusted_proxies', []);
        $cf = Config::get('trust_cloudflare', false) && \FuryShield\Net::isCloudflare($remote);
        if ($cf && !empty($_SERVER['HTTP_CF_CONNECTING_IP']) && filter_var($_SERVER['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP)) {
            return (string) $_SERVER['HTTP_CF_CONNECTING_IP'];
        }
        if (!$cf && !\FuryShield\Net::ipInList($remote, $proxies)) {
            return $remote;
        }
        // идём по X-Forwarded-For справа налево и берём первый адрес, который не является нашим прокси
        $xff = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']) : [];
        for ($i = count($xff) - 1; $i >= 0; $i--) {
            $ip = trim($xff[$i]);
            if (!filter_var($ip, FILTER_VALIDATE_IP)) {
                break;
            }
            if (!\FuryShield\Net::ipInList($ip, $proxies) && !(Config::get('trust_cloudflare', false) && \FuryShield\Net::isCloudflare($ip))) {
                return $ip;
            }
        }
        return $remote;
    }

    /** true, если запрос пришёл через прокси, которому FuryShield не доверяет (общий лимит на всех посетителей). */
    public static function behindUntrustedProxy()
    {
        $remote = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
        if ($remote === '' || self::clientIp() !== $remote) {
            return false;
        }
        return !empty($_SERVER['HTTP_X_FORWARDED_FOR']) || !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_X_REAL_IP']);
    }

    /** Ключ для ограничения частоты: IPv4 целиком, IPv6 — по сети /64 (один абонент владеет всей /64). */
    public static function rateKey($ip)
    {
        if (strpos($ip, ':') !== false && ($bin = @inet_pton($ip)) !== false && strlen($bin) === 16) {
            return bin2hex(substr($bin, 0, 8)) . '::/64';
        }
        return $ip;
    }

    public static function isHttps()
    {
        if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
            return true;
        }
        if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower((string) $_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') {
            return true;
        }
        return isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443;
    }
}

/** Подписанный токен проверки: сервер не хранит состояние между шагами. */
class Token
{
    public static function make(array $payload, $ttl = 1200)
    {
        $payload['exp'] = time() + $ttl;
        $payload['jti'] = bin2hex(random_bytes(8));
        $body = rtrim(strtr(base64_encode(Util::json($payload)), '+/', '-_'), '=');
        return $body . '.' . hash_hmac('sha256', $body, Util::secret());
    }

    public static function read($token)
    {
        $parts = explode('.', (string) $token);
        if (count($parts) !== 2) {
            return null;
        }
        if (!hash_equals(hash_hmac('sha256', $parts[0], Util::secret()), $parts[1])) {
            return null;
        }
        $data = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true);
        if (!is_array($data) || empty($data['exp']) || $data['exp'] < time() || empty($data['jti']) || !ctype_xdigit((string) $data['jti'])) {
            return null;
        }
        return $data;
    }
}

/** Простое ограничение частоты на файлах. */
class RateLimit
{
    /**
     * Возвращает true, если действие разрешено. При $count = true попытка засчитывается.
     * Если хранилище недоступно, действие запрещается: без счётчика ограничение не работает.
     */
    public static function hit($bucket, $key, $max, $window, $count = true)
    {
        if ($max <= 0) {
            return true;
        }
        $key = Util::rateKey((string) $key);
        $dir = Util::storageDir() . '/rl';
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
            return false;
        }
        $file = $dir . '/' . $bucket . '-' . substr(hash('sha256', $key . Util::secret()), 0, 24) . '.json';
        $fp = @fopen($file, 'c+');
        if (!$fp) {
            return false;
        }
        flock($fp, LOCK_EX);
        $raw = stream_get_contents($fp);
        $list = json_decode($raw ?: '[]', true);
        if (!is_array($list)) {
            $list = [];
        }
        $now = time();
        $fresh = [];
        foreach ($list as $t) {
            if ($t > $now - $window) {
                $fresh[] = $t;
            }
        }
        $ok = count($fresh) < $max;
        if ($ok && $count) {
            $fresh[] = $now;
        }
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, json_encode($fresh));
        flock($fp, LOCK_UN);
        fclose($fp);
        if (mt_rand(1, 50) === 1) {
            self::cleanup($dir);
        }
        return $ok;
    }

    /** Каждый модуль выполняется один раз на токен. Возвращает false, если уже выполнялся. */
    public static function claimRun($jti, $module)
    {
        $dir = Util::storageDir() . '/rl';
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
            return false;
        }
        $fp = @fopen($dir . '/run-' . preg_replace('/[^a-f0-9]/', '', (string) $jti) . '-' . preg_replace('/[^a-z]/', '', (string) $module) . '.lock', 'x');
        if (!$fp) {
            return false;
        }
        fclose($fp);
        if (mt_rand(1, 50) === 1) {
            self::cleanup($dir);
        }
        return true;
    }

    private static function cleanup($dir)
    {
        $old = time() - 86400;
        foreach (array_merge((array) @glob($dir . '/*.json'), (array) @glob($dir . '/*.lock')) as $f) {
            if (@filemtime($f) < $old) {
                @unlink($f);
            }
        }
    }
}

/** База известных уязвимых версий (data/vulndb.php). */
class VulnDb
{
    private static $db = null;

    public static function get($key = null)
    {
        if (self::$db === null) {
            self::$db = require FS_ROOT . '/data/vulndb.php';
        }
        if ($key === null) {
            return self::$db;
        }
        return isset(self::$db[$key]) ? self::$db[$key] : null;
    }

    public static function date()
    {
        return date('d.m.Y', strtotime(self::get('updated')));
    }

    /** PHP: null — в порядке или неизвестно; иначе ['level' => 'exploited'|'latest', 'fixed' => версия, 'cve' => ...]. */
    public static function php($version)
    {
        if (!preg_match('/^(\d+\.\d+)\.\d+/', $version, $m)) {
            return null;
        }
        $db = self::get('php');
        if (!isset($db['fixed'][$m[1]])) {
            return null;
        }
        $clean = preg_replace('/^(\d+\.\d+\.\d+).*$/', '$1', $version);
        list($latest, $october) = $db['fixed'][$m[1]];
        if (version_compare($clean, $october, '<')) {
            return ['level' => 'exploited', 'fixed' => $latest, 'cve' => $db['cve_exploited'] . ', ' . $db['cve_latest']];
        }
        if (version_compare($clean, $latest, '<')) {
            return ['level' => 'latest', 'fixed' => $latest, 'cve' => $db['cve_latest']];
        }
        return null;
    }

    /** nginx/Apache по строке заголовка Server. Возвращает ['product','version','fixed','cve'] или null. */
    public static function webServer($header)
    {
        if (preg_match('~nginx/(\d+\.\d+\.\d+)~i', $header, $m)) {
            $db = self::get('nginx');
            $minor = (int) explode('.', $m[1])[1];
            $fixed = $minor % 2 ? $db['mainline'] : $db['stable'];
            if (version_compare($m[1], $fixed, '<')) {
                return ['product' => 'nginx', 'version' => $m[1], 'fixed' => $db['stable'] . ' / ' . $db['mainline'], 'cve' => $db['cve']];
            }
        }
        if (preg_match('~Apache/(\d+\.\d+\.\d+)~i', $header, $m)) {
            $db = self::get('apache');
            if (version_compare($m[1], $db['from'], '>=') && version_compare($m[1], $db['fixed'], '<')) {
                return ['product' => 'Apache', 'version' => $m[1], 'fixed' => $db['fixed'], 'cve' => $db['cve']];
            }
        }
        return null;
    }

    public static function wordpress($version)
    {
        $db = self::get('wordpress');
        foreach ($db['ranges'] as $r) {
            if (version_compare($version, $r[0], '>=') && version_compare($version, $r[1], '<=')) {
                return ['fixed' => $r[2], 'cve' => $db['cve']];
            }
        }
        return null;
    }

    public static function joomla($version)
    {
        $db = self::get('joomla');
        $major = explode('.', $version)[0];
        if (isset($db['fixed'][$major])) {
            return version_compare($version, $db['fixed'][$major], '<') ? ['fixed' => $db['fixed'][$major], 'cve' => $db['cve'], 'eol' => false] : null;
        }
        return (int) $major < 5 ? ['fixed' => implode(' / ', $db['fixed']), 'cve' => $db['cve'], 'eol' => true] : null;
    }

    public static function drupal($version)
    {
        $db = self::get('drupal');
        if (!preg_match('/^(\d+)\.(\d+)/', $version, $m)) {
            return null;
        }
        $branch = $m[1] . '.' . $m[2];
        if (isset($db['fixed'][$branch])) {
            return version_compare($version, $db['fixed'][$branch], '<') ? ['fixed' => $db['fixed'][$branch], 'cve' => $db['cve'], 'eol' => false] : null;
        }
        if (version_compare($branch, '11.4', '>')) {
            return null;
        }
        return ['fixed' => implode(' / ', $db['fixed']), 'cve' => $db['cve'], 'eol' => true];
    }

    /** Плагин WordPress: ['name','fixed','cve','exploited'] если версия уязвима. */
    public static function wpPlugin($slug, $version)
    {
        $db = self::get('wp_plugins');
        if (isset($db[$slug]) && version_compare($version, $db[$slug][1], '<')) {
            return ['name' => $db[$slug][0], 'fixed' => $db[$slug][1], 'cve' => $db[$slug][2], 'exploited' => $db[$slug][3]];
        }
        return null;
    }
}
