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
        // хранилище недоступно для записи: запасной вариант, привязанный к установке
        return $secret = hash('sha256', FS_ROOT . '|' . @filemtime(FS_ROOT . '/config.php') . '|' . php_uname('n') . '|' . @fileinode(FS_ROOT . '/config.php'));
    }

    public static function clientIp()
    {
        return isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : 'cli';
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
        if (!is_array($data) || empty($data['exp']) || $data['exp'] < time()) {
            return null;
        }
        return $data;
    }
}

/** Простое ограничение частоты на файлах. */
class RateLimit
{
    /** Возвращает true, если действие разрешено (и засчитывает его). */
    public static function hit($bucket, $key, $max, $window)
    {
        if ($max <= 0) {
            return true;
        }
        $dir = Util::storageDir() . '/rl';
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
            return true; // хранилище недоступно: не блокируем работу
        }
        $file = $dir . '/' . $bucket . '-' . substr(hash('sha256', $key . Util::secret()), 0, 24) . '.json';
        $fp = @fopen($file, 'c+');
        if (!$fp) {
            return true;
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
        if ($ok) {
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

    private static function cleanup($dir)
    {
        $old = time() - 86400;
        foreach ((array) @glob($dir . '/*.json') as $f) {
            if (@filemtime($f) < $old) {
                @unlink($f);
            }
        }
    }
}
