<?php
namespace FuryShield;

/** Разбор адреса цели и защита от обращения во внутреннюю сеть (SSRF). */
class Net
{
    private static $dnsCache = [];

    /** Публичный ли это IPv4-адрес. */
    public static function isPublicIp($ip)
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }
        $n = ip2long($ip);
        $blocked = [
            ['0.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
            ['192.0.0.0', 24], ['192.0.2.0', 24], ['198.18.0.0', 15], ['198.51.100.0', 24],
            ['203.0.113.0', 24], ['224.0.0.0', 3],
        ];
        foreach ($blocked as $b) {
            $mask = -1 << (32 - $b[1]);
            if (($n & $mask) === (ip2long($b[0]) & $mask)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Проверяет хост и возвращает [ip, ошибка].
     * Адрес определяется один раз, проверяется, и все соединения идут именно на него.
     */
    /** Сети Cloudflare (https://www.cloudflare.com/ips/). */
    private static $cloudflare = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
        '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    public static function isCloudflare($ip)
    {
        return self::ipInList($ip, self::$cloudflare);
    }

    /** Входит ли адрес в список адресов и сетей (CIDR), IPv4 и IPv6. */
    public static function ipInList($ip, array $list)
    {
        $bin = @inet_pton((string) $ip);
        if ($bin === false) {
            return false;
        }
        foreach ($list as $cidr) {
            $parts = explode('/', trim((string) $cidr), 2);
            $net = @inet_pton($parts[0]);
            if ($net === false || strlen($net) !== strlen($bin)) {
                continue;
            }
            $bits = isset($parts[1]) ? (int) $parts[1] : strlen($net) * 8;
            $bytes = intdiv($bits, 8);
            $rem = $bits % 8;
            if (substr($bin, 0, $bytes) !== substr($net, 0, $bytes)) {
                continue;
            }
            if ($rem === 0 || (ord($bin[$bytes]) >> (8 - $rem)) === (ord($net[$bytes]) >> (8 - $rem))) {
                return true;
            }
        }
        return false;
    }

    public static function resolveChecked($host)
    {
        $host = strtolower(trim((string) $host));
        if (isset(self::$dnsCache[$host])) {
            return self::$dnsCache[$host];
        }
        $allowPrivate = (bool) Config::get('allow_private_targets', false);
        $ui = Lang::ui();
        if ($host === '' || !preg_match('/^[a-z0-9]([a-z0-9.\-]*[a-z0-9])?$/', $host)) {
            return self::$dnsCache[$host] = [null, $ui['err_bad_target']];
        }
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ips = [$host];
        } else {
            if (preg_match('/^[0-9.]+$/', $host) || preg_match('/^0x/i', $host)) {
                return self::$dnsCache[$host] = [null, $ui['err_bad_target']];
            }
            $ips = @gethostbynamel($host);
            if (!$ips) {
                return self::$dnsCache[$host] = [null, Lang::fmt($ui['err_dns'], ['host' => $host])];
            }
        }
        foreach ($ips as $ip) {
            if (!$allowPrivate && !self::isPublicIp($ip)) {
                return self::$dnsCache[$host] = [null, $ui['err_private']];
            }
        }
        return self::$dnsCache[$host] = [$ips[0], null];
    }

    public static function portAllowed($port)
    {
        $allowed = (array) Config::get('allowed_ports', []);
        return !$allowed || in_array((int) $port, array_map('intval', $allowed), true);
    }

    /** Разбирает то, что ввёл пользователь: «example.com», «https://example.com/app». */
    public static function parseTarget($input)
    {
        $input = trim((string) $input);
        if ($input === '' || strlen($input) > 300 || preg_match('/[\s<>"\'\\\\]/', $input)) {
            return null;
        }
        $hasScheme = (bool) preg_match('~^https?://~i', $input);
        if (!$hasScheme) {
            if (strpos($input, '://') !== false) {
                return null;
            }
            $input = 'http://' . $input;
        }
        $p = parse_url($input);
        if (!$p || empty($p['host']) || isset($p['user']) || isset($p['pass'])) {
            return null;
        }
        $scheme = $hasScheme ? strtolower($p['scheme']) : null;
        $path = isset($p['path']) && $p['path'] !== '' ? $p['path'] : '/';
        return [
            'scheme' => $scheme,
            'host'   => rtrim(strtolower($p['host']), '.'),
            'port'   => isset($p['port']) ? (int) $p['port'] : null,
            'path'   => $path,
        ];
    }

    public static function origin($scheme, $host, $port)
    {
        $default = $scheme === 'https' ? 443 : 80;
        return $scheme . '://' . $host . ($port && (int) $port !== $default ? ':' . (int) $port : '');
    }

    /** Параллельная проверка TCP-портов. Возвращает список открытых. */
    public static function openPorts($ip, array $ports, $timeout = 3.0)
    {
        $socks = [];
        foreach ($ports as $p) {
            $errno = 0;
            $errstr = '';
            $s = @stream_socket_client('tcp://' . $ip . ':' . (int) $p, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
            if ($s) {
                stream_set_blocking($s, false);
                $socks[(int) $p] = $s;
            }
        }
        $open = [];
        $deadline = microtime(true) + $timeout;
        while ($socks && ($left = $deadline - microtime(true)) > 0) {
            $r = null;
            $w = array_values($socks);
            $e = array_values($socks);
            $n = @stream_select($r, $w, $e, (int) floor($left), (int) (($left - floor($left)) * 1000000));
            if ($n === false) {
                break;
            }
            foreach ($socks as $port => $s) {
                if (in_array($s, $w, true) || in_array($s, $e, true)) {
                    if (@stream_socket_get_name($s, true) !== false) {
                        $open[] = $port;
                    }
                    @fclose($s);
                    unset($socks[$port]);
                }
            }
        }
        foreach ($socks as $s) {
            @fclose($s);
        }
        sort($open);
        return $open;
    }
}

/** HTTP-клиент на cURL: закреплённый IP, ограничение размера, без автоматических редиректов. */
class Http
{
    const UA = 'Mozilla/5.0 (compatible; FuryShield/' . FS_VERSION . '; security self-audit)';

    private static function blank($url)
    {
        return ['url' => $url, 'status' => 0, 'headers' => [], 'body' => '', 'error' => null, 'ip' => null];
    }

    /** Готовит cURL-дескриптор. Состояние ответа пишется в $st. */
    private static function handle($url, array $opts, &$st)
    {
        $st = self::blank($url);
        if (!function_exists('curl_init')) {
            $st['error'] = 'cURL extension is not available';
            return null;
        }
        $p = parse_url($url);
        if (!$p || empty($p['host']) || empty($p['scheme']) || !in_array(strtolower($p['scheme']), ['http', 'https'], true)) {
            $st['error'] = 'bad url';
            return null;
        }
        $scheme = strtolower($p['scheme']);
        $host = strtolower($p['host']);
        $port = isset($p['port']) ? (int) $p['port'] : ($scheme === 'https' ? 443 : 80);
        if (!Net::portAllowed($port)) {
            $st['error'] = Lang::ui('err_port');
            return null;
        }
        if (!empty($opts['pin_ip'])) {
            // обращение к заданному адресу с именем сайта (проверка обхода CDN); адрес обязан быть публичным
            $ip = (string) $opts['pin_ip'];
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || (!Net::isPublicIp($ip) && !Config::get('allow_private_targets', false))) {
                $st['error'] = 'bad ip';
                return null;
            }
        } else {
            list($ip, $err) = Net::resolveChecked($host);
            if (!$ip) {
                $st['error'] = $err;
                return null;
            }
        }
        $st['ip'] = $ip;
        $max = isset($opts['max_body']) ? (int) $opts['max_body'] : 600000;
        $headers = isset($opts['headers']) ? $opts['headers'] : [];
        $headers[] = 'Accept: text/html,application/xhtml+xml,*/*;q=0.8';
        $headers[] = 'Accept-Language: ru,en;q=0.8';

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_TIMEOUT        => isset($opts['timeout']) ? (int) $opts['timeout'] : 10,
            CURLOPT_USERAGENT      => self::UA,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_ENCODING       => '',
            CURLOPT_PROXY          => '',
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$st) {
                $len = strlen($line);
                if (preg_match('~^HTTP/[\d.]+\s+(\d{3})~', $line, $m)) {
                    $st['status'] = (int) $m[1];
                    $st['headers'] = [];
                } elseif (($pos = strpos($line, ':')) !== false) {
                    $name = strtolower(trim(substr($line, 0, $pos)));
                    $st['headers'][$name][] = trim(substr($line, $pos + 1));
                }
                return $len;
            },
            CURLOPT_WRITEFUNCTION  => function ($ch, $chunk) use (&$st, $max) {
                $room = $max - strlen($st['body']);
                if ($room <= 0) {
                    return 0;
                }
                $st['body'] .= strlen($chunk) > $room ? substr($chunk, 0, $room) : $chunk;
                return strlen($chunk) > $room ? 0 : strlen($chunk);
            },
        ]);
        if (defined('CURLOPT_PROTOCOLS')) {
            curl_setopt($ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
        }
        if (!filter_var($host, FILTER_VALIDATE_IP)) {
            curl_setopt($ch, CURLOPT_RESOLVE, [$host . ':' . $port . ':' . $ip]);
        }
        if (!empty($opts['method']) && $opts['method'] !== 'GET') {
            curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $opts['method']);
        }
        if (isset($opts['body'])) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $opts['body']);
        }
        if (!empty($opts['range'])) {
            curl_setopt($ch, CURLOPT_RANGE, $opts['range']);
        }
        return $ch;
    }

    private static function finish($ch, &$st, $errno = null)
    {
        $errno = $errno === null ? curl_errno($ch) : $errno;
        // 23 = мы сами оборвали загрузку, достигнув лимита размера
        if ($errno && !($errno === 23 && $st['status'] > 0)) {
            $st['error'] = curl_error($ch) ?: ('cURL error ' . $errno);
        }
    }

    /** С PHP 8.0 дескриптор освобождается сам, а с 8.5 вызов curl_close() объявлен устаревшим. */
    private static function close($ch)
    {
        if (PHP_VERSION_ID < 80000) {
            curl_close($ch);
        }
    }

    private static function hid($ch)
    {
        return is_object($ch) ? spl_object_id($ch) : (int) $ch;
    }

    /** Один запрос без перехода по редиректам. */
    public static function get($url, array $opts = [])
    {
        $st = null;
        $ch = self::handle($url, $opts, $st);
        if (!$ch) {
            return $st;
        }
        curl_exec($ch);
        self::finish($ch, $st);
        self::close($ch);
        return $st;
    }

    /** Запрос с переходом по редиректам; каждый шаг проверяется заново. */
    public static function fetch($url, array $opts = [], $maxHops = 5)
    {
        $chain = [];
        $res = null;
        for ($i = 0; $i <= $maxHops; $i++) {
            $res = self::get($url, $opts);
            $chain[] = ['url' => $url, 'status' => $res['status']];
            if ($res['error'] || $res['status'] < 300 || $res['status'] >= 400 || empty($res['headers']['location'][0])) {
                break;
            }
            $next = self::absolute($url, $res['headers']['location'][0]);
            if (!$next) {
                break;
            }
            $url = $next;
        }
        $res['chain'] = $chain;
        return $res;
    }

    /** Несколько запросов параллельно. $reqs: ключ => [url, opts]. */
    public static function multi(array $reqs, $concurrency = 8)
    {
        $out = [];
        if (!function_exists('curl_multi_init')) {
            foreach ($reqs as $k => $r) {
                $out[$k] = self::get($r[0], isset($r[1]) ? $r[1] : []);
            }
            return $out;
        }
        $queue = array_keys($reqs);
        $mh = curl_multi_init();
        $active = [];
        $states = [];
        $fill = function () use (&$queue, &$active, &$states, &$out, $reqs, $mh, $concurrency) {
            while ($queue && count($active) < $concurrency) {
                $k = array_shift($queue);
                $states[$k] = null;
                $ch = self::handle($reqs[$k][0], isset($reqs[$k][1]) ? $reqs[$k][1] : [], $states[$k]);
                if (!$ch) {
                    $out[$k] = $states[$k];
                    continue;
                }
                curl_multi_add_handle($mh, $ch);
                $active[self::hid($ch)] = [$k, $ch];
            }
        };
        $fill();
        while ($active) {
            do {
                $mrc = curl_multi_exec($mh, $running);
            } while ($mrc === CURLM_CALL_MULTI_PERFORM);
            while ($info = curl_multi_info_read($mh)) {
                $ch = $info['handle'];
                $id = self::hid($ch);
                if (!isset($active[$id])) {
                    continue;
                }
                $k = $active[$id][0];
                self::finish($ch, $states[$k], $info['result']);
                $out[$k] = $states[$k];
                curl_multi_remove_handle($mh, $ch);
                self::close($ch);
                unset($active[$id]);
            }
            $fill();
            if ($active) {
                curl_multi_select($mh, 0.5);
            }
        }
        curl_multi_close($mh);
        return $out;
    }

    public static function absolute($base, $loc)
    {
        $loc = trim($loc);
        if (preg_match('~^https?://~i', $loc)) {
            return $loc;
        }
        $b = parse_url($base);
        if (!$b || empty($b['host'])) {
            return null;
        }
        $origin = $b['scheme'] . '://' . $b['host'] . (isset($b['port']) ? ':' . $b['port'] : '');
        if (strncmp($loc, '//', 2) === 0) {
            return $b['scheme'] . ':' . $loc;
        }
        if ($loc !== '' && $loc[0] === '/') {
            return $origin . $loc;
        }
        if (strpos($loc, ':') !== false && !preg_match('~^[^/?#]*[/?#]~', $loc)) {
            return null; // другая схема (mailto:, javascript: и т.п.)
        }
        $dir = isset($b['path']) ? preg_replace('~/[^/]*$~', '/', $b['path']) : '/';
        return $origin . ($dir ?: '/') . $loc;
    }

    public static function header(array $res, $name)
    {
        return isset($res['headers'][$name][0]) ? $res['headers'][$name][0] : null;
    }
}
