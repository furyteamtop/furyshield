<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Http;
use FuryShield\Net;

/** HTTPS, сертификат, версии TLS, редирект с HTTP, HSTS. */
class SiteTls
{
    public static function run(array $t, Findings $f)
    {
        $host = $t['host'];
        list($ip, $err) = Net::resolveChecked($host);
        if (!$ip) {
            return ['status' => 'skipped', 'note' => $err];
        }
        if (!function_exists('openssl_x509_parse')) {
            return ['status' => 'skipped', 'note' => 'OpenSSL extension is not available'];
        }
        $port = $t['scheme'] === 'https' ? (int) $t['port'] : 443;

        $probe = self::probe($host, $ip, $port);
        if (!$probe['ok']) {
            $f->add('https_missing', ['host' => $host], $probe['error']);
            return ['status' => 'done'];
        }

        // ── сертификат ──
        $cert = $probe['cert'];
        $now = time();
        $problem = false;
        $validTo = isset($cert['validTo_time_t']) ? (int) $cert['validTo_time_t'] : 0;
        $days = (int) floor(($validTo - $now) / 86400);
        $issuer = isset($cert['issuer']['O']) ? $cert['issuer']['O'] : (isset($cert['issuer']['CN']) ? $cert['issuer']['CN'] : '?');
        if (is_array($issuer)) {
            $issuer = implode(', ', $issuer);
        }
        $date = date('d.m.Y', $validTo);
        $names = self::certNames($cert);

        if ($validTo && $validTo < $now) {
            $f->add('cert_expired', ['date' => $date]);
            $problem = true;
        } elseif ($days < 14) {
            $f->add('cert_expiring', ['date' => $date, 'days' => $days], '', 'medium');
        } elseif ($days < 30) {
            $f->add('cert_expiring', ['date' => $date, 'days' => $days]);
        }
        if (!self::nameMatches($host, $names)) {
            if (filter_var($host, FILTER_VALIDATE_IP)) {
                // при обращении по IP-адресу сертификат и не должен совпадать: он выдан на домен
                $f->add('cert_ip_target', ['host' => $host], implode(', ', array_slice($names, 0, 12)));
            } else {
                $f->add('cert_host_mismatch', ['host' => $host], implode(', ', array_slice($names, 0, 12)));
            }
            $problem = true;
        }
        if (!$problem && self::caStoreAvailable()) {
            $strict = self::probe($host, $ip, $port, null, true);
            if (!$strict['ok']) {
                $f->add('cert_untrusted', [], $strict['error']);
                $problem = true;
            }
        }
        if (isset($probe['key_bits'], $probe['key_type']) && $probe['key_type'] === 'RSA' && $probe['key_bits'] < 2048) {
            $f->add('cert_weak_key', ['bits' => $probe['key_bits']]);
        }
        $sig = isset($cert['signatureTypeSN']) ? strtolower($cert['signatureTypeSN']) : '';
        if ($sig !== '' && (strpos($sig, 'sha1') !== false || strpos($sig, 'md5') !== false)) {
            $f->add('cert_weak_sig', ['alg' => $cert['signatureTypeSN']]);
        }
        if (!$problem && $days >= 30) {
            $f->add('cert_valid', ['date' => $date, 'days' => $days, 'issuer' => $issuer]);
        }

        // ── версии протокола ──
        $legacy = [];
        $old = ['TLSv1' => 'STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT', 'TLSv1.1' => 'STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT'];
        foreach ($old as $name => $const) {
            if (!defined($const)) {
                continue;
            }
            $p = self::probe($host, $ip, $port, constant($const));
            if ($p['ok'] && $p['protocol'] === $name) {
                $legacy[] = $name === 'TLSv1' ? 'TLS 1.0' : 'TLS 1.1';
            }
        }
        if ($legacy) {
            // за Cloudflare старые протоколы принимает его граница, а не сервер: настройка делается там
            $f->add(!empty($t['ip']) && \FuryShield\Net::isCloudflare($t['ip']) ? 'tls_legacy_cloudflare' : 'tls_legacy', ['protos' => implode(', ', $legacy)]);
        } else {
            $f->add('tls_modern', ['proto' => str_replace('TLSv', 'TLS ', (string) $probe['protocol'])], (string) $probe['cipher']);
        }
        if ($probe['protocol'] !== '' && $probe['protocol'] !== 'TLSv1.3' && defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
            $f->add('tls13_missing');
        }

        // ── устаревшие наборы шифров (CBC) в TLS 1.2 ──
        if (defined('STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT')) {
            $cbc = 'ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:'
                . 'ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384:'
                . 'AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256:DES-CBC3-SHA:@SECLEVEL=0';
            $p = self::probe($host, $ip, $port, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT, false, $cbc);
            if ($p['ok'] && $p['protocol'] === 'TLSv1.2' && $p['cipher'] !== '' && stripos($p['cipher'], 'GCM') === false && stripos($p['cipher'], 'CHACHA') === false) {
                $f->add('tls_cbc', [], $p['cipher']);
            }
        }

        // ── редирект с HTTP ──
        if ($t['scheme'] === 'https' && $port === 443) {
            $plain = Http::fetch('http://' . $t['orig'] . '/', ['max_body' => 2000, 'timeout' => 8], 4);
            if (!$plain['error'] && $plain['status'] > 0) {
                if (stripos($plain['url'], 'https://') === 0) {
                    $f->add('http_redirect_ok');
                } elseif ($plain['status'] < 400) {
                    $f->add('http_no_redirect', ['host' => $t['orig']], 'http://' . $t['orig'] . '/ → HTTP ' . $plain['status']);
                }
            }
        } elseif ($t['scheme'] === 'http') {
            $f->add('http_no_redirect', ['host' => $host], $t['url'] . '/ → HTTP');
        }

        // ── HSTS ──
        $res = Http::get(Net::origin('https', $host, $port) . '/', ['max_body' => 2000]);
        if (!$res['error'] && $res['status'] > 0) {
            $hsts = Http::header($res, 'strict-transport-security');
            if ($hsts === null) {
                $f->add('hsts_missing');
            } elseif (preg_match('/max-age\s*=\s*"?(\d+)/i', $hsts, $m) && (int) $m[1] < 15552000) {
                $f->add('hsts_short', ['value' => $hsts], $hsts);
            } else {
                $f->add('hsts_ok', [], $hsts);
                if (stripos($hsts, 'includeSubDomains') === false) {
                    $f->add('hsts_no_subdomains', [], $hsts);
                }
            }
        }
        // HSTS должен быть и на адресе, с которого идёт переадресация (например, без www)
        if ($t['orig'] !== $host && isset($hsts) && $hsts !== null) {
            $o = Http::get('https://' . $t['orig'] . '/', ['max_body' => 500, 'timeout' => 7]);
            if (!$o['error'] && $o['status'] > 0 && Http::header($o, 'strict-transport-security') === null) {
                $f->add('hsts_not_everywhere', ['host' => $t['orig']]);
            }
        }
        return ['status' => 'done'];
    }

    /** TLS-соединение с закреплённым IP. */
    public static function probe($host, $ip, $port, $method = null, $verify = false, $ciphers = null)
    {
        $isIp = (bool) filter_var($host, FILTER_VALIDATE_IP);
        $ssl = [
            'peer_name'         => $host,
            'SNI_enabled'       => !$isIp,
            'verify_peer'       => $verify,
            'verify_peer_name'  => false,
            'allow_self_signed' => !$verify,
            'capture_peer_cert' => true,
        ];
        if ($method !== null) {
            $ssl['crypto_method'] = $method;
            $ssl['ciphers'] = $ciphers !== null ? $ciphers : 'DEFAULT:@SECLEVEL=0';
        }
        $errno = 0;
        $errstr = '';
        $warn = '';
        set_error_handler(function ($no, $str) use (&$warn) {
            $warn = $str;
            return true;
        });
        $fp = stream_socket_client('ssl://' . $ip . ':' . (int) $port, $errno, $errstr, 7, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $ssl]));
        restore_error_handler();
        if (!$fp) {
            $msg = $errstr !== '' ? $errstr : $warn;
            $msg = preg_replace('/^stream_socket_client\(\):\s*/', '', (string) $msg);
            return ['ok' => false, 'error' => $msg !== '' ? $msg : 'connection failed'];
        }
        $params = stream_context_get_params($fp);
        $meta = stream_get_meta_data($fp);
        $out = [
            'ok'       => true,
            'protocol' => isset($meta['crypto']['protocol']) ? $meta['crypto']['protocol'] : '',
            'cipher'   => isset($meta['crypto']['cipher_name']) ? $meta['crypto']['cipher_name'] : '',
            'cert'     => [],
        ];
        if (isset($params['options']['ssl']['peer_certificate'])) {
            $c = $params['options']['ssl']['peer_certificate'];
            $out['cert'] = openssl_x509_parse($c) ?: [];
            $key = @openssl_pkey_get_public($c);
            $det = $key ? @openssl_pkey_get_details($key) : null;
            if ($det) {
                $out['key_bits'] = (int) $det['bits'];
                $out['key_type'] = $det['type'] === OPENSSL_KEYTYPE_RSA ? 'RSA' : 'other';
            }
        }
        fclose($fp);
        return $out;
    }

    private static function certNames(array $cert)
    {
        $names = [];
        if (isset($cert['extensions']['subjectAltName'])) {
            foreach (explode(',', $cert['extensions']['subjectAltName']) as $part) {
                $part = trim($part);
                if (stripos($part, 'DNS:') === 0) {
                    $names[] = strtolower(substr($part, 4));
                } elseif (stripos($part, 'IP Address:') === 0) {
                    $names[] = trim(substr($part, 11));
                }
            }
        }
        if (!$names && isset($cert['subject']['CN'])) {
            foreach ((array) $cert['subject']['CN'] as $cn) {
                $names[] = strtolower($cn);
            }
        }
        return $names;
    }

    private static function nameMatches($host, array $names)
    {
        $host = strtolower($host);
        foreach ($names as $n) {
            if ($n === $host) {
                return true;
            }
            if (strncmp($n, '*.', 2) === 0) {
                $suffix = substr($n, 1); // .example.com
                $pos = strpos($host, '.');
                if ($pos !== false && substr($host, $pos) === $suffix) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function caStoreAvailable()
    {
        if (!function_exists('openssl_get_cert_locations')) {
            return false;
        }
        $loc = openssl_get_cert_locations();
        $files = [ini_get('openssl.cafile'), isset($loc['default_cert_file']) ? $loc['default_cert_file'] : ''];
        foreach ($files as $file) {
            if ($file && @is_file($file) && @filesize($file) > 1000) {
                return true;
            }
        }
        $dirs = [ini_get('openssl.capath'), isset($loc['default_cert_dir']) ? $loc['default_cert_dir'] : ''];
        foreach ($dirs as $dir) {
            if ($dir && @is_dir($dir)) {
                $list = @scandir($dir);
                if ($list && count($list) > 10) {
                    return true;
                }
            }
        }
        return false;
    }
}
