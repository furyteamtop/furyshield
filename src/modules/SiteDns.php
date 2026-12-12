<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Http;
use FuryShield\Lang;
use FuryShield\Net;

/** DNS: защита почты от подделки (SPF, DMARC) и ограничение выпуска сертификатов (CAA). */
class SiteDns
{
    public static function run(array $t, Findings $f)
    {
        if (filter_var($t['host'], FILTER_VALIDATE_IP)) {
            return ['status' => 'skipped', 'note' => Lang::ui('note_dns_ip')];
        }
        if (!function_exists('dns_get_record')) {
            return ['status' => 'skipped', 'note' => Lang::ui('note_dns_off')];
        }
        $domain = preg_replace('/^www\./', '', $t['host']);
        $txt = self::txt($domain);
        if ($txt === null) {
            return ['status' => 'skipped', 'note' => Lang::ui('note_dns_off')];
        }
        $mx = @dns_get_record($domain, DNS_MX);
        $spf = self::pick($txt, '/^v=spf1(\s|$)/i');

        // поддомен без собственной почты: смотрим родительский домен
        $mailDomain = $domain;
        if (!$mx && !$spf && substr_count($domain, '.') >= 2) {
            $parent = substr($domain, strpos($domain, '.') + 1);
            $ptxt = self::txt($parent);
            $pmx = @dns_get_record($parent, DNS_MX);
            if ($ptxt !== null && ($pmx || self::pick($ptxt, '/^v=spf1(\s|$)/i'))) {
                $mailDomain = $parent;
                $txt = $ptxt;
                $mx = $pmx;
                $spf = self::pick($txt, '/^v=spf1(\s|$)/i');
            }
        }
        $p = ['domain' => $mailDomain];

        if (!$spf) {
            $f->add('spf_missing', $p, '', $mx ? 'medium' : 'low');
        } elseif (count($spf) > 1) {
            $f->add('spf_multiple', $p, implode("\n", $spf));
        } elseif (preg_match('/(^|\s)\+?all(\s|$)/i', $spf[0])) {
            $f->add('spf_plus_all', $p, $spf[0]);
        } elseif (preg_match('/\?all(\s|$)/i', $spf[0]) || !preg_match('/[~\-]all(\s|$)|redirect=/i', $spf[0])) {
            $f->add('spf_soft', $p, $spf[0]);
        } else {
            $f->add('spf_ok', $p, $spf[0]);
        }

        $dtxt = self::txt('_dmarc.' . $mailDomain);
        $dmarc = $dtxt === null ? [] : self::pick($dtxt, '/^v=DMARC1/i');
        if (!$dmarc) {
            $f->add('dmarc_missing', $p, '', $mx ? 'medium' : 'low');
        } elseif (preg_match('/;\s*p\s*=\s*none/i', $dmarc[0])) {
            $f->add('dmarc_none', $p, $dmarc[0]);
        } else {
            $f->add('dmarc_ok', $p, $dmarc[0]);
        }

        if ($mx) {
            $dkim = null;
            $selectors = ['default', 'google', 'selector1', 'selector2', 'mail', 'dkim', 'k1', 'k2', 'k3', 's1', 's2', 'mx', 'key1', 'smtp', 'mailru',
                'mandrill', 'sig1', 'mta', 'pdk1', 'pdk2', 'mailo', 'krs', 'email', 'sendgrid', 'smtpapi', 'pm', 'mailjet', 'us', 'dk', 'zoho', 'fm1', 'protonmail', 'cm', 'mlsend', 'sp', 'unisender', 'sendpulse'];
            // сервисы рассылок подписывают письма от имени поддомена: mg.example.com (Mailgun), em.example.com (SendGrid) и т.п.
            $subs = [];
            $spfText = strtolower(implode(' ', (array) $spf));
            if (strpos($spfText, 'mailgun') !== false) {
                $subs = ['mg', 'mail', 'email', 'mailer', 'mailgun'];
            }
            if (strpos($spfText, 'sendgrid') !== false) {
                $subs = array_merge($subs, ['em', 'email', 'send']);
            }
            $subs = array_slice(array_unique(array_merge($subs, ['mg', 'mail', 'email', 'send', 'em'])), 0, 7);
            $subSelectors = ['mta', 'pdk1', 'pdk2', 'k1', 's1', 's2', 'smtp', 'mailo', 'krs', 'email', 'default', 'mail', 'dkim', 'selector1', 'mx'];
            $names = [];
            foreach ($selectors as $sel) {
                $names[] = $sel . '._domainkey.' . $mailDomain;
            }
            foreach ($subs as $sub) {
                foreach ($subSelectors as $sel) {
                    $names[] = $sel . '._domainkey.' . $sub . '.' . $mailDomain;
                }
            }
            $deadline = microtime(true) + 20;
            foreach ($names as $name) {
                if (microtime(true) > $deadline) {
                    break;
                }
                $rec = self::txt($name);
                if ($rec && self::pick($rec, '/v=DKIM1|k=rsa|p=[A-Za-z0-9+\/]{20}/i')) {
                    $dkim = $name;
                    break;
                }
            }
            if ($dkim !== null) {
                $f->add('dkim_ok', $p, $dkim);
            } else {
                $f->add('dkim_not_found', $p);
            }
        }

        self::cdnBypass($t, $f, $mx, $spf);

        if (defined('DNS_CAA')) {
            $caa = @dns_get_record($domain, DNS_CAA);
            if ($caa === [] && $mailDomain !== $domain) {
                $caa = @dns_get_record($mailDomain, DNS_CAA);
            }
            if ($caa === []) {
                $f->add('caa_missing', ['domain' => $domain]);
            }
        }
        return ['status' => 'done'];
    }

    /**
     * Сайт за Cloudflare: можно ли обратиться к серверу напрямую, в обход защиты.
     * Адрес сервера ищем в DNS самого домена: соседние поддомены, почтовые записи, SPF.
     */
    private static function cdnBypass(array $t, Findings $f, $mx, $spf)
    {
        if (empty($t['ip']) || !Net::isCloudflare($t['ip']) || !function_exists('curl_init')) {
            return;
        }
        $host = $t['host'];
        $base = \FuryShield\Scanner::baseDomain($host);
        $cands = [];   // ip => откуда узнали
        $noteIp = function ($ip, $from) use (&$cands) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && Net::isPublicIp($ip) && !Net::isCloudflare($ip) && !isset($cands[$ip]) && count($cands) < 8) {
                $cands[$ip] = $from;
            }
        };
        foreach ((array) $spf as $rec) {
            if (preg_match_all('~\bip4:(\d+\.\d+\.\d+\.\d+)(?:/32)?(?=\s|$)~i', $rec, $m)) {
                foreach ($m[1] as $ip) {
                    $noteIp($ip, 'SPF');
                }
            }
        }
        foreach ((array) $mx as $rec) {
            $target = isset($rec['target']) ? strtolower($rec['target']) : '';
            if ($target !== '' && substr($target, -strlen($base)) === $base) {
                foreach ((array) @gethostbynamel($target) as $ip) {
                    $noteIp($ip, 'MX ' . $target);
                }
            }
        }
        $deadline = microtime(true) + 12;
        foreach (['mail', 'direct', 'origin', 'server', 'ftp', 'cpanel', 'webmail', 'smtp', 'mx', 'api', 'dev', 'staging', 'test', 'old', 'admin', 'dashboard', 'panel', 'app', 'ru', 'en', 'blog', 'shop', 'vps', 'host', 'ns1'] as $sub) {
            if (microtime(true) > $deadline) {
                break;
            }
            $name = $sub . '.' . $base;
            if ($name === $host) {
                continue;
            }
            foreach ((array) @gethostbynamel($name) as $ip) {
                $noteIp($ip, $name);
            }
        }
        if (!$cands) {
            $f->add('cdn_origin_hidden');
            return;
        }
        $title = function ($body) {
            return preg_match('~<title[^>]*>\s*(.*?)\s*</title>~is', (string) $body, $m) ? trim(preg_replace('~\s+~', ' ', $m[1])) : '';
        };
        $ref = Http::fetch($t['url'] . '/', ['timeout' => 8, 'max_body' => 60000]);
        $refTitle = $ref['error'] ? '' : $title($ref['body']);
        $reqs = [];
        foreach ($cands as $ip => $from) {
            $reqs[$ip] = ['https://' . $host . '/', ['timeout' => 6, 'max_body' => 60000, 'pin_ip' => $ip]];
        }
        $hits = [];
        foreach (Http::multi($reqs, 4) as $ip => $r) {
            if ($r['error'] || $r['status'] < 200 || $r['status'] >= 400) {
                continue;
            }
            $tt = $title($r['body']);
            if (($refTitle !== '' && $tt === $refTitle) || ($refTitle === '' && $ref['status'] === $r['status'] && strlen($r['body']) > 500)) {
                $hits[] = $ip . '  (' . $cands[$ip] . ')';
            }
        }
        if ($hits) {
            $f->add('cdn_bypass', ['host' => $host], implode("\n", $hits));
        } else {
            $f->add('cdn_origin_hidden');
        }
    }

    private static function txt($name)
    {
        $recs = @dns_get_record($name, DNS_TXT);
        if ($recs === false) {
            return null;
        }
        $out = [];
        foreach ($recs as $r) {
            if (isset($r['txt'])) {
                $out[] = $r['txt'];
            } elseif (isset($r['entries'])) {
                $out[] = implode('', $r['entries']);
            }
        }
        return $out;
    }

    private static function pick(array $txt, $re)
    {
        return array_values(array_filter($txt, function ($s) use ($re) {
            return (bool) preg_match($re, trim($s));
        }));
    }
}
