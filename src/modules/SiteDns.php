<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;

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
            foreach (['default', 'google', 'selector1', 'selector2', 'mail', 'dkim', 'k1', 's1', 's2', 'mx', 'key1', 'smtp', 'mailru', 'mandrill', 'sig1'] as $sel) {
                $rec = self::txt($sel . '._domainkey.' . $mailDomain);
                if ($rec && self::pick($rec, '/v=DKIM1|k=rsa|p=[A-Za-z0-9+\/]{20}/i')) {
                    $dkim = $sel;
                    break;
                }
            }
            if ($dkim !== null) {
                $f->add('dkim_ok', $p, $dkim . '._domainkey.' . $mailDomain);
            } else {
                $f->add('dkim_not_found', $p);
            }
        }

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
