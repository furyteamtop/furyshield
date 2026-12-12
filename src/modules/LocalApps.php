<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;
use FuryShield\VulnDb;

/** Локальный аудит: CMS и плагины на диске — точные версии и сверка с базой известных уязвимостей. */
class LocalApps
{
    public static function run(array $t, Findings $f)
    {
        $root = isset($t['root']) ? rtrim($t['root'], '/\\') : '';
        if ($root === '' || !@is_dir($root)) {
            return ['status' => 'skipped', 'note' => Lang::fmt(Lang::ui('note_files_noaccess'), ['path' => $root])];
        }
        $dirs = [$root];
        foreach ((array) @scandir($root) as $name) {
            if ($name !== '.' && $name !== '..' && $name[0] !== '.' && @is_dir($root . '/' . $name) && !@is_link($root . '/' . $name) && count($dirs) < 60) {
                $dirs[] = $root . '/' . $name;
            }
        }
        $found = 0;
        $date = VulnDb::date();
        foreach ($dirs as $dir) {
            $rel = $dir === $root ? '/' : substr($dir, strlen($root)) . '/';

            // ── WordPress ──
            $vf = $dir . '/wp-includes/version.php';
            if (@is_file($vf) && preg_match('/\$wp_version\s*=\s*[\'"]([\d.]+)/', (string) @file_get_contents($vf), $m)) {
                $found++;
                $ver = substr_count($m[1], '.') === 1 ? $m[1] . '.0' : $m[1];
                if ($v = VulnDb::wordpress($ver)) {
                    $f->add('vuln_cms', ['name' => 'WordPress', 'version' => $m[1], 'fixed' => $v['fixed'], 'cve' => $v['cve'], 'date' => $date], $rel, 'critical');
                } else {
                    $f->add('app_detected', ['name' => 'WordPress', 'version' => $m[1]], $rel);
                }
                self::wpPlugins($dir, $rel, $f);
                $cfg = (string) @file_get_contents($dir . '/wp-config.php');
                if ($cfg !== '' && !preg_match('~define\s*\(\s*[\'"]DISALLOW_FILE_(EDIT|MODS)[\'"]\s*,\s*true~i', $cfg)) {
                    $f->add('wp_file_edit', [], $rel . 'wp-config.php');
                }
            }

            // ── Joomla ──
            $jx = $dir . '/administrator/manifests/files/joomla.xml';
            if (@is_file($jx) && preg_match('~<version>([\d.]+)~', (string) @file_get_contents($jx), $m)) {
                $found++;
                if ($v = VulnDb::joomla($m[1])) {
                    $f->add('vuln_cms', ['name' => 'Joomla', 'version' => $m[1], 'fixed' => $v['fixed'], 'cve' => $v['cve'], 'date' => $date], $rel);
                } else {
                    $f->add('app_detected', ['name' => 'Joomla', 'version' => $m[1]], $rel);
                }
            }

            // ── Drupal ──
            $dp = $dir . '/core/lib/Drupal.php';
            if (@is_file($dp) && preg_match('/const\s+VERSION\s*=\s*[\'"]([\d.]+)/', (string) @file_get_contents($dp), $m)) {
                $found++;
                if ($v = VulnDb::drupal($m[1])) {
                    $f->add('vuln_cms', ['name' => 'Drupal', 'version' => $m[1], 'fixed' => $v['fixed'], 'cve' => $v['cve'], 'date' => $date], $rel, 'critical');
                } else {
                    $f->add('app_detected', ['name' => 'Drupal', 'version' => $m[1]], $rel);
                }
            }

            // ── 1С-Битрикс ──
            $bx = $dir . '/bitrix/modules/main/classes/general/version.php';
            if (@is_file($bx) && preg_match('/SM_VERSION[\'"]\s*,\s*[\'"]([\d.]+)/', (string) @file_get_contents($bx), $m)) {
                $found++;
                $f->add('app_detected', ['name' => '1C-Bitrix', 'version' => $m[1]], $rel);
                $f->add('advisory_bitrix', ['date' => $date]);
            }
        }
        if (!$found) {
            $f->add('apps_none');
        }

        // база уязвимостей устаревает: напоминаем обновить FuryShield
        $age = (time() - strtotime(VulnDb::get('updated'))) / 86400;
        if ($age > 60) {
            $f->add('vulndb_old', ['date' => $date, 'days' => (int) $age]);
        }
        return ['status' => 'done', 'note' => Lang::fmt(Lang::ui('note_vulndb'), ['date' => $date])];
    }

    private static function wpPlugins($dir, $rel, Findings $f)
    {
        $base = $dir . '/wp-content/plugins';
        $mal = VulnDb::get('wp_malicious');
        $slugs = array_merge(array_keys(VulnDb::get('wp_plugins')), array_keys($mal));
        foreach ($slugs as $slug) {
            if (!@is_dir($base . '/' . $slug)) {
                continue;
            }
            $ver = null;
            foreach ((array) @glob($base . '/' . $slug . '/*.php') as $file) {
                $head = (string) @file_get_contents($file, false, null, 0, 8192);
                if (stripos($head, 'Plugin Name:') !== false && preg_match('/^[ \t\/*#@]*Version:\s*([0-9][0-9.]*)/mi', $head, $m)) {
                    $ver = $m[1];
                    break;
                }
            }
            if ($ver === null) {
                continue;
            }
            $where = $rel . 'wp-content/plugins/' . $slug . '/';
            if (isset($mal[$slug]) && $mal[$slug][1] === $ver) {
                $f->add('wp_plugin_malicious', ['name' => $mal[$slug][0], 'version' => $ver], $where);
            } elseif ($v = VulnDb::wpPlugin($slug, $ver)) {
                $f->add('vuln_wp_plugin', ['name' => $v['name'], 'version' => $ver, 'fixed' => $v['fixed'], 'cve' => $v['cve'], 'date' => VulnDb::date()], $where, $v['exploited'] ? 'critical' : 'high');
            }
        }
    }
}
