<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Net;
use FuryShield\Util;

/** Локальный аудит: система. Проверяется только то, что доступно без прав администратора. */
class LocalSystem
{
    public static function run(array $t, Findings $f)
    {
        $unix = DIRECTORY_SEPARATOR === '/';

        if (function_exists('posix_geteuid') && posix_geteuid() === 0 && PHP_SAPI !== 'cli') {
            $f->add('sys_root');
        }

        // ── SSH ──
        if ($unix) {
            $files = array_merge(['/etc/ssh/sshd_config'], (array) @glob('/etc/ssh/sshd_config.d/*.conf'));
            $conf = '';
            foreach ($files as $file) {
                if (@is_readable($file)) {
                    $conf .= "\n" . @file_get_contents($file);
                }
            }
            if ($conf !== '') {
                if (preg_match('/^\s*PermitRootLogin\s+yes\b/mi', $conf)) {
                    $f->add('ssh_root_login');
                }
                if (preg_match('/^\s*PasswordAuthentication\s+yes\b/mi', $conf)) {
                    $f->add('ssh_password_auth');
                }
            }
            if (@file_exists('/var/run/reboot-required')) {
                $f->add('sys_reboot_required');
            }
        }

        // ── источники пакетов без проверки подписи ──
        if ($unix) {
            $bad = [];
            $lists = array_merge(['/etc/apt/sources.list'], (array) @glob('/etc/apt/sources.list.d/*.list'), (array) @glob('/etc/apt/sources.list.d/*.sources'));
            foreach ($lists as $file) {
                if (!@is_readable($file)) {
                    continue;
                }
                foreach ((array) @file($file, FILE_IGNORE_NEW_LINES) as $line) {
                    $line = trim($line);
                    if ($line === '' || $line[0] === '#') {
                        continue;
                    }
                    if (preg_match('/\[[^\]]*trusted\s*=\s*yes/i', $line) || preg_match('/^(Trusted|Allow-Insecure)\s*:\s*yes/i', $line)) {
                        $bad[] = $file . ': ' . $line;
                    }
                }
            }
            if ($bad) {
                $f->add('apt_trusted', [], implode("\n", array_slice($bad, 0, 10)));
            }
        }

        // ── задания root, которые работают с файлами, доступными веб-серверу ──
        $isRoot = function_exists('posix_geteuid') && posix_geteuid() === 0;
        if ($unix && !$isRoot) {
            $hits = [];
            $crons = array_merge(['/etc/crontab'], (array) @glob('/etc/cron.d/*'));
            foreach ($crons as $file) {
                if (!@is_file($file) || !@is_readable($file)) {
                    continue;
                }
                foreach ((array) @file($file, FILE_IGNORE_NEW_LINES) as $line) {
                    if (!preg_match('/^\s*(?:@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+root\s+(.+)$/', $line, $m)) {
                        continue;
                    }
                    if (!preg_match_all('~(?<![\w.\-])/(?:[\w.\-]+/)*[\w.\-]+~', $m[1], $pm)) {
                        continue;
                    }
                    foreach (array_unique($pm[0]) as $path) {
                        if (preg_match('~^/(dev|proc|sys|tmp|var/tmp|run)(/|$)~', $path)) {
                            continue;
                        }
                        $target = @file_exists($path) ? $path : dirname($path);
                        if ($target !== '/' && @file_exists($target) && @is_writable($target)) {
                            $hits[] = basename($file) . ': ' . $path;
                        }
                    }
                }
            }
            if ($hits) {
                $f->add('cron_root_writable', [], implode("\n", array_slice(array_unique($hits), 0, 15)));
            }
        }

        // ── базы данных на внешнем интерфейсе ──
        $ip = !empty($_SERVER['SERVER_ADDR']) ? $_SERVER['SERVER_ADDR'] : @gethostbyname(php_uname('n'));
        if ($ip && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && strncmp($ip, '127.', 4) !== 0 && function_exists('stream_select')) {
            $names = [3306 => 'MySQL / MariaDB', 5432 => 'PostgreSQL', 6379 => 'Redis', 27017 => 'MongoDB', 11211 => 'Memcached', 9200 => 'Elasticsearch'];
            $open = Net::openPorts($ip, array_keys($names), 1.5);
            if ($open) {
                $list = [];
                foreach ($open as $p) {
                    $list[] = $names[$p] . ' — ' . $ip . ':' . $p;
                }
                $f->add('sys_db_external', [], implode("\n", $list));
            }
        }

        // ── место на диске ──
        $total = @disk_total_space(FS_ROOT);
        $free = @disk_free_space(FS_ROOT);
        if ($total && $free !== false && $free / $total < 0.08) {
            $f->add('sys_disk_low', ['percent' => (int) round($free / $total * 100)]);
        }

        if (PHP_SAPI !== 'cli' && !Util::isHttps()) {
            $f->add('tool_no_https');
        }

        if (!$f->hasIssues()) {
            $f->add('sys_ok');
        }
        $info = php_uname('s') . ' ' . php_uname('r');
        if (!empty($_SERVER['SERVER_SOFTWARE'])) {
            $info .= "\n" . $_SERVER['SERVER_SOFTWARE'];
        }
        $info .= "\nPHP " . PHP_VERSION . ' (' . PHP_SAPI . ')';
        if (defined('OPENSSL_VERSION_TEXT')) {
            $info .= "\n" . OPENSSL_VERSION_TEXT;
        }
        $f->add('sys_info', [], $info);
        return ['status' => 'done'];
    }
}
