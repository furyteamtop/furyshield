<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;
use FuryShield\Sys;
use FuryShield\Util;

/**
 * Локальный аудит: операционная система, обновления, учётные записи, права.
 * Проверяется только то, что доступно без прав администратора. Команды не запускаются.
 */
class LocalSystem
{
    // дистрибутив => [версия => дата окончания поддержки]
    private static $osEol = [
        'ubuntu' => ['14.04' => '2019-04-30', '16.04' => '2021-04-30', '18.04' => '2023-05-31', '20.04' => '2025-05-31', '22.04' => '2027-06-30', '24.04' => '2029-06-30'],
        'debian' => ['8' => '2020-06-30', '9' => '2022-06-30', '10' => '2024-06-30', '11' => '2026-08-31', '12' => '2028-06-30', '13' => '2030-06-30'],
        'centos' => ['6' => '2020-11-30', '7' => '2024-06-30', '8' => '2021-12-31'],
        'almalinux' => ['8' => '2029-05-31', '9' => '2032-05-31'],
        'rocky' => ['8' => '2029-05-31', '9' => '2032-05-31'],
    ];

    public static function run(array $t, Findings $f)
    {
        $unix = DIRECTORY_SEPARATOR === '/';
        $isRoot = function_exists('posix_geteuid') && posix_geteuid() === 0;

        if ($isRoot && PHP_SAPI !== 'cli') {
            $f->add('sys_root');
        }
        if ($unix) {
            self::os($f);
            self::updates($f);
            self::apt($f);
            if (!$isRoot) {
                self::cron($f);
                self::sensitiveFiles($f);
                self::processes($f);
            }
            self::privileges($f);
            self::accounts($f);
            self::suid($f);
            self::sysctl($f);
            self::tmpScripts($f);
            self::misc($f);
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
        if (PHP_SAPI !== 'cli' && Util::behindUntrustedProxy()) {
            $f->add('tool_proxy_untrusted', [], 'REMOTE_ADDR: ' . (isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : ''));
        }
        if (!Util::secretPersistent()) {
            $f->add('tool_storage');
        }
        if (!$f->hasIssues()) {
            $f->add('sys_ok');
        }

        $info = php_uname('s') . ' ' . php_uname('r');
        $rel = self::osRelease();
        if (isset($rel['PRETTY_NAME'])) {
            $info = $rel['PRETTY_NAME'] . "\n" . $info;
        }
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

    private static function osRelease()
    {
        $out = [];
        foreach ((array) @file('/etc/os-release', FILE_IGNORE_NEW_LINES) as $line) {
            if (preg_match('/^([A-Z_]+)=(.*)$/', (string) $line, $m)) {
                $out[$m[1]] = trim($m[2], "\"'");
            }
        }
        return $out;
    }

    private static function os(Findings $f)
    {
        $rel = self::osRelease();
        $id = isset($rel['ID']) ? strtolower($rel['ID']) : '';
        $ver = isset($rel['VERSION_ID']) ? $rel['VERSION_ID'] : '';
        if (!isset(self::$osEol[$id]) || $ver === '') {
            return;
        }
        $key = $id === 'ubuntu' ? $ver : explode('.', $ver)[0];
        if (isset(self::$osEol[$id][$key])) {
            $end = strtotime(self::$osEol[$id][$key]);
            $p = ['name' => isset($rel['PRETTY_NAME']) ? $rel['PRETTY_NAME'] : $id . ' ' . $ver, 'date' => date('d.m.Y', $end)];
            if ($end < time()) {
                $f->add('os_eol', $p);
            } elseif ($end < time() + 180 * 86400) {
                $f->add('os_eol_soon', $p);
            }
        }
    }

    private static function updates(Findings $f)
    {
        // Debian/Ubuntu: число ожидающих обновлений пишет update-notifier
        $txt = (string) @file_get_contents('/var/lib/update-notifier/updates-available');
        if (preg_match('/(\d+)\s+(?:of these updates (?:is a|are)|updates? (?:is a|are)) (?:standard )?security update/i', $txt, $m) && (int) $m[1] > 0) {
            $f->add('updates_security', ['count' => (int) $m[1]]);
        }
        if (@file_exists('/var/run/reboot-required')) {
            $pk = trim((string) @file_get_contents('/var/run/reboot-required.pkgs'));
            $f->add('sys_reboot_required', [], $pk);
        }
        // автоматические обновления безопасности
        if (@is_dir('/etc/apt/apt.conf.d')) {
            $auto = false;
            foreach ((array) @glob('/etc/apt/apt.conf.d/*') as $file) {
                $c = (string) @file_get_contents($file);
                if (preg_match('/^\s*APT::Periodic::Unattended-Upgrade\s+"1"/m', $c)) {
                    $auto = true;
                }
            }
            if (!$auto) {
                $f->add('no_auto_updates');
            }
        }
        // давно не перезагружался: обновления ядра не применены
        $up = (float) @file_get_contents('/proc/uptime');
        if ($up > 200 * 86400) {
            $f->add('uptime_long', ['days' => (int) floor($up / 86400)]);
        }
    }

    private static function apt(Findings $f)
    {
        $bad = [];
        $lists = array_merge(['/etc/apt/sources.list'], (array) @glob('/etc/apt/sources.list.d/*.list'), (array) @glob('/etc/apt/sources.list.d/*.sources'));
        foreach ($lists as $file) {
            if (!@is_readable($file)) {
                continue;
            }
            foreach ((array) @file($file, FILE_IGNORE_NEW_LINES) as $line) {
                $line = trim((string) $line);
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

    /** Задания root, которые работают с файлами, доступными текущему пользователю. */
    private static function cron(Findings $f)
    {
        $hits = [];
        $crons = array_merge(['/etc/crontab'], (array) @glob('/etc/cron.d/*'));
        foreach ($crons as $file) {
            if (!@is_file($file) || !@is_readable($file)) {
                continue;
            }
            if (@is_writable($file)) {
                $hits[] = basename($file) . ': ' . $file;
            }
            foreach ((array) @file($file, FILE_IGNORE_NEW_LINES) as $line) {
                if (!preg_match('/^\s*(?:@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+root\s+(.+)$/', (string) $line, $m)) {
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
        foreach (['/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly'] as $dir) {
            foreach ((array) @glob($dir . '/*') as $script) {
                if (@is_writable($script)) {
                    $hits[] = $script;
                }
            }
        }
        if ($hits) {
            $f->add('cron_root_writable', [], implode("\n", array_slice(array_unique($hits), 0, 15)));
        }
    }

    /** Системные файлы, которые обычный пользователь не должен читать или менять. */
    private static function sensitiveFiles(Findings $f)
    {
        $bad = [];
        foreach (['/etc/passwd', '/etc/shadow', '/etc/sudoers', '/etc/group', '/etc/crontab', '/etc/ssh/sshd_config', '/etc/hosts'] as $file) {
            if (@is_writable($file)) {
                $bad[] = $file . ' — writable';
            }
        }
        foreach (['/etc/shadow', '/etc/sudoers', '/root/.ssh/id_rsa', '/root/.ssh/id_ed25519', '/root/.bash_history', '/root/.my.cnf', '/etc/mysql/debian.cnf'] as $file) {
            if (@is_readable($file) && @filesize($file) > 0) {
                $bad[] = $file . ' — readable';
            }
        }
        if ($bad) {
            $f->add('sys_sensitive_access', [], implode("\n", $bad));
        }
    }

    /** Лишние права у пользователя, от имени которого работает сайт. */
    private static function privileges(Findings $f)
    {
        // проверяем пользователя, от имени которого работает сайт (а не того, кто запустил проверку из консоли)
        $web = Sys::webUser();
        if (!$web || $web['uid'] === 0) {
            return;
        }
        $lines = [];
        foreach (['/var/run/docker.sock', '/run/docker.sock'] as $sock) {
            if (@file_exists($sock) && Sys::canWrite($sock, $web)) {
                $lines[] = 'docker.sock — writable';
                break;
            }
        }
        foreach (Sys::groups() as $name => $g) {
            if (in_array($g['gid'], $web['gids'], true) && in_array($name, ['docker', 'sudo', 'wheel', 'admin', 'adm', 'lxd', 'disk', 'shadow', 'root'], true)) {
                $lines[] = 'group: ' . $name;
            }
        }
        if ($lines) {
            $f->add('web_user_privileged', [], $web['name'] . "\n" . implode("\n", array_unique($lines)));
        }
        foreach (['/var/log/nginx', '/var/log/apache2', '/var/log/httpd'] as $dir) {
            if (@is_dir($dir) && Sys::canWrite($dir, $web)) {
                $f->add('logs_writable', [], $dir);
                break;
            }
        }
    }

    /** Пароли и токены в командных строках процессов, видимых другим пользователям. */
    private static function processes(Findings $f)
    {
        $me = function_exists('posix_geteuid') ? posix_geteuid() : -1;
        $foreign = 0;
        $secrets = [];
        $n = 0;
        foreach ((array) @scandir('/proc') as $pid) {
            if (!ctype_digit((string) $pid) || ++$n > 3000) {
                continue;
            }
            $owner = @fileowner('/proc/' . $pid);
            if ($owner === false || $owner === $me) {
                continue;
            }
            $cmd = @file_get_contents('/proc/' . $pid . '/cmdline');
            if ($cmd === false || $cmd === '') {
                continue;
            }
            $foreign++;
            $cmd = str_replace("\0", ' ', $cmd);
            $isDb = (bool) preg_match('~^\S*(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|mysqlcheck)\b~', trim($cmd));
            if (preg_match('~((?<=\s)--password[= ]\S+|(?:token|secret|api[_-]?key|passwd|password)[=:]\S{6,}|bot\d{8,10}:AA\S{20,})~i', $cmd, $m)
                || ($isDb && preg_match('~(?<=\s)(-p[^\s\-]\S{3,})~', $cmd, $m))) {
                $prog = basename(explode(' ', trim($cmd))[0]);
                $key = preg_split('~[=: ]~', $m[1], 2)[0];
                $secrets[] = $prog . ': ' . (strlen($key) < strlen($m[1]) ? substr($key, 0, 20) . '=***' : substr($m[1], 0, 2) . '***');
            }
        }
        if ($secrets) {
            $f->add('proc_secrets', [], implode("\n", array_slice(array_unique($secrets), 0, 10)));
        } elseif ($foreign > 5) {
            $f->add('proc_visible', ['count' => $foreign]);
        }
    }

    private static function accounts(Findings $f)
    {
        $uid0 = [];
        $login = [];
        foreach ((array) @file('/etc/passwd', FILE_IGNORE_NEW_LINES) as $line) {
            $p = explode(':', (string) $line);
            if (count($p) < 7) {
                continue;
            }
            if ($p[2] === '0' && $p[0] !== 'root') {
                $uid0[] = $p[0];
            }
            if (!preg_match('~(nologin|false|sync|shutdown|halt)$~', $p[6]) && ((int) $p[2] >= 1000 || $p[2] === '0') && $p[0] !== 'nobody') {
                $login[] = $p[0];
            }
        }
        if ($uid0) {
            $f->add('uid0_extra', [], implode(', ', $uid0));
        }
        if (count($login) > 1) {
            $f->add('login_users', ['count' => count($login)], implode(', ', array_slice($login, 0, 30)));
        }

        // ── кто может получить права администратора через sudo ──
        $admins = [];
        foreach (Sys::groups() as $gname => $g) {
            if (in_array($gname, ['sudo', 'wheel', 'admin'], true)) {
                foreach ($g['members'] as $m) {
                    $admins[$m] = $gname;
                }
            }
        }
        $nopasswd = [];
        foreach (array_merge(['/etc/sudoers'], (array) @glob('/etc/sudoers.d/*')) as $file) {
            foreach ((array) @file($file, FILE_IGNORE_NEW_LINES) as $line) {
                $line = trim((string) $line);
                if ($line === '' || $line[0] === '#' || stripos($line, 'Defaults') === 0) {
                    continue;
                }
                if (preg_match('~^(%?[\w.\-]+)\s+\S+\s*=.*NOPASSWD~', $line, $m)) {
                    $nopasswd[] = $m[1] . '  (' . $file . ')';
                } elseif (preg_match('~^([\w.\-]+)\s+ALL\s*=\s*\(?\s*ALL~', $line, $m) && $m[1] !== 'root') {
                    $admins[$m[1]] = basename($file);
                }
            }
        }
        if ($nopasswd) {
            $f->add('sudo_nopasswd', [], implode("\n", array_slice(array_unique($nopasswd), 0, 15)));
        }
        // служебные учётные записи (сайт, API, выкладка, боты) в sudo — лишний путь к правам root
        $web = Sys::webUser();
        $service = [];
        $people = [];
        foreach ($admins as $name => $via) {
            $home = '';
            foreach (Sys::users() as $u) {
                if ($u['name'] === $name) {
                    $home = $u['home'];
                }
            }
            $looksService = ($web && $web['name'] === $name)
                || preg_match('~(api|app|www|web|deploy|git|ftp|svc|service|bot|node|runner|jenkins|gitlab|ci|backup|test|tmp|temp|docker|nginx|apache|php|mysql|postgres|redis)~i', $name)
                || ($home !== '' && strpos($home, '/home/') !== 0 && $home !== '/root');
            if ($looksService) {
                $service[] = $name . ' (' . $via . ')';
            } else {
                $people[] = $name . ' (' . $via . ')';
            }
        }
        if ($service) {
            $f->add('sudo_service_user', [], implode("\n", $service));
        }
        if ($people) {
            $f->add('sudo_users', ['count' => count($people)], implode("\n", array_slice($people, 0, 20)));
        }
    }

    /** Программы с правами root (SUID) вне стандартного набора. */
    private static function suid(Findings $f)
    {
        $standard = ['su', 'sudo', 'sudoedit', 'passwd', 'chsh', 'chfn', 'newgrp', 'gpasswd', 'mount', 'umount', 'fusermount', 'fusermount3',
            'pkexec', 'ping', 'ping6', 'at', 'crontab', 'ssh-keysign', 'unix_chkpwd', 'expiry', 'chage', 'newuidmap', 'newgidmap', 'mount.nfs',
            'mount.cifs', 'traceroute6.iputils', 'pppd', 'bwrap', 'polkit-agent-helper-1', 'dbus-daemon-launch-helper', 'snap-confine',
            'staprun', 'userhelper', 'usernetctl', 'pam_timestamp_check', 'Xorg.wrap', 'sudo-rs', 'su-rs', 'doas', 'exim4', 'postdrop', 'postqueue', 'suexec', 'ksu'];
        $danger = ['bash', 'sh', 'dash', 'zsh', 'find', 'vim', 'vi', 'nano', 'less', 'more', 'awk', 'gawk', 'sed', 'env', 'cp', 'mv', 'tar', 'zip',
            'python', 'python3', 'perl', 'ruby', 'php', 'node', 'nmap', 'tcpdump', 'gdb', 'strace', 'docker', 'wget', 'curl', 'nc', 'socat', 'dd', 'tee', 'chmod', 'chown', 'cat', 'head', 'tail', 'xxd', 'base64', 'make', 'git', 'ftp', 'rsync', 'systemctl', 'apt', 'apt-get', 'dpkg'];
        $unusual = [];
        $bad = [];
        $seen = [];
        foreach (['/usr/bin', '/usr/sbin', '/bin', '/sbin', '/usr/local/bin', '/usr/local/sbin'] as $dir) {
            $real = @realpath($dir);
            if (!$real || isset($seen[$real])) {
                continue;
            }
            $seen[$real] = 1;
            foreach ((array) @scandir($real) as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                $st = @lstat($real . '/' . $name);
                if (!$st || ($st['mode'] & 0170000) !== 0100000 || !($st['mode'] & 04000) || $st['uid'] !== 0) {
                    continue;
                }
                $base = preg_replace('~[\d.]+$~', '', $name);
                if (in_array($name, $danger, true) || in_array($base, $danger, true)) {
                    $bad[] = $real . '/' . $name;
                } elseif (!in_array($name, $standard, true)) {
                    $unusual[] = $real . '/' . $name;
                }
            }
        }
        if ($bad) {
            $f->add('suid_dangerous', [], implode("\n", $bad));
        }
        if ($unusual) {
            $f->add('suid_unusual', [], implode("\n", array_slice($unusual, 0, 20)));
        }
    }

    private static function sysctl(Findings $f)
    {
        // параметр => [безопасное значение (минимум), серьёзный ли недочёт]
        $want = [
            'kernel/randomize_va_space' => [2, true],
            'fs/protected_symlinks'     => [1, true],
            'fs/protected_hardlinks'    => [1, true],
            'net/ipv4/tcp_syncookies'   => [1, false],
            'kernel/dmesg_restrict'     => [1, false],
            'kernel/kptr_restrict'      => [1, false],
            'kernel/yama/ptrace_scope'  => [1, false],
        ];
        $weak = [];
        $serious = false;
        foreach ($want as $key => $w) {
            $v = @file_get_contents('/proc/sys/' . $key);
            if ($v === false) {
                continue;
            }
            if ((int) trim($v) < $w[0]) {
                $weak[] = str_replace('/', '.', $key) . ' = ' . trim($v) . '  (' . $w[0] . ')';
                $serious = $serious || $w[1];
            }
        }
        $v = @file_get_contents('/proc/sys/fs/suid_dumpable');
        if ($v !== false && (int) trim($v) === 1) {
            $weak[] = 'fs.suid_dumpable = 1  (0)';
        }
        $v = @file_get_contents('/proc/sys/net/ipv4/conf/all/accept_redirects');
        if ($v !== false && (int) trim($v) === 1) {
            $weak[] = 'net.ipv4.conf.all.accept_redirects = 1  (0)';
        }
        if ($weak) {
            $f->add('sysctl_weak', [], implode("\n", $weak), $serious ? 'medium' : 'low');
        }
    }

    /** PHP-скрипты во временных папках: частый след отладки или взлома. */
    private static function tmpScripts(Findings $f)
    {
        $found = [];
        foreach (['/tmp', '/var/tmp', '/dev/shm'] as $dir) {
            foreach ((array) @scandir($dir) as $name) {
                if (preg_match('~\.(php\d?|phtml|phar)$~i', (string) $name)) {
                    $found[] = $dir . '/' . $name;
                }
            }
        }
        if ($found) {
            $f->add('tmp_php_files', ['count' => count($found)], implode("\n", array_slice($found, 0, 20)));
        }
    }

    private static function misc(Findings $f)
    {
        // системы принудительного контроля доступа
        $aa = trim((string) @file_get_contents('/sys/module/apparmor/parameters/enabled'));
        $se = @file_get_contents('/sys/fs/selinux/enforce');
        if ($aa !== 'Y' && ($se === false || trim($se) !== '1') && @is_dir('/sys/module')) {
            $f->add('no_mac');
        }
        // подкачка: при её отсутствии всплеск нагрузки сразу роняет службы
        $mem = (string) @file_get_contents('/proc/meminfo');
        if (preg_match('/^SwapTotal:\s+(\d+)/m', $mem, $m) && (int) $m[1] === 0 && preg_match('/^MemTotal:\s+(\d+)/m', $mem, $mt) && (int) $mt[1] < 8 * 1024 * 1024) {
            $f->add('no_swap');
        }
    }
}
