<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;

/** Локальный аудит: сетевые службы, SSH, файрвол, базы данных. Команды не запускаются. */
class LocalNetwork
{
    // порт => [название, чувствительный ли сервис (не должен слушать внешний адрес)]
    private static $known = [
        21 => ['FTP', false], 22 => ['SSH', false], 23 => ['Telnet', true], 25 => ['SMTP', false], 53 => ['DNS', false],
        80 => ['HTTP', false], 111 => ['rpcbind', true], 443 => ['HTTPS', false], 445 => ['SMB', true], 873 => ['rsync', true],
        1080 => ['SOCKS', true], 1433 => ['MS SQL', true], 2049 => ['NFS', true], 2375 => ['Docker API', true], 2379 => ['etcd', true],
        3306 => ['MySQL / MariaDB', true], 3389 => ['RDP', true], 5432 => ['PostgreSQL', true], 5672 => ['RabbitMQ', true],
        5900 => ['VNC', true], 6379 => ['Redis', true], 8086 => ['InfluxDB', true], 9000 => ['PHP-FPM', true], 9090 => ['Prometheus', true],
        9100 => ['Node Exporter', true], 9200 => ['Elasticsearch', true], 10050 => ['Zabbix agent', true], 11211 => ['Memcached', true],
        15672 => ['RabbitMQ (панель)', true], 27017 => ['MongoDB', true],
    ];

    public static function run(array $t, Findings $f)
    {
        if (DIRECTORY_SEPARATOR !== '/') {
            return ['status' => 'skipped', 'note' => Lang::ui('note_unix_only')];
        }
        $listen = self::listening();
        $sshListening = false;
        if ($listen !== null) {
            $exposed = [];
            $all = [];
            foreach ($listen as $port => $public) {
                $name = isset(self::$known[$port]) ? self::$known[$port][0] : '';
                if ($port === 22) {
                    $sshListening = true;
                }
                if ($public) {
                    $all[] = $port . ($name !== '' ? ' (' . $name . ')' : '');
                    if (isset(self::$known[$port]) && self::$known[$port][1]) {
                        $exposed[] = $name . ' — ' . $port;
                    }
                }
            }
            if ($exposed) {
                $f->add('sys_db_external', [], implode("\n", $exposed));
            }
            if ($all) {
                $f->add('listen_ports', ['count' => count($all)], implode(', ', $all));
            }
        }

        self::ssh($f);
        self::firewall($f, $sshListening);
        self::databases($f);

        if (!$f->hasIssues()) {
            $f->add('net_ok');
        }
        return ['status' => 'done', 'note' => $listen === null ? Lang::ui('note_proc_net') : ''];
    }

    /** Слушающие TCP-порты из /proc/net: порт => слушает ли не только локальный адрес. */
    private static function listening()
    {
        $out = [];
        $readable = false;
        foreach (['/proc/net/tcp' => 8, '/proc/net/tcp6' => 32] as $file => $addrLen) {
            $lines = @file($file, FILE_IGNORE_NEW_LINES);
            if (!$lines) {
                continue;
            }
            $readable = true;
            foreach (array_slice($lines, 1) as $line) {
                $c = preg_split('/\s+/', trim((string) $line));
                if (count($c) < 4 || $c[3] !== '0A') {
                    continue;
                }
                list($addr, $portHex) = explode(':', $c[1]);
                $port = hexdec($portHex);
                if ($addrLen === 8) {
                    $local = strtoupper(substr($addr, -2)) === '7F'; // 127.x.x.x (байты в обратном порядке)
                } else {
                    $local = $addr === '00000000000000000000000001000000' || strtoupper(substr($addr, 0, 24)) === '0000000000000000FFFF0000' && strtoupper(substr($addr, -2)) === '7F';
                }
                $out[$port] = (isset($out[$port]) && $out[$port]) || !$local;
            }
        }
        if (!$readable) {
            return null;
        }
        ksort($out);
        return $out;
    }

    private static function ssh(Findings $f)
    {
        $files = array_merge((array) @glob('/etc/ssh/sshd_config.d/*.conf'), ['/etc/ssh/sshd_config']);
        $conf = '';
        foreach ($files as $file) {
            if (@is_readable($file)) {
                $conf .= "\n" . @file_get_contents($file);
            }
        }
        if ($conf === '') {
            return;
        }
        // действует первое встреченное значение параметра
        $get = function ($name) use ($conf) {
            return preg_match('/^\s*' . $name . '\s+(\S+)/mi', $conf, $m) ? strtolower($m[1]) : null;
        };
        if ($get('PermitRootLogin') === 'yes') {
            $f->add('ssh_root_login');
        }
        if ($get('PasswordAuthentication') === 'yes') {
            $f->add('ssh_password_auth');
        }
        if ($get('PermitEmptyPasswords') === 'yes') {
            $f->add('ssh_empty_passwords');
        }
        $weak = [];
        if ($get('X11Forwarding') === 'yes') {
            $weak[] = 'X11Forwarding yes';
        }
        $tries = $get('MaxAuthTries');
        if ($tries === null || (int) $tries > 4) {
            $weak[] = 'MaxAuthTries ' . ($tries === null ? '6 (по умолчанию)' : $tries);
        }
        if ($get('AllowUsers') === null && $get('AllowGroups') === null) {
            $weak[] = 'AllowUsers / AllowGroups — не заданы';
        }
        if ($get('Protocol') === '1') {
            $weak[] = 'Protocol 1';
        }
        if ($weak) {
            $f->add('ssh_weak_settings', [], implode("\n", $weak));
        }
    }

    private static function firewall(Findings $f, $sshListening)
    {
        $ufw = (string) @file_get_contents('/etc/ufw/ufw.conf');
        if ($ufw !== '' && preg_match('/^\s*ENABLED\s*=\s*no/mi', $ufw) && !@is_file('/etc/nftables.conf') && !@is_dir('/etc/firewalld')) {
            $f->add('firewall_off');
        }
        if ($sshListening && !@is_dir('/etc/fail2ban') && !@is_dir('/etc/crowdsec') && !@is_file('/etc/sshguard.conf') && !@is_dir('/etc/sshguard')) {
            $f->add('no_bruteforce_guard');
        }
    }

    private static function databases(Findings $f)
    {
        $my = '';
        foreach (array_merge(['/etc/mysql/my.cnf', '/etc/my.cnf'], (array) @glob('/etc/mysql/*/*.cnf'), (array) @glob('/etc/my.cnf.d/*.cnf')) as $file) {
            if (@is_readable($file) && !@is_link($file)) {
                $my .= "\n" . @file_get_contents($file);
            }
        }
        if ($my !== '') {
            $bad = [];
            if (preg_match('/^\s*skip[-_]grant[-_]tables/mi', $my)) {
                $bad[] = 'skip-grant-tables';
            }
            if (preg_match('/^\s*local[-_]infile\s*=\s*(1|on)/mi', $my)) {
                $bad[] = 'local-infile = 1';
            }
            if ($bad) {
                $f->add('mysql_conf_weak', [], implode("\n", $bad), in_array('skip-grant-tables', $bad, true) ? 'critical' : 'low');
            }
        }
        foreach (['/etc/redis/redis.conf', '/etc/redis.conf'] as $file) {
            $rc = @is_readable($file) ? (string) @file_get_contents($file) : '';
            if ($rc === '') {
                continue;
            }
            $noPass = !preg_match('/^\s*requirepass\s+\S+/mi', $rc) && !preg_match('/^\s*aclfile\s+\S+/mi', $rc);
            $open = preg_match('/^\s*protected-mode\s+no/mi', $rc) || preg_match('/^\s*bind\s+.*(0\.0\.0\.0|\*)/mi', $rc);
            if ($noPass && $open) {
                $f->add('redis_open', [], $file);
            } elseif ($noPass) {
                $f->add('redis_no_password', [], $file);
            }
            break;
        }
    }
}
