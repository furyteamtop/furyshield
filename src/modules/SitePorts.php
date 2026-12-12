<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;
use FuryShield\Net;

/** Сервисы, которые не стоит выставлять в интернет: базы данных, удалённый доступ и т.п. */
class SitePorts
{
    // порт => [название, id находки]
    private static $ports = [
        21    => ['FTP', 'port_ftp'],
        22    => ['SSH', 'port_ssh'],
        23    => ['Telnet', 'port_remote'],
        445   => ['SMB', 'port_remote'],
        1433  => ['Microsoft SQL Server', 'port_db'],
        1521  => ['Oracle', 'port_db'],
        2375  => ['Docker API', 'port_docker'],
        3306  => ['MySQL / MariaDB', 'port_db'],
        3389  => ['RDP', 'port_remote'],
        5432  => ['PostgreSQL', 'port_db'],
        5900  => ['VNC', 'port_remote'],
        5984  => ['CouchDB', 'port_db'],
        6379  => ['Redis', 'port_db'],
        8083  => ['Vesta / Hestia', 'port_panel'],
        9200  => ['Elasticsearch', 'port_db'],
        10000 => ['Webmin', 'port_panel'],
        11211 => ['Memcached', 'port_db'],
        27017 => ['MongoDB', 'port_db'],
    ];

    public static function run(array $t, Findings $f)
    {
        if (!function_exists('stream_socket_client') || !function_exists('stream_select')) {
            return ['status' => 'skipped', 'note' => Lang::ui('note_ports_off')];
        }
        list($ip, $err) = Net::resolveChecked($t['host']);
        if (!$ip) {
            return ['status' => 'skipped', 'note' => $err];
        }
        $open = Net::openPorts($ip, array_keys(self::$ports), 3.0);
        $bad = 0;
        foreach ($open as $port) {
            list($service, $id) = self::$ports[$port];
            $f->add($id, ['port' => $port, 'service' => $service], $ip . ':' . $port);
            if ($id !== 'port_ssh') {
                $bad++;
            }
        }
        if (!$bad) {
            $f->add('ports_ok', ['count' => count(self::$ports)], $ip);
        }
        return ['status' => 'done', 'note' => Lang::fmt(Lang::ui('note_ports_ip'), ['ip' => $ip])];
    }
}
