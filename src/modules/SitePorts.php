<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;
use FuryShield\Net;
use FuryShield\VulnDb;

/** Сервисы, которые не стоит выставлять в интернет: базы данных, удалённый доступ и т.п. */
class SitePorts
{
    // порт => [название, id находки]
    private static $ports = [
        21    => ['FTP', 'port_ftp'],
        22    => ['SSH', 'port_ssh'],
        23    => ['Telnet', 'port_remote'],
        111   => ['RPC (rpcbind)', 'port_internal'],
        445   => ['SMB', 'port_remote'],
        873   => ['rsync', 'port_internal'],
        1080  => ['SOCKS-прокси', 'port_internal'],
        1433  => ['Microsoft SQL Server', 'port_db'],
        1521  => ['Oracle', 'port_db'],
        2049  => ['NFS', 'port_internal'],
        2181  => ['ZooKeeper', 'port_internal'],
        2375  => ['Docker API', 'port_docker'],
        2379  => ['etcd', 'port_internal'],
        3128  => ['HTTP-прокси', 'port_internal'],
        3306  => ['MySQL / MariaDB', 'port_db'],
        3389  => ['RDP', 'port_remote'],
        5432  => ['PostgreSQL', 'port_db'],
        5601  => ['Kibana', 'port_monitoring'],
        5672  => ['RabbitMQ', 'port_internal'],
        5900  => ['VNC', 'port_remote'],
        5984  => ['CouchDB', 'port_db'],
        6379  => ['Redis', 'port_db'],
        6443  => ['Kubernetes API', 'port_internal'],
        8083  => ['Vesta / Hestia', 'port_panel'],
        8086  => ['InfluxDB', 'port_db'],
        9000  => ['PHP-FPM', 'port_internal'],
        9090  => ['Prometheus', 'port_monitoring'],
        9092  => ['Kafka', 'port_internal'],
        9100  => ['Node Exporter', 'port_monitoring'],
        9200  => ['Elasticsearch', 'port_db'],
        10000 => ['Webmin', 'port_panel'],
        10050 => ['Zabbix agent', 'port_monitoring'],
        10250 => ['Kubelet', 'port_internal'],
        15672 => ['RabbitMQ (панель)', 'port_monitoring'],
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
            } else {
                self::sshBanner($ip, $f);
            }
        }
        if (!$bad) {
            $f->add('ports_ok', ['count' => count(self::$ports)], $ip);
        }
        return ['status' => 'done', 'note' => Lang::fmt(Lang::ui('note_ports_ip'), ['ip' => $ip])];
    }

    /** Версия SSH-сервера из приветствия, которое он сам отправляет при подключении. */
    private static function sshBanner($ip, Findings $f)
    {
        $s = @stream_socket_client('tcp://' . $ip . ':22', $errno, $errstr, 4);
        if (!$s) {
            return;
        }
        stream_set_timeout($s, 4);
        $banner = trim((string) fgets($s, 256));
        fclose($s);
        if (!preg_match('~^SSH-[\d.]+-OpenSSH_(\d+\.\d+)~', $banner, $m)) {
            return;
        }
        $db = VulnDb::get('openssh');
        if (version_compare($m[1], '7.4', '<')) {
            $f->add('ssh_old', ['version' => $m[1]], $banner);
        } elseif (version_compare($m[1], $db['fixed'], '<')) {
            $f->add('ssh_version_note', ['version' => $m[1], 'fixed' => $db['fixed'], 'cve' => $db['cve'], 'date' => VulnDb::date()], $banner);
        }
    }
}
