<?php
/**
 * FuryShield — точка подключения ядра.
 * Для встраивания в свой проект достаточно: require 'furyshield/src/bootstrap.php';
 */
if (!defined('FS_ROOT')) {
    define('FS_ROOT', dirname(__DIR__));
}
if (!defined('FS_VERSION')) {
    define('FS_VERSION', '1.3.1');
}

if (!function_exists('str_contains')) {
    function str_contains($haystack, $needle)
    {
        return $needle === '' || strpos($haystack, $needle) !== false;
    }
}
if (!function_exists('str_starts_with')) {
    function str_starts_with($haystack, $needle)
    {
        return strncmp($haystack, $needle, strlen($needle)) === 0;
    }
}
if (!function_exists('str_ends_with')) {
    function str_ends_with($haystack, $needle)
    {
        return $needle === '' || substr($haystack, -strlen($needle)) === $needle;
    }
}

require_once __DIR__ . '/Core.php';
require_once __DIR__ . '/Net.php';
require_once __DIR__ . '/Sys.php';
require_once __DIR__ . '/Scanner.php';
foreach (['SiteTls', 'SiteHeaders', 'SiteContent', 'SiteExposure', 'SiteDns', 'SitePorts', 'LocalPhp', 'LocalFiles', 'LocalApps', 'LocalSystem', 'LocalNetwork'] as $fsModule) {
    require_once __DIR__ . '/modules/' . $fsModule . '.php';
}
unset($fsModule);
