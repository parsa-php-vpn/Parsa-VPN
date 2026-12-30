<?php
/**
 * Parsa VPN — Ultra-lightweight Health + Auto-Wake Endpoint
 * Zero bloat when healthy (~2ms); auto-kicks cron.php ONLY when DOWN (25s cooldown).
 */
error_reporting(0);
ini_set('display_errors', 0);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method !== 'GET' && $method !== 'HEAD') {
    http_response_code(405);
    exit;
}

$cfg = function_exists('apcu_fetch') ? apcu_fetch('nrv_proxy_cfg_v1') : false;
if (!is_array($cfg)) {
    $cfgPath = __DIR__ . '/NoRoot-Config.json';
    if (!file_exists($cfgPath)) {
        http_response_code(503);
        if ($method === 'GET') echo '{"ok":false,"error":"not_installed"}';
        exit;
    }
    $cfg = json_decode((string)@file_get_contents($cfgPath), true);
    if (is_array($cfg) && function_exists('apcu_store')) {
        apcu_store('nrv_proxy_cfg_v1', $cfg, 60);
    }
}

if (!is_array($cfg) || empty($cfg['installed'])) {
    http_response_code(503);
    if ($method === 'GET') echo '{"ok":false,"error":"not_configured"}';
    exit;
}

$localPort  = (int)($cfg['xray']['local_port'] ?? 10000);
$daemonPort = (int)($cfg['xray']['daemon_port'] ?? 10001);
$apiPort    = (int)($cfg['xray']['api_port'] ?? ($localPort + 2));

$t0 = microtime(true);
$daemonOk = false;
$ds = @stream_socket_client("tcp://127.0.0.1:$daemonPort", $e1, $s1, 2.0);
if ($ds) {
    stream_set_timeout($ds, 2);
    @fwrite($ds, "PING\n");
    $daemonOk = (trim((string)@fgets($ds)) === 'PONG');
    @fclose($ds);
}
$daemonMs = (int)round((microtime(true) - $t0) * 1000);

$xrayOk = false;
$xs = @stream_socket_client("tcp://127.0.0.1:$localPort", $e2, $s2, 2.0);
if ($xs) {
    @fclose($xs);
    $as = @stream_socket_client("tcp://127.0.0.1:$apiPort", $e3, $s3, 2.0);
    if ($as) {
        @fclose($as);
        $xrayOk = true;
    }
}

$ok = $daemonOk && $xrayOk;

$woke = false;
if (!$ok && !empty($cfg['cron_token'])) {
    $canKick = function_exists('apcu_add') ? apcu_add('nrv_heal_cd_v1', 1, 25) : false;
    if (!function_exists('apcu_add')) {
        $cdFile = ($cfg['paths']['base_dir'] ?? __DIR__ . '/bin') . '/.heal_cd';
        $mt = @filemtime($cdFile);
        if (!$mt || (time() - $mt) >= 25) { @touch($cdFile); $canKick = true; }
    }
    if ($canKick) {
        $cronFile = __DIR__ . '/cron.php';
        $token = (string)$cfg['cron_token'];
        $execOk = function_exists('exec') && !in_array('exec', explode(',', str_replace(' ', '', (string)ini_get('disable_functions'))), true);
        if ($execOk) {
            $cands = [];
            if (defined('PHP_BINARY') && PHP_BINARY) {
                $cands[] = dirname(PHP_BINARY) . '/php';
                $cands[] = dirname(dirname(PHP_BINARY)) . '/bin/php';
            }
            $cands = array_merge($cands, [
                '/usr/local/bin/php', '/usr/bin/php',
                '/opt/cpanel/ea-php84/root/usr/bin/php', '/opt/cpanel/ea-php83/root/usr/bin/php',
                '/opt/cpanel/ea-php82/root/usr/bin/php', '/opt/cpanel/ea-php81/root/usr/bin/php',
                '/opt/cpanel/ea-php80/root/usr/bin/php',
            ]);
            $phpCli = null;
            foreach ($cands as $c) {
                if ($c && @is_executable($c) && !preg_match('/(fpm|cgi|lsphp)/i', basename($c))) { $phpCli = $c; break; }
            }
            if (!$phpCli) {
                $out = [];
                @exec('command -v php 2>/dev/null', $out);
                if (!empty($out[0]) && @is_executable(trim($out[0]))) $phpCli = trim($out[0]);
            }
            if ($phpCli) {
                $cmd = escapeshellarg($phpCli) . ' ' . escapeshellarg($cronFile) . ' ' . escapeshellarg($token) . ' wake';
                @exec('(command -v setsid >/dev/null 2>&1 && setsid nohup ' . $cmd . ' || nohup ' . $cmd . ') >/dev/null 2>&1 &');
                $woke = true;
            }
        }
        if (!$woke) {
            $host = preg_replace('/:\d+$/', '', (string)($cfg['xray']['public_host'] ?? '127.0.0.1'));
            $baseDir = rtrim(str_replace('\\', '/', dirname($cfg['xray']['proxy_public_path'] ?? '/proxy.php')), '/');
            $cronUrlPath = ($baseDir === '.' || $baseDir === '/' ? '' : $baseDir) . '/cron.php?token=' . rawurlencode($token);
            $port = (int)($cfg['xray']['public_port'] ?? 80);
            $useTls = !empty($cfg['xray']['public_tls']) || $port === 443;
            $sock = @stream_socket_client(($useTls ? 'ssl://' : 'tcp://') . $host . ':' . $port, $e, $es, 1.0);
            if ($sock) {
                @fwrite($sock, "GET $cronUrlPath HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n");
                @fclose($sock);
                $woke = true;
            }
        }
    }
}

http_response_code($ok ? 200 : 503);
if ($method === 'GET') {
    echo json_encode([
        'ok' => $ok,
        'daemon' => $daemonOk,
        'xray' => $xrayOk,
        'daemon_ms' => $daemonMs,
        'wake_triggered' => $woke,
    ]);
}