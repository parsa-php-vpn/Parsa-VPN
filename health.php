<?php
/**
 * Parsa VPN — Ultra-lightweight Standalone Health Endpoint
 * Zero session locks, zero heavy includes, APCu-backed config cache.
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

// 1) Daemon L7 PING -> PONG check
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

// 2) Xray inbound + API port check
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
http_response_code($ok ? 200 : 503);
if ($method === 'GET') {
    echo json_encode([
        'ok' => $ok,
        'daemon' => $daemonOk,
        'xray' => $xrayOk,
        'daemon_ms' => $daemonMs,
    ]);
}