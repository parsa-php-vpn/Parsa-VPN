<?php
define('NRV_INCLUDED_AS_LIB', true);
require __DIR__ . '/NoRoot-Panel.php';
$cfg = nrv_load_config();
if ($cfg && !empty($cfg['installed'])) {
    $nrvExpectedToken = nrv_ensure_cron_token($cfg);
    $nrvProvidedToken = $_GET['token'] ?? ($argv[1] ?? null);
    if (!is_string($nrvProvidedToken) || !hash_equals($nrvExpectedToken, $nrvProvidedToken)) {
        if (PHP_SAPI !== 'cli') { http_response_code(403); header('Cache-Control: no-store'); }
        exit;
    }
    $lockFh = @fopen(($cfg['paths']['base_dir'] ?? __DIR__ . '/bin') . '/cron.lock', 'c');
    if ($lockFh && !flock($lockFh, LOCK_EX | LOCK_NB)) { fclose($lockFh); exit; }
    try {
        $isWake = (($_GET['wake'] ?? '') === '1') || (($argv[2] ?? '') === 'wake');
        if ($isWake) nrv_watchdog_reset($cfg);
        nrv_ensure_services_running($cfg);
        if (!$isWake) { nrvp_migrate_cfg($cfg); nrvp_sync_stats($cfg, false, true); }
    } finally { if ($lockFh) { flock($lockFh, LOCK_UN); fclose($lockFh); } }
}
