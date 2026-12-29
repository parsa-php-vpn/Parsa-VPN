<?php
/**
 * NoRoot VPN Panel — Cron entry point.
 *
 * Runs the same self-healing watchdog used on every panel page load and
 * every proxy.php request (nrv_ensure_services_running), but triggered by
 * the host's own cron scheduler instead of an HTTP request. This matters on
 * hosts where a background process spawned from a web request gets killed
 * the moment that request ends — a cron-invoked PHP CLI process has no such
 * lifetime tied to it, so anything it spawns has a real chance of surviving.
 *
 * Add this to your host's cron jobs (see Settings page for the exact line,
 * already including the required secret token, with your real paths filled
 * in): * * * * * <php binary> <this file> <token> >/dev/null 2>&1
 *
 * This file is necessarily public (a cron job has no session/cookie to
 * authenticate with), so it's gated by a random per-install secret instead —
 * without a valid token, this does nothing at all. Accepts the token either
 * as a CLI argument (normal cron invocation) or as ?token=... (for the rare
 * host that only offers URL-ping-style "cron").
 */

define('NRV_INCLUDED_AS_LIB', true);
require __DIR__ . '/NoRoot-Panel.php';

$cfg = nrv_load_config();
$cronLockFh = @fopen(__DIR__ . '/bin/cron.lock', 'c');
if ($cronLockFh && !flock($cronLockFh, LOCK_EX | LOCK_NB)) exit; // previous cron still running
if ($cfg && !empty($cfg['installed'])) {
    $nrvExpectedToken = nrv_ensure_cron_token($cfg);
    $nrvProvidedToken = $_GET['token'] ?? (isset($argv[1]) ? $argv[1] : null);
    if (is_string($nrvProvidedToken) && hash_equals($nrvExpectedToken, $nrvProvidedToken)) {
        nrvp_migrate_cfg($cfg);
        // Every minute: fold traffic counters into cumulative totals and
        // enforce quota/expiry (the old Parsa panel only did this lazily
        // on page loads; cron makes it timely), then self-heal services.
        nrvp_sync_stats($cfg, false, true); // stats at most every 5 min: spawning 40MB xray binary each minute saturates 1MB/s disk IO
        $fresh = nrv_load_config();
        if (is_array($fresh)) $cfg = $fresh;
        nrv_ensure_services_running($cfg);
        $bak = __DIR__ . '/bin/NoRoot-Config.bak.json';
        if (!empty($cfg['users']) && (!file_exists($bak) || time() - filemtime($bak) > 86400)) {
            @copy(__DIR__ . '/NoRoot-Config.json', $bak);
        }
    } elseif (PHP_SAPI !== 'cli') {
        http_response_code(403);
    }
}
