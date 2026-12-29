<?php
/**
 * NoRoot VPN Panel — Main Application
 * Single-file installer + admin panel for a rootless shared-hosting VPN
 * built on Xray-core (VLESS + XHTTP) relayed through proxy.php.
 */

// Bump this to match the tag when cutting a new release on
// https://github.com/mr-r0ot/NoRootVpn-Panel — the panel checks this against
// the repo's latest GitHub release (cached, best-effort, never blocking) and
// shows a dismissible notice if an update exists. Never auto-updates.
define('NRV_VERSION', '2.5.0');
define('NRV_UPDATE_REPO', 'parsa-php-vpn/Parsa-VPN');

// When required by proxy.php purely for its function library (process control,
// watchdog), skip session/error-display setup entirely — a session file per
// relay request would be pure waste, and proxy.php manages its own error/output
// settings (it must never emit stray bytes into the proxied stream).
if (!defined('NRV_INCLUDED_AS_LIB')) {
    session_start();
    error_reporting(E_ALL & ~E_DEPRECATED & ~E_NOTICE);
    ini_set('display_errors', 0);
    if (empty($_SESSION['nrv_csrf'])) {
        $_SESSION['nrv_csrf'] = bin2hex(random_bytes(32));
    }
}

// CSRF protection for the login form and every authenticated admin action —
// purely additive: doesn't touch tunnel/relay logic, session auth already
// gated every action, this just also requires a per-session token so a
// cross-site request can't ride the admin's authenticated cookie.
function nrv_csrf_field() {
    return '<input type="hidden" name="csrf_token" value="' . htmlspecialchars($_SESSION['nrv_csrf'] ?? '') . '">';
}
function nrv_csrf_valid() {
    return isset($_SESSION['nrv_csrf'], $_POST['csrf_token']) && hash_equals($_SESSION['nrv_csrf'], $_POST['csrf_token']);
}

// Self-hosted image CAPTCHA — no external service/API dependency (works on
// heavily-censored networks where a third-party CAPTCHA might not load,
// same reasoning as the login page overall). Only touches the login page;
// nothing here is on any tunnel/relay code path.
function nrv_captcha_available() {
    return function_exists('imagecreatetruecolor') && function_exists('imagepng');
}

function nrv_captcha_generate_code() {
    // Excludes visually-ambiguous characters (0/O, 1/I/l).
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $code = '';
    for ($i = 0; $i < 5; $i++) {
        $code .= $alphabet[random_int(0, strlen($alphabet) - 1)];
    }
    return $code;
}

// Renders $code as a distorted, noisy PNG and returns it as a data: URI —
// deliberately no external font file dependency (uses GD's built-in bitmap
// fonts), so it's a single self-contained function with no extra assets.
function nrv_captcha_image_data_uri($code) {
    $width = 160; $height = 52;
    $img = imagecreatetruecolor($width, $height);
    $bg = imagecolorallocate($img, 15, 18, 32);
    imagefill($img, 0, 0, $bg);

    for ($i = 0; $i < 8; $i++) {
        $lineColor = imagecolorallocate($img, random_int(40, 90), random_int(40, 90), random_int(70, 130));
        imageline($img, random_int(0, $width), random_int(0, $height), random_int(0, $width), random_int(0, $height), $lineColor);
    }
    for ($i = 0; $i < 140; $i++) {
        $dotColor = imagecolorallocate($img, random_int(30, 70), random_int(30, 70), random_int(55, 110));
        imagesetpixel($img, random_int(0, $width - 1), random_int(0, $height - 1), $dotColor);
    }

    $len = strlen($code);
    $spacing = intdiv($width, $len + 1);
    for ($i = 0; $i < $len; $i++) {
        $charColor = imagecolorallocate($img, random_int(150, 230), random_int(150, 230), random_int(210, 255));
        $x = $spacing * ($i + 1) - 7 + random_int(-4, 4);
        $y = intdiv($height, 2) - 8 + random_int(-8, 8);
        imagestring($img, 5, $x, $y, $code[$i], $charColor);
    }

    ob_start();
    imagepng($img);
    $png = ob_get_clean();
    imagedestroy($img);
    return 'data:image/png;base64,' . base64_encode($png);
}

// ============================================================
// Paths & constants
// ============================================================
define('NRV_DIR', __DIR__);
define('NRV_CONFIG_FILE', NRV_DIR . '/NoRoot-Config.json');
define('NRV_IS_WINDOWS', DIRECTORY_SEPARATOR === '\\' || stripos((string)(defined('PHP_OS_FAMILY') ? PHP_OS_FAMILY : PHP_OS), 'win') !== false);
define('NRV_XRAY_RELEASE_URL_AMD64', 'https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip');
define('NRV_XRAY_RELEASE_URL_ARM64', 'https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-arm64-v8a.zip');
define('NRV_XRAY_RELEASE_URL_WIN64', 'https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip');
define('NRV_XRAY_RELEASE_URL_WIN_ARM64', 'https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-arm64-v8a.zip');

// Parsa VPN feature layer: quotas, expiry, traffic accounting,
// subscription links and the public user portal.
require_once __DIR__ . '/parsa_lib.php';

// ============================================================
// Helpers: config load/save
// ============================================================
function nrv_config_exists() {
    return file_exists(NRV_CONFIG_FILE);
}

function nrv_update_config(callable $mutator) {
    $lockFh = @fopen(NRV_CONFIG_FILE . '.lock', 'c');
    if ($lockFh) flock($lockFh, LOCK_EX);
    try {
        $cfg = nrv_load_config();
        if (!is_array($cfg)) return null;
        $changed = $mutator($cfg);
        if ($changed !== false) {
            $tmp = NRV_CONFIG_FILE . '.tmp' . getmypid() . '_' . mt_rand(1000, 9999);
            $json = json_encode($cfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            $written = @file_put_contents($tmp, $json, LOCK_EX);
            if ($written === strlen($json)) @rename($tmp, NRV_CONFIG_FILE); else @unlink($tmp);
        }
        return $cfg;
    } finally {
        if (function_exists('apcu_delete')) @apcu_delete('nrv_proxy_cfg_v1');
    if ($lockFh) { flock($lockFh, LOCK_UN); fclose($lockFh); }
    }
}

function nrv_load_config() {
    if (!nrv_config_exists()) return null;
    $raw = file_get_contents(NRV_CONFIG_FILE);
    $data = json_decode($raw, true);
    return is_array($data) ? $data : null;
}

function nrv_save_config($data) {
    $lockFh = @fopen(NRV_CONFIG_FILE . '.lock', 'c');
    if ($lockFh) flock($lockFh, LOCK_EX);
    // Atomic write: proxy.php reads this file on every request, and a plain
    // file_put_contents truncates first — a concurrent read then sees empty
    // JSON and 502s. Temp file in same dir + rename is atomic on POSIX.
    $tmp = NRV_CONFIG_FILE . '.tmp' . getmypid();
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    $written = @file_put_contents($tmp, $json, LOCK_EX);
    if ($written === strlen($json)) @rename($tmp, NRV_CONFIG_FILE); else @unlink($tmp);
    nrv_write_protective_htaccess();
    nrv_write_protective_web_config();
    if ($lockFh) { flock($lockFh, LOCK_UN); fclose($lockFh); }
}

// cron.php is necessarily public (a cron job has no session/cookie), so it's
// gated by a random per-install secret instead — generated once at install
// and lazily backfilled here for installs that predate this. Doesn't touch
// anything relay/connection-related.
function nrv_ensure_cron_token(&$cfg) {
    if (empty($cfg['cron_token'])) {
        $cfg['cron_token'] = bin2hex(random_bytes(16));
        nrv_save_config($cfg);
    }
    return $cfg['cron_token'];
}

function nrv_write_protective_htaccess() {
    $path = NRV_DIR . '/.htaccess';
    $marker = '# NoRootVPN-protect-v5';
    $rule = "\n$marker\n"
        . "# No directory listing\n<IfModule mod_autoindex.c>\n  Options -Indexes\n</IfModule>\n\n"
        . "<IfModule mod_authz_core.c>\n  <Files \"NoRoot-Config.json\">\n    Require all denied\n  </Files>\n</IfModule>\n<IfModule !mod_authz_core.c>\n  <Files \"NoRoot-Config.json\">\n    Order allow,deny\n    Deny from all\n  </Files>\n</IfModule>\n\n"
        // Broader safety net beyond the specific file above: any config/log
        // file that ever lands at the panel root (not just bin/, which
        // already has its own deny-all .htaccess) stays unreachable over
        // HTTP, and daemon.php is a CLI-only process broker that was never
        // meant to be requested directly — none of this touches proxy.php or
        // cron.php, both of which must stay web-reachable for the tunnel and
        // for cron-less hosts to work.
        . "<IfModule mod_authz_core.c>\n  <FilesMatch \"\\.(json|log|pid|lock|old)$\">\n    Require all denied\n  </FilesMatch>\n  <Files \"daemon.php\">\n    Require all denied\n  </Files>\n  <Files \"parsa_lib.php\">\n    Require all denied\n  </Files>\n</IfModule>\n<IfModule !mod_authz_core.c>\n  <FilesMatch \"\\.(json|log|pid|lock|old)$\">\n    Order allow,deny\n    Deny from all\n  </FilesMatch>\n  <Files \"daemon.php\">\n    Order allow,deny\n    Deny from all\n  </Files>\n  <Files \"parsa_lib.php\">\n    Order allow,deny\n    Deny from all\n  </Files>\n</IfModule>\n\n"
        . "# Disable compression/buffering for the traffic proxy — required for xhttp streaming to work\n<IfModule mod_deflate.c>\n  SetEnvIfNoCase Request_URI proxy\\.php(/|$) no-gzip dont-vary\n</IfModule>\n<IfModule mod_brotli.c>\n  SetEnvIfNoCase Request_URI proxy\\.php(/|$) no-brotli dont-vary\n</IfModule>\n<IfModule mod_env.c>\n<Files \"proxy.php\">\n  SetEnv no-gzip 1\n  SetEnv no-brotli 1\n</Files>\n</IfModule>\n\n"
        . "# Route /proxy.php/<anything> to proxy.php instead of 404ing on the extra path segments\n<IfModule mod_rewrite.c>\n  RewriteEngine On\n  RewriteCond %{REQUEST_FILENAME} !-f\n  RewriteRule ^proxy\\.php(/.*)?$ proxy.php [L]\n</IfModule>\n";
    $existing = file_exists($path) ? file_get_contents($path) : '';
    if (strpos($existing, $marker) === false) {
        file_put_contents($path, $existing . $rule);
    }
}

function nrv_write_bin_htaccess($binDir) {
    $path = rtrim($binDir, '/') . '/.htaccess';
    $content = "<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Order allow,deny\n  Deny from all\n</IfModule>\n";
    @file_put_contents($path, $content);
}

// .htaccess only works on Apache — best-effort equivalent for IIS (which
// many fewer shared hosts run, but it exists), since IIS reads web.config
// the same way Apache reads .htaccess. Nginx has no such per-directory file
// mechanism at all — that case is handled by displaying a suggested server
// block on the Settings page instead (see nrv_nginx_snippet below), since
// there's no file PHP could write that Nginx would ever read.
function nrv_write_protective_web_config() {
    $path = NRV_DIR . '/web.config';
    if (file_exists($path)) return; // don't clobber an admin's own IIS config
    $xml = '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
        . "<configuration>\n  <system.webServer>\n    <directoryBrowse enabled=\"false\" />\n    <security>\n      <requestFiltering>\n        <hiddenSegments>\n          <add segment=\"bin\" />\n        </hiddenSegments>\n        <fileExtensions allowUnlisted=\"true\">\n          <add fileExtension=\".json\" allowed=\"false\" />\n          <add fileExtension=\".log\" allowed=\"false\" />\n          <add fileExtension=\".pid\" allowed=\"false\" />\n        </fileExtensions>\n        <denyUrlSequences>\n          <add sequence=\"daemon.php\" />\n        </denyUrlSequences>\n      </requestFiltering>\n    </security>\n  </system.webServer>\n</configuration>\n";
    @file_put_contents($path, $xml);
}

// No separate bin/web.config needed — the root web.config's hiddenSegments
// rule for "bin" already blocks every request whose path contains that
// segment, site-wide, which covers the Xray binary/logs/pid/geo-data files
// more thoroughly than a per-extension rule could.

// Nginx reads no per-directory file at all, so the only thing this app can
// do is hand the admin a ready-to-paste server block for their own vhost —
// purely informational, never executed by this app.
function nrv_nginx_snippet($cfg) {
    $publicPath = rtrim($cfg['xray']['proxy_public_path'] ?? '/proxy.php', '/');
    $base = dirname($publicPath); // e.g. "/vpn" from "/vpn/proxy.php"
    $base = $base === '.' || $base === '/' ? '' : $base;
    return "location ~ ^{$base}/(NoRoot-Config\\.json|.*\\.log|.*\\.pid)\$ { deny all; return 404; }\n"
        . "location ^~ {$base}/bin/ { deny all; return 404; }\n"
        . "location = {$base}/daemon.php { deny all; return 404; }\n"
        . "autoindex off;";
}

// ============================================================
// Helpers: system
// ============================================================
function nrv_exec_available() {
    if (!function_exists('exec')) return false;
    $disabled = explode(',', str_replace(' ', '', (string)ini_get('disable_functions')));
    return !in_array('exec', $disabled);
}

function nrv_proc_open_available() {
    if (!function_exists('proc_open')) return false;
    $disabled = explode(',', str_replace(' ', '', (string)ini_get('disable_functions')));
    return !in_array('proc_open', $disabled);
}

function nrv_process_control_available() {
    return nrv_exec_available() || nrv_proc_open_available();
}

function nrv_uuid() {
    $data = random_bytes(16);
    $data[6] = chr(ord($data[6]) & 0x0f | 0x40);
    $data[8] = chr(ord($data[8]) & 0x3f | 0x80);
    return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
}

// Best-effort, cached (24h), never-blocking check against the project's
// GitHub releases — a short timeout and a hard fail-silent policy mean a
// slow/unreachable/censored network never delays a page load, it just skips
// showing the update notice. Purely informational; nothing here touches
// tunnel/relay logic or ever updates anything automatically.
function nrv_check_for_update() {
    $cacheFile = NRV_DIR . '/.nrv_update_check.json';
    $now = time();
    $cache = file_exists($cacheFile) ? json_decode((string)@file_get_contents($cacheFile), true) : null;
    if (is_array($cache) && isset($cache['checked_at']) && ($now - $cache['checked_at']) < 86400) {
        return $cache['latest'] ?? null;
    }
    $latest = null;
    if (function_exists('curl_init')) {
        $ch = curl_init('https://api.github.com/repos/' . NRV_UPDATE_REPO . '/releases/latest');
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 3,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_HTTPHEADER => ['User-Agent: NoRootVpnPanel-UpdateCheck'],
            CURLOPT_FOLLOWLOCATION => true,
        ]);
        $resp = @curl_exec($ch);
        if ($resp !== false && curl_getinfo($ch, CURLINFO_HTTP_CODE) == 200) {
            $data = json_decode($resp, true);
            if (!empty($data['tag_name']) && is_string($data['tag_name'])) {
                $latest = ltrim($data['tag_name'], 'vV');
            }
        }
        curl_close($ch);
    }
    @file_put_contents($cacheFile, json_encode(['checked_at' => $now, 'latest' => $latest]));
    return $latest;
}

function nrv_update_available() {
    $latest = nrv_check_for_update();
    return ($latest && version_compare($latest, NRV_VERSION, '>')) ? $latest : null;
}

function nrv_cpu_percent() {
    $load = function_exists('sys_getloadavg') ? sys_getloadavg() : null;
    return $load ? min(100, round($load[0] * 100 / max(1, nrv_cpu_cores()), 1)) : null;
}

function nrv_cpu_cores() {
    $c = @file_get_contents('/proc/cpuinfo');
    if ($c === false) return 1;
    return max(1, substr_count($c, 'processor'));
}

function nrv_mem_percent() {
    $mem = @file_get_contents('/proc/meminfo');
    if ($mem === false) return null;
    preg_match('/MemTotal:\s+(\d+)/', $mem, $t);
    preg_match('/MemAvailable:\s+(\d+)/', $mem, $a);
    if (!$t || !$a) return null;
    $total = (int)$t[1];
    $avail = (int)$a[1];
    if ($total <= 0) return null;
    return round((1 - $avail / $total) * 100, 1);
}

function nrv_disk_percent($path) {
    $free = @disk_free_space($path);
    $total = @disk_total_space($path);
    if (!$free || !$total) return null;
    return round((1 - $free / $total) * 100, 1);
}

// ============================================================
// Helpers: cross-platform process control (Xray + daemon share these)
// ============================================================
// Matches against the process's FULL command line, not just its short `comm`
// name — on hosts where PHP runs via a wrapper (e.g. lsphp), `comm` is often
// just "lsphp" for every PHP process regardless of what script it's running,
// which made every liveness check here a false negative. The full command
// line still contains the real invoked path (".../daemon.php", ".../xray"),
// so matching against that works regardless of what the interpreter is called.
function nrv_process_alive_posix($pid, $expectedImage) {
    $needle = basename($expectedImage);
    $cmdlineFile = '/proc/' . intval($pid) . '/cmdline';
    $cmdline = @file_get_contents($cmdlineFile);
    if ($cmdline !== false) {
        if ($cmdline === '') return false; // /proc/<pid> exists but is empty -> not a real process
        return stripos(str_replace("\0", ' ', $cmdline), $needle) !== false;
    }
    // /proc not available (non-Linux POSIX) — fall back to full args, not
    // just the short comm name.
    $out = [];
    @exec('ps -p ' . intval($pid) . ' -o args= 2>&1', $out);
    if (empty($out) || trim($out[0]) === '') return false;
    return stripos(trim($out[0]), $needle) !== false;
}

function nrv_process_alive_windows($pid, $expectedImage) {
    $out = [];
    @exec('tasklist /FI "PID eq ' . intval($pid) . '" /FO CSV /NH 2>NUL', $out);
    if (empty($out[0])) return false;
    $fields = str_getcsv($out[0]);
    return isset($fields[0]) && stripos($fields[0], basename($expectedImage)) !== false;
}

// DIAGNOSTIC ONLY — do not treat this as proof our process is what's
// listening. A port answering is not proof our process bound it: confirmed
// on a real shared host where something answered on our configured ports
// while Xray had never even started, making the panel falsely report
// "Running" and hide a real failure. Use this only to surface a warning
// ("something's on this port but we can't verify it's ours"), never as a
// substitute for genuine process verification (nrv_process_alive).
function nrv_port_open($port, $timeoutSec = 1.0) {
    $sock = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, $timeoutSec);
    if ($sock) { fclose($sock); return true; }
    return false;
}

// $expectedImage: path/basename of the binary that pid file is supposed to belong to.
// Verifying the running image name (not just "some process with this PID exists")
// avoids a false-positive if the PID was reused by an unrelated process after the
// original process died — a stale pid file alone is not proof of liveness.
function nrv_process_alive($pidFile, $expectedImage) {
    if (!file_exists($pidFile)) return null;
    $pid = trim(file_get_contents($pidFile));
    if ($pid === '' || !ctype_digit($pid)) return null;
    $alive = NRV_IS_WINDOWS
        ? nrv_process_alive_windows((int)$pid, $expectedImage)
        : nrv_process_alive_posix((int)$pid, $expectedImage);
    return $alive ? (int)$pid : null;
}

function nrv_process_stop($pidFile, $expectedImage) {
    $pid = nrv_process_alive($pidFile, $expectedImage);
    if ($pid) {
        if (NRV_IS_WINDOWS) {
            @exec('taskkill /PID ' . $pid . ' 2>&1');
            usleep(500000);
            if (nrv_process_alive($pidFile, $expectedImage)) @exec('taskkill /PID ' . $pid . ' /F 2>&1');
        } else {
            @exec('kill ' . $pid . ' 2>&1');
            usleep(500000);
            if (nrv_process_alive($pidFile, $expectedImage)) @exec('kill -9 ' . $pid . ' 2>&1');
        }
    }
    @unlink($pidFile);
}

// Last resort for hosts without SSH access: find and kill ANY process whose
// full command line matches our own xray binary path or daemon.php path,
// regardless of what our pidfiles currently say. This is specifically for
// clearing orphans left behind by earlier failed attempts (e.g. a daemon
// still holding its port from before a bug fix) when there's no way to log
// in and kill them by hand.
function nrv_force_cleanup_stray_processes($cfg) {
    if (NRV_IS_WINDOWS || !nrv_exec_available()) {
        return ['ok' => false, 'error' => 'Not available on this host (needs exec() on a POSIX system).'];
    }
    $targets = [$cfg['paths']['xray_bin'], NRV_DIR . '/daemon.php'];
    $out = [];
    foreach ($targets as $t) {
        @exec('pkill -f ' . escapeshellarg($t) . ' 2>&1', $o);
        $out = array_merge($out, $o);
    }
    @unlink($cfg['paths']['xray_pid']);
    @unlink($cfg['paths']['base_dir'] . '/daemon.pid');
    return ['ok' => true, 'output' => $out];
}

function nrv_spawn_last_error($set = null) {
    static $err = '';
    if ($set !== null) $err = $set;
    return $err;
}

function nrv_setsid_available() {
    static $available = null;
    if ($available === null) {
        $out = [];
        @exec('command -v setsid 2>/dev/null', $out);
        $available = !empty($out[0]);
    }
    return $available;
}

// Launches a detached background process. Returns the child PID on success, or
// false — on failure, nrv_spawn_last_error() holds a human-readable reason.
// $envVars lets a caller set environment variables for the child (e.g.
// capping GOMAXPROCS for a Go binary on hosts with a strict per-account
// process/thread limit — see nrv_xray_start).
function nrv_spawn_background(array $cmdParts, $logFile, array $envVars = []) {
    nrv_spawn_last_error('');
    if (NRV_IS_WINDOWS) {
        if (!nrv_proc_open_available()) { nrv_spawn_last_error('proc_open() is not available.'); return false; }
        $descriptors = [0 => ['pipe', 'r'], 1 => ['file', $logFile, 'a'], 2 => ['file', $logFile, 'a']];
        $env = null;
        if ($envVars) {
            $env = [];
            foreach ($_SERVER as $k => $v) { if (is_string($v)) $env[$k] = $v; }
            foreach ($envVars as $k => $v) { $env[$k] = $v; }
        }
        $proc = @proc_open($cmdParts, $descriptors, $pipes, null, $env, ['bypass_shell' => true, 'create_new_console' => true]);
        if (!is_resource($proc)) { nrv_spawn_last_error('proc_open() call failed.'); return false; }
        if (isset($pipes[0])) @fclose($pipes[0]);
        $status = proc_get_status($proc);
        $pid = $status['pid'] ?? false;
        // Deliberately not proc_close()'d — that would block waiting on the child.
        // We intend the child to keep running detached after this request ends.
        if (!$pid) nrv_spawn_last_error('proc_open() did not report a PID.');
        return $pid ?: false;
    }
    if (!nrv_exec_available()) { nrv_spawn_last_error('exec() is not available.'); return false; }
    // Prefer setsid (fully detaches from the controlling terminal/process
    // group) but fall back to plain nohup if setsid isn't installed (some
    // minimal hosts lack util-linux) — nohup alone still survives SIGHUP,
    // which covers most "parent request ended" scenarios.
    if (@filesize($logFile) > 1048576) @rename($logFile, $logFile . '.old');
    $detach = nrv_setsid_available() ? 'setsid nohup' : 'nohup';
    $envPrefix = '';
    foreach ($envVars as $k => $v) { $envPrefix .= $k . '=' . escapeshellarg($v) . ' '; }
    // Wrap the whole thing so any shell-level error (e.g. "setsid: not
    // found", permission denied) lands in $out instead of vanishing — a
    // successful run puts exactly one line (the PID) in $out, so anything
    // else there is itself the diagnostic.
    $out = [];
    @exec($envPrefix . $detach . ' ' . implode(' ', array_map('escapeshellarg', $cmdParts))
        . ' >> ' . escapeshellarg($logFile) . ' 2>&1 & echo $! 2>&1', $out);
    $pid = isset($out[0]) ? trim($out[0]) : '';
    if ($pid !== '' && ctype_digit($pid)) return (int)$pid;
    nrv_spawn_last_error($pid !== '' ? $pid : 'exec() produced no output at all — exec() may be silently restricted on this host.');
    return false;
}

// ============================================================
// Helpers: Xray process management
// ============================================================
function nrv_xray_last_error($set = null) {
    static $err = null;
    if ($set !== null) $err = $set;
    return $err;
}

function nrv_xray_pid($cfg) {
    return nrv_process_alive($cfg['paths']['xray_pid'], $cfg['paths']['xray_bin']);
}

function nrv_xray_stop($cfg) {
    // Fold live counters into cumulative totals before they vanish.
    if (function_exists('nrvp_sync_stats') && !empty($cfg['installed'])) {
        $syncCfg = $cfg;
        nrvp_sync_stats($syncCfg, true, false);
    }
    nrv_process_stop($cfg['paths']['xray_pid'], $cfg['paths']['xray_bin']);
    if (nrv_xray_pid($cfg) === null && function_exists('nrvp_reset_last_counters_on_disk')) {
        nrvp_reset_last_counters_on_disk();
    }
}

function nrv_xray_start($cfg) {
    nrv_xray_last_error('');
    if (nrv_xray_pid($cfg) !== null) return true; // already genuinely running
    if (!nrv_process_control_available()) {
        nrv_xray_last_error('Neither exec() nor proc_open() is available on this host.');
        return false;
    }
    $bin = $cfg['paths']['xray_bin'];
    $conf = $cfg['paths']['xray_config'];
    $log = $cfg['paths']['xray_log'];
    if (!is_executable($bin) || !file_exists($conf)) {
        nrv_xray_last_error('Xray binary is not executable or config.json is missing.');
        return false;
    }

    // Xray is a Go binary — by default its runtime spins up several OS
    // threads at startup (scaling with perceived CPU count). On shared
    // hosting with a strict per-account process/thread cap (common with
    // CloudLinux/LVE), that alone can exhaust the limit and crash Xray with
    // "runtime: failed to create new OS thread" before it ever binds a
    // port. GOMAXPROCS=1 caps Go's own thread pool to the minimum, which is
    // the standard mitigation for exactly this crash on constrained hosts.
    $pid = nrv_spawn_background([$bin, 'run', '-config', $conf], $log, ['GOMAXPROCS' => '1']);
    if ($pid === false) {
        nrv_xray_last_error('Failed to spawn Xray process. ' . nrv_spawn_last_error());
        return false;
    }
    $waitEnd = microtime(true) + 3;
    while (microtime(true) < $waitEnd) {
        $aliveNow = NRV_IS_WINDOWS ? nrv_process_alive_windows($pid, $bin) : nrv_process_alive_posix($pid, $bin);
        if ($aliveNow) break;
        usleep(200000);
    }
    // Verify the FRESHLY SPAWNED pid specifically is still alive before
    // claiming the pidfile — if Xray immediately exited (e.g. its own port
    // conflict) and we wrote the pidfile anyway, a genuinely-alive earlier
    // instance would be orphaned with nothing left tracking it (the same
    // failure mode already fixed in daemon.php's own pidfile-write timing).
    $stillAlive = NRV_IS_WINDOWS
        ? nrv_process_alive_windows($pid, $bin)
        : nrv_process_alive_posix($pid, $bin);
    if ($stillAlive) {
        file_put_contents($cfg['paths']['xray_pid'], $pid);
        // Fresh process => Stats API counters restart from zero.
        if (function_exists('nrvp_reset_last_counters_on_disk')) {
            nrvp_reset_last_counters_on_disk();
        }
        return nrv_xray_pid($cfg) !== null;
    }
    $tail = @file_get_contents($log);
    if ($tail) {
        $diag = 'Last log: ' . substr(trim($tail), -300);
    } else {
        // A completely empty log (not even Xray's own startup banner) means
        // the binary likely never actually executed — surface exactly what
        // we can check WITHOUT SSH (file size + permissions) so a corrupt
        // download or a lost executable bit is immediately visible instead
        // of guessing blind.
        $size = @filesize($bin);
        $perms = @fileperms($bin);
        $permsOctal = $perms !== false ? substr(sprintf('%o', $perms), -4) : 'unknown';
        $diag = '(log is empty — Xray likely never started). Binary: '
            . ($size !== false ? number_format($size) . ' bytes' : 'size unreadable')
            . ', permissions ' . $permsOctal . '. A genuine Xray Linux binary is normally 35-45MB —'
            . ' if this is much smaller, the download was likely truncated/corrupted; re-download it.'
            . ' If permissions don\'t include execute (the last digit should have bit 1, e.g. x1, 5, or 7),'
            . ' the binary lost its executable bit.';
    }
    nrv_xray_last_error('Xray did not stay running after spawn. ' . $diag);
    return false;
}

function nrv_xray_restart($cfg) {
    nrv_xray_stop($cfg);
    usleep(300000);
    return nrv_xray_start($cfg);
}

// ============================================================
// Helpers: persistent session-broker daemon management
// ============================================================
function nrv_daemon_pid($cfg) {
    return nrv_process_alive($cfg['paths']['base_dir'] . '/daemon.pid', 'daemon.php');
}

function nrv_daemon_stop($cfg) {
    nrv_process_stop($cfg['paths']['base_dir'] . '/daemon.pid', 'daemon.php');
}

function nrv_find_php_binary() {
    if (NRV_IS_WINDOWS) {
        if (defined('PHP_BINARY') && PHP_BINARY && stripos(PHP_BINARY, 'php') !== false && is_executable(PHP_BINARY)) {
            return PHP_BINARY;
        }
        $iniFile = @php_ini_loaded_file();
        if ($iniFile) {
            $iniDir = dirname($iniFile);
            foreach ([$iniDir . '\\php.exe', $iniDir . '\\php-cgi.exe'] as $c) {
                if (is_executable($c)) return $c;
            }
        }
        foreach ((array)@glob('C:\\laragon\\bin\\php\\php-*\\php.exe') as $c) {
            if (is_executable($c)) return $c;
        }
        foreach (['C:\\xampp\\php\\php.exe', 'C:\\wamp64\\bin\\php\\php.exe'] as $c) {
            if (is_executable($c)) return $c;
        }
        if (nrv_exec_available()) {
            $out = [];
            @exec('where php.exe 2>NUL', $out);
            if (!empty($out[0])) return trim($out[0]);
        }
        return 'php.exe'; // last resort
    }
    // NEVER return lsphp/php-fpm/php-cgi: running daemon.php under the web
    // SAPI subjects it to web-server timeouts and it gets killed/hung.
    // Only a real CLI php may spawn the daemon.
    if (defined('PHP_BINARY') && PHP_BINARY && PHP_SAPI === 'cli' && is_executable(PHP_BINARY)
        && !preg_match('/(fpm|cgi|lsphp)/i', basename(PHP_BINARY))) {
        return PHP_BINARY;
    }
    $candidates = [];
    if (defined('PHP_BINARY') && PHP_BINARY) {
        $candidates[] = dirname(PHP_BINARY) . '/php';
        $candidates[] = dirname(dirname(PHP_BINARY)) . '/bin/php';
    }
    $candidates = array_merge($candidates, ['/usr/local/bin/php', '/usr/bin/php',
        '/opt/cpanel/ea-php83/root/usr/bin/php', '/opt/cpanel/ea-php82/root/usr/bin/php',
        '/opt/cpanel/ea-php81/root/usr/bin/php', '/opt/cpanel/ea-php80/root/usr/bin/php']);
    foreach ($candidates as $c) {
        if (is_executable($c) && !preg_match('/(fpm|cgi|lsphp)/i', basename($c))) return $c;
    }
    $out = [];
    @exec('command -v php 2>/dev/null', $out);
    if (!empty($out[0])) return trim($out[0]);
    return 'php'; // last resort
}

function nrv_daemon_start($cfg) {
    // daemon.php only claims its own pidfile after a successful bind (fixed
    // in daemon.php itself), so nrv_daemon_pid() here is trustworthy — no
    // port-based shortcut needed or wanted (one previously caused false
    // "Running" reports on a real host where something else answered on
    // this port while the daemon had never actually started).
    $existingPid = nrv_daemon_pid($cfg);
    if ($existingPid !== null) {
        $dPort = (int)($cfg['xray']['daemon_port'] ?? 10001);
        if (!function_exists('nrv_daemon_ping') || nrv_daemon_ping($dPort)) return ['ok' => true];
        // Pidfile points at a process that does not answer PING (hung or
        // stale in another namespace): clear it and spawn a fresh daemon,
        // otherwise restart loops forever claiming ok while tunnel is dead.
        @exec('kill -9 ' . (int)$existingPid . ' 2>&1');
        @unlink($cfg['paths']['base_dir'] . '/daemon.pid');
        nrv_watchdog_log($cfg, 'daemon pid ' . $existingPid . ' not answering PING, forcing fresh start');
    }
    // Exclusive start lock: web panel and cron must never spawn two daemons
    // at once (split-brain sessions). Non-blocking; loser just re-checks pid.
    $lockFh = @fopen($cfg['paths']['base_dir'] . '/daemon-start.lock', 'c');
    if ($lockFh && !flock($lockFh, LOCK_EX | LOCK_NB)) {
        fclose($lockFh);
        usleep(800000);
        return ['ok' => nrv_daemon_pid($cfg) !== null];
    }
    try {
    $dPort2 = (int)($cfg['xray']['daemon_port'] ?? 10001);
    if (nrv_port_open($dPort2, 0.3) && !nrv_daemon_ping($dPort2)) {
        if (!NRV_IS_WINDOWS && nrv_exec_available()) @exec('pkill -9 -f ' . escapeshellarg(NRV_DIR . '/daemon.php') . ' 2>&1');
        $waitEnd = microtime(true) + 1.5;
        while (microtime(true) < $waitEnd && nrv_port_open($dPort2, 0.2)) usleep(150000);
    }
    if (!nrv_process_control_available()) return ['ok' => false, 'error' => 'Neither exec() nor proc_open() is available'];
    $daemonScript = NRV_DIR . '/daemon.php';
    $baseDir = $cfg['paths']['base_dir'];
    $log = $baseDir . '/daemon.log';
    $fatalLog = NRV_DIR . '/daemon-fatal.log';
    if (!file_exists($daemonScript)) return ['ok' => false, 'error' => 'daemon.php not found at ' . $daemonScript];

    @unlink($fatalLog);
    $phpBin = nrv_find_php_binary();

    $pid = nrv_spawn_background([$phpBin, $daemonScript], $log);
    if ($pid === false) {
        return ['ok' => false, 'error' => 'Failed to spawn daemon process (php binary used: ' . $phpBin . '). ' . nrv_spawn_last_error()];
    }

    $waitEnd = microtime(true) + 3;
    while (microtime(true) < $waitEnd && nrv_daemon_pid($cfg) === null) usleep(200000);

    if (nrv_daemon_pid($cfg) !== null) {
        return ['ok' => true];
    }

    // Failed — surface the most useful diagnostic we can find.
    $error = 'Daemon did not stay running (php binary used: ' . $phpBin . ').';
    if (file_exists($fatalLog)) {
        $error .= ' ' . trim(file_get_contents($fatalLog));
    } elseif (file_exists($log)) {
        $tail = trim(file_get_contents($log));
        if ($tail !== '') $error .= ' Last log: ' . substr($tail, -300);
    } else {
        $error .= ' (daemon.log was never created — the spawn itself likely never ran)';
    }
    return ['ok' => false, 'error' => $error];
    } finally {
        if ($lockFh) { flock($lockFh, LOCK_UN); fclose($lockFh); }
    }
}

function nrv_daemon_restart($cfg) {
    nrv_daemon_stop($cfg);
    usleep(300000);
    return nrv_daemon_start($cfg);
}

// Build the server-side Xray config.json from the users list.
// Only active users (not disabled / expired / quota-exhausted) are
// included, each with email=uuid so the Stats API can attribute
// traffic per user, mirroring the original Parsa VPN panel.
function nrv_build_xray_config($cfg) {
    $clients = [];
    foreach ($cfg['users'] ?? [] as $u) {
        if (function_exists('nrvp_is_active') && !nrvp_is_active($u)) continue;
        if (!function_exists('nrvp_is_active') && array_key_exists('enabled', $u) && !$u['enabled']) continue;
        $clients[] = ['id' => $u['id'], 'email' => $u['id'], 'level' => 0];
    }
    $apiPort = (int)($cfg['xray']['api_port'] ?? ((int)$cfg['xray']['local_port'] + 2));
    $outbounds = [
        ['protocol' => 'freedom', 'tag' => 'direct', 'settings' => ['domainStrategy' => 'UseIPv4']],
        ['protocol' => 'blackhole', 'tag' => 'blocked'],
    ];
    $warpEnabled = !empty($cfg['warp']['enabled']) && is_array($cfg['warp']['outbound'] ?? null);
    if ($warpEnabled) {
        $warp = $cfg['warp']['outbound'];
        $warp['tag'] = 'warp';
        $outbounds[] = $warp;
    }
    $conf = [
        'log' => ['loglevel' => 'error'],
        'api' => [
            'tag' => 'api',
            'services' => ['StatsService', 'HandlerService'],
        ],
        'stats' => new stdClass(),
        'policy' => [
            // (object) cast: a plain ['0' => ...] array would json_encode
            // as a JSON list, but Xray expects a map keyed by level.
            'levels' => (object)[
                '0' => [
                    'statsUserUplink' => true,
                    'statsUserDownlink' => true,
                ],
            ],
            'system' => [
                'statsInboundUplink' => true,
                'statsInboundDownlink' => true,
            ],
        ],
        'inbounds' => [
            [
                'listen' => '127.0.0.1',
                'port' => (int)$cfg['xray']['local_port'],
                'protocol' => 'vless',
                'tag' => 'vless-xhttp',
                'settings' => [
                    'clients' => $clients,
                    'decryption' => 'none',
                ],
                'streamSettings' => [
                    'network' => 'xhttp',
                    'xhttpSettings' => [
                        'path' => $cfg['xray']['proxy_public_path'] ?? '/proxy.php',
                        'mode' => 'auto',
                        'extra' => [
                            'sessionPlacement' => 'query',
                            'seqPlacement' => 'query',
                        ],
                        'xmux' => [
                            'maxConcurrency' => (int)($cfg['xray']['xmux_max_concurrency'] ?? 1),
                            'maxConnections' => (int)($cfg['xray']['xmux_max_connections'] ?? 1),
                        ],
                    ],
                ],
            ],
            [
                // WARP-only inbound: proxy.php forwards /proxy.php/warp/*
                // here. Routed to WARP when enabled, blackholed when off
                // (so WARP 1/2/3 configs ping -1 while WARP is off).
                'listen' => '127.0.0.1',
                'port' => (int)$cfg['xray']['local_port'] + 3,
                'protocol' => 'vless',
                'tag' => 'vless-xhttp-warp',
                'settings' => [
                    'clients' => $clients,
                    'decryption' => 'none',
                ],
                'streamSettings' => [
                    'network' => 'xhttp',
                    'xhttpSettings' => [
                        'path' => $cfg['xray']['proxy_public_path'] ?? '/proxy.php',
                        'mode' => 'auto',
                        'extra' => [
                            'sessionPlacement' => 'query',
                            'seqPlacement' => 'query',
                        ],
                        'xmux' => [
                            'maxConcurrency' => (int)($cfg['xray']['xmux_max_concurrency'] ?? 1),
                            'maxConnections' => (int)($cfg['xray']['xmux_max_connections'] ?? 1),
                        ],
                    ],
                ],
            ],
            [
                'listen' => '127.0.0.1',
                'port' => $apiPort,
                'protocol' => 'dokodemo-door',
                'tag' => 'api',
                'settings' => [
                    'address' => '127.0.0.1',
                ],
            ],
        ],
        'outbounds' => $outbounds,
        'routing' => [
            'domainStrategy' => 'AsIs',
            'rules' => [
                [
                    'type' => 'field',
                    'inboundTag' => ['api'],
                    'outboundTag' => 'api',
                ],
            ],
        ],
    ];
    // Only the WARP 1/2/3 configs (warp inbound) exit via WARP; the
    // regular configs always go direct. When WARP is off, the warp
    // inbound is blackholed so those configs ping -1.
    $conf['routing']['rules'][] = [
        'type' => 'field',
        'inboundTag' => ['vless-xhttp-warp'],
        'outboundTag' => $warpEnabled ? 'warp' : 'blocked',
    ];
    $json = json_encode($conf, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    $existing = @file_get_contents($cfg['paths']['xray_config']);
    if ($existing !== $json) {
        $tmpCfg = $cfg['paths']['xray_config'] . '.tmp' . getmypid();
        if (@file_put_contents($tmpCfg, $json) === strlen($json)) @rename($tmpCfg, $cfg['paths']['xray_config']); else @unlink($tmpCfg);
        return true; // changed
    }
    return false; // unchanged
}

function nrv_apply_users_and_restart($cfg) {
    // Capture traffic before a possible restart wipes the counters.
    if (function_exists('nrvp_sync_stats') && !empty($cfg['installed'])) {
        $syncCfg = $cfg;
        nrvp_sync_stats($syncCfg, true, false);
        $fresh = nrv_load_config();
        if (is_array($fresh)) $cfg = $fresh;
    }
    $oldConf = json_decode((string)@file_get_contents($cfg['paths']['xray_config'] ?? ''), true);
    $changed = nrv_build_xray_config($cfg);
    if (!$changed && nrv_xray_pid($cfg) !== null) {
        return true;
    }
    if ($changed && nrv_xray_pid($cfg) !== null && is_array($oldConf) && nrv_exec_available()) {
        $newConf = json_decode((string)@file_get_contents($cfg['paths']['xray_config']), true);
        if (is_array($newConf)) {
            $oldClients = $oldConf['inbounds'][0]['settings']['clients'] ?? [];
            $newClients = $newConf['inbounds'][0]['settings']['clients'] ?? [];
            $o = $oldConf; $nw = $newConf;
            unset($o['inbounds'][0]['settings']['clients'], $o['inbounds'][1]['settings']['clients']);
            unset($nw['inbounds'][0]['settings']['clients'], $nw['inbounds'][1]['settings']['clients']);
            if ($o == $nw) {
                $oldIds = array_column($oldClients, 'id');
                $newIds = array_column($newClients, 'id');
                $apiPort = (int)($cfg['xray']['api_port'] ?? ((int)$cfg['xray']['local_port'] + 2));
                $bin = $cfg['paths']['xray_bin'];
                $hotOk = true;
                foreach (array_diff($oldIds, $newIds) as $rid) {
                    foreach (['vless-xhttp', 'vless-xhttp-warp'] as $tag) {
                        $out = []; $code = 1;
                        @exec('GOMAXPROCS=1 ' . escapeshellarg($bin) . ' api rmu --server=' . escapeshellarg('127.0.0.1:' . $apiPort) . ' -tag=' . escapeshellarg($tag) . ' ' . escapeshellarg($rid) . ' 2>&1', $out, $code);
                        if ($code !== 0) { $hotOk = false; break 2; }
                    }
                }
                $toAdd = array_values(array_filter($newClients, fn($c) => !in_array($c['id'], $oldIds, true)));
                if ($hotOk && $toAdd) {
                    $tmpAdu = $cfg['paths']['base_dir'] . '/.adu_' . getmypid() . '.json';
                    @file_put_contents($tmpAdu, json_encode(['inbounds' => [
                        ['tag' => 'vless-xhttp', 'protocol' => 'vless', 'settings' => ['clients' => $toAdd, 'decryption' => 'none']],
                        ['tag' => 'vless-xhttp-warp', 'protocol' => 'vless', 'settings' => ['clients' => $toAdd, 'decryption' => 'none']],
                    ]]));
                    $out = []; $code = 1;
                    @exec('GOMAXPROCS=1 ' . escapeshellarg($bin) . ' api adu --server=' . escapeshellarg('127.0.0.1:' . $apiPort) . ' ' . escapeshellarg($tmpAdu) . ' 2>&1', $out, $code);
                    @unlink($tmpAdu);
                    if ($code !== 0) $hotOk = false;
                }
                if ($hotOk) return true;
            }
        }
    }
    return nrv_xray_restart($cfg);
}

// ============================================================
// Helpers: client config generation
// ============================================================
function nrv_client_links($cfg, $user) {
    $host = $cfg['xray']['public_host'];
    $port = (int)$cfg['xray']['public_port'];
    $path = $cfg['xray']['proxy_public_path'] ?? '/proxy.php';
    $name = rawurlencode($user['name']);

    $xmux = [
        'maxConcurrency' => (int)($cfg['xray']['xmux_max_concurrency'] ?? 1),
        'maxConnections' => (int)($cfg['xray']['xmux_max_connections'] ?? 1),
    ];

    $useTls = !empty($cfg['xray']['public_tls']);

    $queryParams = [
        'type' => 'xhttp',
        'path' => $path,
        'mode' => 'packet-up',
        'host' => $host,
        'security' => $useTls ? 'tls' : 'none',
    ];
    if ($useTls) {
        $queryParams['sni'] = $host;
        $queryParams['fp'] = 'chrome';
        $queryParams['alpn'] = 'http/1.1';
    }
    $queryParams['extra'] = json_encode(['sessionPlacement' => 'query', 'seqPlacement' => 'query'], JSON_UNESCAPED_SLASHES);
    $queryParams['xmux'] = json_encode($xmux, JSON_UNESCAPED_SLASHES);
    $query = http_build_query($queryParams);
    $vlessUri = "vless://{$user['id']}@{$host}:{$port}?{$query}#{$name}";
    $base64Sub = base64_encode($vlessUri);

    $streamSettings = [
        'network' => 'xhttp',
        'security' => $useTls ? 'tls' : 'none',
        'xhttpSettings' => [
            'path' => $path,
            'mode' => 'packet-up',
            'extra' => [
                'sessionPlacement' => 'query',
                'seqPlacement' => 'query',
            ],
            'xmux' => $xmux,
        ],
    ];
    if ($useTls) {
        $streamSettings['tlsSettings'] = ['serverName' => $host, 'alpn' => ['http/1.1']];
    }

    $jsonClient = [
        'log' => ['loglevel' => 'error'],
        'inbounds' => [[
            'tag' => 'socks',
            'port' => 10808,
            'listen' => '127.0.0.1',
            'protocol' => 'socks',
            'settings' => ['udp' => true],
        ]],
        'outbounds' => [[
            'protocol' => 'vless',
            'settings' => [
                'vnext' => [[
                    'address' => $host,
                    'port' => $port,
                    'users' => [[
                        'id' => $user['id'],
                        'encryption' => 'none',
                    ]],
                ]],
            ],
            'streamSettings' => $streamSettings,
        ]],
    ];

    return [
        'uri' => $vlessUri,
        'base64' => $base64Sub,
        'json' => json_encode($jsonClient, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
    ];
}

// ============================================================
// Environment tests (used during install wizard)
// ============================================================
function nrv_run_env_tests() {
    $tests = [];
    $execOk = nrv_exec_available();
    $procOpenOk = nrv_proc_open_available();
    $tests[] = ['name' => 'exec() function', 'ok' => $execOk, 'detail' => $execOk ? 'Available' : 'Blocked on this host'];
    $tests[] = ['name' => 'proc_open() function', 'ok' => $procOpenOk, 'detail' => $procOpenOk ? 'Available' : 'Blocked on this host'];

    $curlOk = function_exists('curl_init');
    $tests[] = ['name' => 'curl extension', 'ok' => $curlOk, 'detail' => $curlOk ? 'Available' : 'Not available'];

    $downloadOk = $curlOk;
    if (!$downloadOk && $execOk) {
        $findBin = NRV_IS_WINDOWS ? 'where wget 2>NUL' : 'which wget 2>/dev/null';
        $wgetBin = trim((string)@shell_exec($findBin));
        $downloadOk = $wgetBin !== '';
    }
    $tests[] = ['name' => 'Download capability (curl ext / wget)', 'ok' => $downloadOk, 'detail' => $downloadOk ? 'At least one method available' : 'None available — manual binary upload will be required'];

    $writeOk = is_writable(NRV_DIR);
    $tests[] = ['name' => 'Write permission in panel directory', 'ok' => $writeOk, 'detail' => $writeOk ? NRV_DIR : 'Not writable — installation cannot proceed'];

    if ($execOk || $procOpenOk) {
        // Some real hosts (loaded shared hosting, lsphp-wrapped PHP) are slow
        // enough that a tight timing budget here produces a false negative
        // even though detachment genuinely works — poll for up to ~4s instead
        // of a single fixed sleep, and only report failure if it never shows up.
        $bgFile = sys_get_temp_dir() . '/nrv_bgtest_' . uniqid() . '.txt';
        $phpBin = nrv_find_php_binary();
        $probeLog = sys_get_temp_dir() . '/nrv_bgtest_' . uniqid() . '.log';
        $code = 'usleep(800000); file_put_contents(' . var_export($bgFile, true) . ', "ok");';
        $pid = nrv_spawn_background([$phpBin, '-r', $code], $probeLog);
        $alive = false;
        $deadline = microtime(true) + 4.0;
        while (microtime(true) < $deadline) {
            usleep(300000);
            if (file_exists($bgFile)) { $alive = true; break; }
        }
        @unlink($bgFile);
        @unlink($probeLog);
        $tests[] = ['name' => 'Background process (detached PHP spawn)', 'ok' => $alive, 'detail' => $alive ? "PID $pid completed its detached task" : 'Process did not complete after detaching from the request — Xray/daemon Start may need to be retried or done manually if this keeps failing'];
    }

    return $tests;
}

// ============================================================
// Detect server architecture for Xray binary
// ============================================================
function nrv_detect_arch() {
    $m = php_uname('m');
    if (strpos($m, 'aarch64') !== false || strpos($m, 'arm64') !== false) return 'arm64';
    return 'amd64';
}

define('NRV_XRAY_ZIP_MAX_BYTES', 80 * 1024 * 1024);
define('NRV_XRAY_ZIP_ENTRY_MAX_BYTES', 200 * 1024 * 1024);
define('NRV_XRAY_ZIP_MAX_ENTRIES', 20);

// Best-effort integrity check: GitHub's Releases API reports a sha256 digest
// for each uploaded asset (independent of the CDN download path itself).
// Returns the hex digest string, or null if it couldn't be determined for
// any reason (API unreachable, field absent, etc.) — callers must treat null
// as "skip this check", not as a failure, so a GitHub API hiccup can never
// block an otherwise-working install.
function nrv_fetch_github_asset_digest($assetName) {
    if (!function_exists('curl_init')) return null;
    $ch = curl_init('https://api.github.com/repos/XTLS/Xray-core/releases/latest');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 15,
        CURLOPT_HTTPHEADER => ['User-Agent: NoRootVpn-Panel', 'Accept: application/vnd.github+json'],
    ]);
    $body = curl_exec($ch);
    $ok = curl_getinfo($ch, CURLINFO_HTTP_CODE) == 200;
    curl_close($ch);
    if (!$ok || !$body) return null;
    $data = json_decode($body, true);
    if (!is_array($data) || empty($data['assets'])) return null;
    foreach ($data['assets'] as $asset) {
        if (($asset['name'] ?? '') === $assetName && !empty($asset['digest'])) {
            // Format is "sha256:<hex>"
            $parts = explode(':', $asset['digest'], 2);
            if (count($parts) === 2 && $parts[0] === 'sha256') return strtolower($parts[1]);
        }
    }
    return null;
}

function nrv_download_xray($destDir) {
    // A slow connection to GitHub can legitimately take well over PHP's
    // default max_execution_time (often 30-60s on shared hosting), which
    // would otherwise fatal-error this ENTIRE request partway through the
    // download — give this specific slow network operation real headroom.
    @set_time_limit(120);
    $arch = nrv_detect_arch();
    if (NRV_IS_WINDOWS) {
        $url = $arch === 'arm64' ? NRV_XRAY_RELEASE_URL_WIN_ARM64 : NRV_XRAY_RELEASE_URL_WIN64;
    } else {
        $url = $arch === 'arm64' ? NRV_XRAY_RELEASE_URL_ARM64 : NRV_XRAY_RELEASE_URL_AMD64;
    }
    $assetName = basename(parse_url($url, PHP_URL_PATH));
    $zipPath = rtrim($destDir, '/') . '/xray.zip';

    $downloaded = false;
    if (function_exists('curl_init')) {
        $fp = fopen($zipPath, 'w');
        if ($fp) {
            $ch = curl_init($url);
            curl_setopt($ch, CURLOPT_FILE, $fp);
            curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
            curl_setopt($ch, CURLOPT_TIMEOUT, 100);
            curl_setopt($ch, CURLOPT_MAXFILESIZE, NRV_XRAY_ZIP_MAX_BYTES);
            curl_exec($ch);
            $ok = curl_getinfo($ch, CURLINFO_HTTP_CODE) == 200;
            curl_close($ch);
            fclose($fp);
            $downloaded = $ok && filesize($zipPath) > 100000 && filesize($zipPath) <= NRV_XRAY_ZIP_MAX_BYTES;
        }
    }
    // Windows has no wget fallback here — the curl extension is the only supported
    // download path on Windows; if it's missing, the admin must upload manually.
    if (!$downloaded && !NRV_IS_WINDOWS && nrv_exec_available()) {
        @exec('wget -q -O ' . escapeshellarg($zipPath) . ' ' . escapeshellarg($url) . ' 2>&1');
        $downloaded = file_exists($zipPath) && filesize($zipPath) > 100000 && filesize($zipPath) <= NRV_XRAY_ZIP_MAX_BYTES;
    }
    if (!$downloaded) {
        @unlink($zipPath);
        return ['ok' => false, 'error' => 'Download failed. Please upload the Xray binary manually to: ' . $destDir . '/' . (NRV_IS_WINDOWS ? 'xray.exe' : 'xray')];
    }

    // Integrity/authenticity check: verify the downloaded archive's sha256
    // against the digest GitHub itself reports for this exact release asset.
    // Best-effort by design — if the digest can't be obtained (API hiccup),
    // we proceed rather than block an otherwise-working install; but if we
    // DO get a digest and it doesn't match, that's a real corruption/tamper
    // signal and the file must not be trusted.
    $expectedDigest = nrv_fetch_github_asset_digest($assetName);
    if ($expectedDigest !== null) {
        $actualDigest = @hash_file('sha256', $zipPath);
        if (!$actualDigest || !hash_equals($expectedDigest, $actualDigest)) {
            @unlink($zipPath);
            return ['ok' => false, 'error' => 'Downloaded file failed checksum verification (expected sha256 ' . $expectedDigest . '). The download may be corrupted or tampered with — try again.'];
        }
    }

    if (!class_exists('ZipArchive')) return ['ok' => false, 'error' => 'ZipArchive PHP extension is not available. Please upload and extract the xray binary manually to: ' . $destDir . '/' . (NRV_IS_WINDOWS ? 'xray.exe' : 'xray')];

    $zip = new ZipArchive();
    if ($zip->open($zipPath) !== true) {
        @unlink($zipPath);
        return ['ok' => false, 'error' => 'Failed to extract xray.zip (corrupt file)'];
    }

    if ($zip->numFiles > NRV_XRAY_ZIP_MAX_ENTRIES) {
        $zip->close();
        @unlink($zipPath);
        return ['ok' => false, 'error' => 'Refusing to extract xray.zip: too many entries (possible zip bomb)'];
    }
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $st = $zip->statIndex($i);
        if ($st && $st['size'] > NRV_XRAY_ZIP_ENTRY_MAX_BYTES) {
            $zip->close();
            @unlink($zipPath);
            return ['ok' => false, 'error' => 'Refusing to extract xray.zip: an entry is implausibly large (possible zip bomb)'];
        }
    }

    $zip->extractTo($destDir);
    $zip->close();
    @unlink($zipPath);

    $binPath = rtrim($destDir, '/') . '/' . (NRV_IS_WINDOWS ? 'xray.exe' : 'xray');
    if (!file_exists($binPath)) return ['ok' => false, 'error' => 'xray binary not found after extraction'];
    if (filesize($binPath) < 1_000_000) return ['ok' => false, 'error' => 'extracted xray binary is implausibly small; download likely corrupt'];
    // Network-independent sanity check regardless of the checksum step above:
    // confirm the extracted file is actually the executable format expected
    // for this OS (ELF on Linux, PE on Windows) before we ever try to run it.
    $magic = @file_get_contents($binPath, false, null, 0, 4);
    $validMagic = NRV_IS_WINDOWS ? (substr($magic, 0, 2) === 'MZ') : (substr($magic, 0, 4) === "\x7FELF");
    if (!$validMagic) {
        @unlink($binPath);
        return ['ok' => false, 'error' => 'Extracted file is not a valid ' . (NRV_IS_WINDOWS ? 'Windows executable (PE)' : 'Linux executable (ELF)') . ' — refusing to run it. The archive contents may not match this server.'];
    }
    if (!NRV_IS_WINDOWS) @chmod($binPath, 0755);
    return ['ok' => true];
}

// ============================================================
// Helpers: self-healing watchdog + login healthcheck
// ============================================================
define('NRV_WATCHDOG_COOLDOWN_SEC', 15);

// Layer-7 daemon health: a hung daemon still has a live pid and an open
// port, so ask it to answer PING with PONG.
function nrv_daemon_ping($port) {
    $sock = @stream_socket_client('tcp://127.0.0.1:' . (int)$port, $e, $s, 3);
    if (!$sock) return false;
    stream_set_timeout($sock, 3);
    fwrite($sock, "PING\n");
    $resp = trim((string)@fgets($sock));
    fclose($sock);
    return $resp === 'PONG';
}

function nrv_watchdog_log($cfg, $msg) {
    $file = ($cfg['paths']['base_dir'] ?? __DIR__ . '/bin') . '/watchdog.log';
    if (@filesize($file) > 262144) @rename($file, $file . '.old');
    @file_put_contents($file, date('Y-m-d H:i:s') . ' ' . $msg . "\n", FILE_APPEND);
}

// Watchdog: keeps the project alive under all conditions. Called from
// cron.php every minute and on panel page loads. Unlike a plain pid
// check it also verifies the actual ports answer (a hung process with a
// live pid is restarted), rebuilds a missing/stale Xray config,
// re-downloads a missing/corrupt Xray binary, and NEVER gives up —
// failure counters are kept only for status reporting, they do not stop
// future recovery attempts.
function nrv_ensure_services_running($cfg) {
    if (empty($cfg['installed'])) return;
    $markerFile = $cfg['paths']['base_dir'] . '/watchdog.json';
    $marker = json_decode((string)@file_get_contents($markerFile), true);
    if (!is_array($marker)) $marker = ['xray_fail' => 0, 'daemon_fail' => 0, 'last' => 0];
    $now = time();
    if ($now - ($marker['last'] ?? 0) < NRV_WATCHDOG_COOLDOWN_SEC) return;
    $wdLock = @fopen($cfg['paths']['base_dir'] . '/watchdog.lock', 'c');
    if ($wdLock && !flock($wdLock, LOCK_EX | LOCK_NB)) return; // another watchdog running
    $marker['last'] = $now;
    @file_put_contents($markerFile, json_encode($marker));

    $localPort = (int)($cfg['xray']['local_port'] ?? 10000);
    $apiPort = (int)($cfg['xray']['api_port'] ?? ($localPort + 2));
    $daemonPort = (int)($cfg['xray']['daemon_port'] ?? 10001);

    // --- Xray ---
    $xrayAlive = nrv_xray_pid($cfg) !== null
        && nrv_port_open($localPort, 3.0)
        && nrv_port_open($localPort + 3, 3.0)
        && nrv_port_open($apiPort, 3.0);
    if (!$xrayAlive && nrv_xray_pid($cfg) !== null) {
        usleep(200000); // one retry: never kill a busy-but-alive Xray on a single slow probe
        $xrayAlive = nrv_port_open($localPort, 3.0) && nrv_port_open($apiPort, 3.0);
    }
    if (!$xrayAlive) {
        $bin = $cfg['paths']['xray_bin'] ?? '';
        if (!is_executable($bin) || @filesize($bin) < 1000000) {
            nrv_watchdog_log($cfg, 'xray binary missing/corrupt, re-downloading');
            if (function_exists('nrv_download_xray')) nrv_download_xray($cfg['paths']['base_dir']);
        }
        // Rebuild config so a deleted/stale config.json self-heals too.
        nrv_build_xray_config($cfg);
        $ok = nrv_xray_pid($cfg) !== null ? nrv_xray_restart($cfg) : nrv_xray_start($cfg);
        $marker['xray_fail'] = $ok ? 0 : ($marker['xray_fail'] ?? 0) + 1;
        nrv_watchdog_log($cfg, 'xray was down, restart ' . ($ok ? 'ok' : 'FAILED: ' . nrv_xray_last_error()));
    } else {
        $marker['xray_fail'] = 0;
    }

    // --- Session daemon ---
    $daemonAlive = nrv_daemon_pid($cfg) !== null && nrv_daemon_ping($daemonPort);
    if (!$daemonAlive) {
        $r = nrv_daemon_pid($cfg) !== null ? nrv_daemon_restart($cfg) : nrv_daemon_start($cfg);
        $ok = is_array($r) ? !empty($r['ok']) : (bool)$r;
        $marker['daemon_fail'] = $ok ? 0 : ($marker['daemon_fail'] ?? 0) + 1;
        nrv_watchdog_log($cfg, 'daemon was down, restart ' . ($ok ? 'ok' : 'FAILED'));
    } else {
        $marker['daemon_fail'] = 0;
    }

    @file_put_contents($markerFile, json_encode($marker));
    if (!empty($wdLock)) { flock($wdLock, LOCK_UN); fclose($wdLock); }
}

// Resets the watchdog's failure counters — call this whenever an admin
// manually starts/restarts a service, so a fresh manual attempt isn't
// immediately blocked by a stale failure cap from earlier.
function nrv_watchdog_reset($cfg) {
    $markerFile = $cfg['paths']['base_dir'] . '/watchdog.json';
    @file_put_contents($markerFile, json_encode(['xray_fail' => 0, 'daemon_fail' => 0, 'last' => 0]));
}

// Runs on every admin login: full env re-check, service liveness/relaunch,
// and re-download of the Xray binary if it's gone missing. Result is meant
// to be shown once as a dashboard banner and then discarded.
// Probes the REAL public endpoint (not a guess from the install request's
// own scheme) to figure out whether plain HTTP works directly or gets
// force-redirected to HTTPS by the host — this is what previously required
// an admin to notice a redirect-loop in a client's log and flip the TLS
// toggle by hand. Only ever called from the login healthcheck (once per
// login, itself cached for hours) — NEVER from proxy.php/daemon.php's
// connection path, so it can never add per-request latency.
function nrv_detect_public_tls($cfg) {
    if (!function_exists('curl_init')) return null;
    $host = (string)($cfg['xray']['public_host'] ?? '');
    $host = preg_replace('/:\d+$/', '', $host);
    if ($host === '') return null;

    $ch = curl_init('http://' . $host . '/');
    curl_setopt_array($ch, [
        CURLOPT_NOBODY => true, CURLOPT_HEADER => true, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 3,
    ]);
    $resp = @curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($resp !== false && $httpCode > 0) {
        if ($httpCode >= 300 && $httpCode < 400 && preg_match('/^Location:\s*https:/im', $resp)) {
            return true; // plain HTTP is being redirected to HTTPS
        }
        return false; // plain HTTP answered directly — no TLS needed at transport level
    }

    // Plain HTTP didn't answer at all — see if HTTPS does (host may only speak TLS).
    $ch2 = curl_init('https://' . $host . '/');
    curl_setopt_array($ch2, [
        CURLOPT_NOBODY => true, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 3,
    ]);
    $resp2 = @curl_exec($ch2);
    $httpCode2 = curl_getinfo($ch2, CURLINFO_HTTP_CODE);
    curl_close($ch2);
    return ($resp2 !== false && $httpCode2 > 0) ? true : null;
}

// Cached (6h) wrapper — auto-corrects and persists cfg['xray']['public_tls']
// if reality no longer matches it, returning the new value if it changed
// (so the caller can tell the admin), or null if nothing changed/checked.
function nrv_maybe_autocorrect_tls(&$cfg) {
    $cacheFile = NRV_DIR . '/.nrv_tls_check.json';
    $now = time();
    $cache = file_exists($cacheFile) ? json_decode((string)@file_get_contents($cacheFile), true) : null;
    if (is_array($cache) && isset($cache['checked_at']) && ($now - $cache['checked_at']) < 21600) {
        return null;
    }
    @file_put_contents($cacheFile, json_encode(['checked_at' => $now]));
    $detected = nrv_detect_public_tls($cfg);
    if ($detected === null) return null;
    if ($detected !== !empty($cfg['xray']['public_tls'])) {
        $cfg['xray']['public_tls'] = $detected;
        nrv_save_config($cfg);
        return $detected;
    }
    return null;
}

function nrv_run_login_healthcheck($cfg) {
    $repairs = [];
    $tests = []; // env tests only at install; spawning probes on every login saturates slow disk
    nrv_ensure_services_running($cfg);
    $tlsChange = nrv_maybe_autocorrect_tls($cfg);
    if ($tlsChange !== null) {
        $repairs[] = 'Auto-detected that the public endpoint ' . ($tlsChange ? 'now requires' : 'no longer requires')
            . ' TLS — updated automatically. Existing client configs must be regenerated (Users -> Configs) to pick this up.';
    }
    if (!is_executable($cfg['paths']['xray_bin'])) {
        $dl = nrv_download_xray($cfg['paths']['base_dir']);
        if ($dl['ok']) {
            $repairs[] = 're-downloaded missing Xray binary';
            nrv_xray_start($cfg);
        } else {
            $repairs[] = 'Xray binary missing and re-download failed: ' . $dl['error'];
        }
    }
    $xrayOk = nrv_xray_pid($cfg) !== null;
    $daemonOk = nrv_daemon_pid($cfg) !== null;
    $warnings = [];
    // Diagnostic only, never treated as "running" — but if our own process
    // check says stopped while something else answers on the port, that's
    // worth surfacing: either a leftover orphan from before a fix, or
    // (as seen on one real host) an unrelated service/proxy on this port.
    if (!$xrayOk && nrv_port_open((int)$cfg['xray']['local_port'])) {
        $warnings[] = 'Xray looks stopped, but something is already answering on local port ' . $cfg['xray']['local_port'] . ' — likely a leftover process from an earlier attempt, or a port conflict with another service on this host.';
    }
    if (!$daemonOk && nrv_port_open((int)($cfg['xray']['daemon_port'] ?? 10001))) {
        $warnings[] = 'The daemon looks stopped, but something is already answering on daemon port ' . ($cfg['xray']['daemon_port'] ?? 10001) . ' — likely a leftover process from an earlier attempt, or a port conflict with another service on this host.';
    }
    return [
        'tests' => $tests,
        'xray_ok' => $xrayOk,
        'daemon_ok' => $daemonOk,
        'repairs' => $repairs,
        'warnings' => $warnings,
    ];
}

// Tests the HOST'S OWN outbound network directly with plain curl — no Xray,
// no VLESS, no relay involved at all. This is the one tool that can tell
// "our relay is broken" apart from "this specific host's own outbound
// network to this destination is slow/blocked/throttled", which otherwise
// looks identical from inside the tunnel (both show up as "connects, but no
// data" or "very slow"). Especially valuable on hosts with no SSH access,
// where there's no other way to run a quick connectivity check.
function nrv_run_network_diagnostics() {
    $targets = [
        'Google' => 'https://www.google.com',
        'Cloudflare' => 'https://www.cloudflare.com',
        'GitHub' => 'https://github.com',
    ];
    $results = [];
    foreach ($targets as $label => $url) {
        $start = microtime(true);
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOBODY => true, // HEAD-equivalent, we only care about connect+TTFB
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_TIMEOUT => 12,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $ok = curl_exec($ch) !== false;
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $connectTime = curl_getinfo($ch, CURLINFO_CONNECT_TIME);
        $totalTime = microtime(true) - $start;
        $error = $ok ? null : curl_error($ch);
        curl_close($ch);
        $results[] = [
            'label' => $label,
            'ok' => $ok && $httpCode > 0,
            'http_code' => $httpCode,
            'connect_ms' => round($connectTime * 1000),
            'total_ms' => round($totalTime * 1000),
            'error' => $error,
        ];
    }
    return $results;
}

if (!defined('NRV_INCLUDED_AS_LIB')) {

// ============================================================
// ROUTER
// ============================================================
$cfg = nrv_load_config();
$installed = $cfg !== null && !empty($cfg['installed']);
if ($installed) {
    nrvp_migrate_cfg($cfg);
    // Subscription / portal links work without admin login (token only).
    nrvp_handle_public($cfg);
}

// ---------- Logout ----------
// POST + CSRF, not GET — a state-changing action (ending the admin's
// session) shouldn't be triggerable by a third-party page linking/embedding
// a GET request. Doesn't touch anything relay/connection-related.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['nrv_action'] ?? '') === 'logout' && nrv_csrf_valid()) {
    session_destroy();
    header('Location: ' . basename(__FILE__));
    exit;
}

// ---------- Not installed: run wizard ----------
if (!$installed) {
    $step = $_POST['step'] ?? $_GET['step'] ?? '1';
    $envTests = null;
    $envPassed = false;
    $installError = null;

    if ($step === '1') {
        $envTests = nrv_run_env_tests();
        // Only directory-writability is truly install-blocking. exec()/proc_open()
        // being unavailable just means Start/Stop controls will be disabled later
        // (see Settings page) — the panel, config, and client-config generation
        // all work without them, which matters on the most locked-down hosts.
        $writeTest = current(array_filter($envTests, fn($t) => $t['name'] === 'Write permission in panel directory'));
        $envPassed = $writeTest && $writeTest['ok'];
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST' && $step === '2' && file_exists(NRV_CONFIG_FILE)
        && !empty(json_decode((string)@file_get_contents(NRV_CONFIG_FILE), true)['admin_password_hash'])) {
        // A config with admin credentials already exists (install partly
        // completed): never let an unauthenticated visitor overwrite it.
        $installError = 'پیکربندی قبلی وجود دارد؛ برای نصب مجدد اول فایل NoRoot-Config.json را از هاست حذف کن.';
    } elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && $step === '2') {
        $baseDir = rtrim($_POST['base_dir'] ?: (NRV_DIR . '/bin'), '/');
        $localPort = (int)($_POST['local_port'] ?: 10000);
        $splitPath = '/' . ltrim($_POST['splithttp_path'] ?: ('xr' . substr(md5(uniqid()), 0, 8)), '/');
        $publicHost = $_POST['public_host'] ?: $_SERVER['HTTP_HOST'];
        $publicPort = (int)($_POST['public_port'] ?: 443);
        $publicTls = !empty($_POST['public_tls']);
        $adminUser = trim($_POST['admin_username'] ?: 'admin');
        $adminPass = $_POST['admin_password'] ?? '';

        // Defense-in-depth input validation — every value below already flows
        // through escapeshellarg() wherever it reaches exec()/proc_open(), so
        // this isn't closing a shell-injection hole; it rejects path
        // traversal in base_dir (which is used directly in filesystem
        // operations, not just shelled-out commands) and strips characters
        // that have no legitimate reason to appear in a hostname/URL path,
        // as a second layer beyond the existing escaping.
        if (strpos($baseDir, "\0") !== false || preg_match('#(^|[\\\\/])\.\.([\\\\/]|$)#', $baseDir)) {
            $installError = 'Base directory must not contain ".." path segments.';
        } elseif (preg_match('/[\x00-\x1F\x7F]/', $splitPath) || preg_match('/[\x00-\x1F\x7F]/', $publicHost)) {
            $installError = 'SplitHTTP path / public host must not contain control characters.';
        } elseif ($localPort < 1 || $localPort > 65535 || $publicPort < 1 || $publicPort > 65535) {
            $installError = 'Ports must be between 1 and 65535.';
        } elseif (strlen($adminPass) < 6) {
            $installError = 'Admin password must be at least 6 characters.';
        } else {
            if (!is_dir($baseDir)) @mkdir($baseDir, 0755, true);

            $proxyPublicPath = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'])), '/') . '/proxy.php';
            if ($proxyPublicPath === '/proxy.php' && dirname($_SERVER['SCRIPT_NAME']) === '.') {
                $proxyPublicPath = '/proxy.php';
            }

            $newCfg = [
                'installed' => false,
                'admin_username' => $adminUser,
                'admin_password_hash' => password_hash($adminPass, PASSWORD_DEFAULT),
                'cron_token' => bin2hex(random_bytes(16)),
                'paths' => [
                    'base_dir' => $baseDir,
                    'xray_bin' => $baseDir . '/xray' . (NRV_IS_WINDOWS ? '.exe' : ''),
                    'xray_config' => $baseDir . '/config.json',
                    'xray_pid' => $baseDir . '/xray.pid',
                    'xray_log' => $baseDir . '/xray.log',
                ],
                'xray' => [
                    'local_port' => $localPort,
                    'daemon_port' => $localPort + 1,
                    'splithttp_path' => $splitPath,
                    'proxy_public_path' => $proxyPublicPath,
                    'public_host' => $publicHost,
                    'public_port' => $publicPort,
                    'public_tls' => $publicTls,
                    'xmux_max_concurrency' => 1,
                    'xmux_max_connections' => 1,
                ],
                'users' => [],
            ];

            nrv_write_bin_htaccess($baseDir);

            $xrayReady = is_executable($newCfg['paths']['xray_bin']);
            if (!$xrayReady) {
                $dl = nrv_download_xray($baseDir);
                $xrayReady = $dl['ok'] && is_executable($newCfg['paths']['xray_bin']);
                if (!$dl['ok']) $installError = $dl['error'];
            }

            if ($xrayReady) {
                nrv_build_xray_config($newCfg);
                // Config must be written to disk BEFORE starting the daemon —
                // daemon.php is a separate process that reads NoRoot-Config.json
                // from disk on its own; starting it while the config only exists
                // in this request's memory means it always fails to read it.
                $newCfg['installed'] = true;
                nrv_save_config($newCfg);
                $started = nrv_xray_start($newCfg);
                $daemonResult = nrv_daemon_start($newCfg);

                if (!$started || !$daemonResult['ok']) {
                    $installError = 'Xray/daemon installed but one failed to start on first attempt.';
                    if (!$started) $installError .= ' Xray error: ' . nrv_xray_last_error();
                    if (!$daemonResult['ok']) $installError .= ' Daemon error: ' . $daemonResult['error'];
                    $installError .= ' Check Settings after login and use Restart there.';
                }
                $_SESSION['nrv_logged_in'] = true;
                header('Location: ' . basename(__FILE__));
                exit;
            } else {
                nrv_save_config($newCfg);
            }
        }
    }
    ?>
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>NoRoot VPN Panel — Setup</title>
    <style><?php include __DIR__ . '/_nrv_style_inline.css.php'; ?></style>
    </head>
    <body>
    <div class="setup-wrap">
      <div class="setup-card">
        <h1>NoRoot VPN Panel</h1>
        <div class="subtitle">First-time setup</div>

        <?php if ($step === '1'): ?>
          <h2>Step 1 — Environment Check</h2>
          <div class="test-list">
            <?php foreach ($envTests as $t): ?>
              <div class="row">
                <div class="name"><?= htmlspecialchars($t['name']) ?><div class="detail"><?= htmlspecialchars($t['detail']) ?></div></div>
                <span class="badge <?= $t['ok'] ? 'ok' : 'fail' ?>"><?= $t['ok'] ? 'OK' : 'FAIL' ?></span>
              </div>
            <?php endforeach; ?>
          </div>
          <?php if ($envPassed): ?>
            <form method="get">
              <input type="hidden" name="step" value="2">
              <button class="btn" type="submit">Continue to Installation</button>
            </form>
          <?php else: ?>
            <div class="alert bad">The panel directory is not writable. This must be fixed before installation can proceed.</div>
          <?php endif; ?>
          <?php $procCtl = current(array_filter($envTests, fn($t) => $t['name'] === 'exec() function')); $procCtl2 = current(array_filter($envTests, fn($t) => $t['name'] === 'proc_open() function')); ?>
          <?php if ($envPassed && !($procCtl && $procCtl['ok']) && !($procCtl2 && $procCtl2['ok'])): ?>
            <div class="alert bad" style="margin-top:12px;">
              Neither exec() nor proc_open() is available on this host. Installation will still work, but Xray and the
              session broker daemon cannot be started/stopped from this panel — you'll need to start them yourself
              (e.g. via SSH or your host's process manager) after installing.
            </div>
          <?php endif; ?>

        <?php elseif ($step === '2'): ?>
          <h2>Step 2 — Installation</h2>
          <?php if ($installError): ?><div class="alert bad"><?= htmlspecialchars($installError) ?></div><?php endif; ?>
          <form method="post">
            <input type="hidden" name="step" value="2">
            <label>Base directory for Xray files</label>
            <input type="text" name="base_dir" value="<?= htmlspecialchars(NRV_DIR . '/bin') ?>">

            <label>Local Xray port (internal only)</label>
            <input type="text" name="local_port" value="10000">

            <label>SplitHTTP path</label>
            <input type="text" name="splithttp_path" value="xr<?= substr(md5(uniqid()), 0, 8) ?>">

            <label>Public host (domain clients connect to)</label>
            <input type="text" name="public_host" value="<?= htmlspecialchars($_SERVER['HTTP_HOST'] ?? '') ?>">

            <label>Public port</label>
            <input type="text" name="public_port" value="<?= (!empty($_SERVER['HTTPS']) || ($_SERVER['SERVER_PORT'] ?? 80) == 443) ? '443' : '80' ?>">

            <label style="display:flex;align-items:center;gap:8px;">
              <input type="checkbox" name="public_tls" value="1" style="width:auto;" <?= (!empty($_SERVER['HTTPS']) || ($_SERVER['SERVER_PORT'] ?? 80) == 443) ? 'checked' : '' ?>>
              Public endpoint uses HTTPS/TLS (uncheck for plain-HTTP testing, e.g. a local/dev URL)
            </label>

            <hr>

            <label>Admin username</label>
            <input type="text" name="admin_username" value="admin">

            <label>Admin password</label>
            <input type="password" name="admin_password" required minlength="6">

            <button class="btn" type="submit">Install</button>
          </form>
        <?php endif; ?>
      </div>
    </div>
    </body>
    </html>
    <?php
    exit;
}

// ---------- Installed but not logged in ----------
if (empty($_SESSION['nrv_logged_in'])) {
    $loginError = null;
    $rlFile = ($cfg['paths']['base_dir'] ?? __DIR__ . '/bin') . '/.login_rl.json';
    $rlAll = json_decode((string)@file_get_contents($rlFile), true) ?: [];
    $rlIp = $_SERVER['REMOTE_ADDR'] ?? 'cli';
    $rl = $rlAll[$rlIp] ?? ['fails' => 0, 'until' => 0];
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($rl['until'] ?? 0) > time()) {
        $loginError = 'تلاش‌های ناموفق زیاد بوده؛ چند دقیقه صبر کن و دوباره امتحان کن.';
    } elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $u = $_POST['username'] ?? '';
        $p = $_POST['password'] ?? '';
        if (isset($_SESSION['nrv_captcha_code'])) {
            $captchaOk = isset($_POST['captcha']) && hash_equals($_SESSION['nrv_captcha_code'], strtoupper(trim((string)$_POST['captcha'])));
        } else {
            $captchaOk = isset($_SESSION['nrv_captcha_answer'], $_POST['captcha'])
                && (int)$_POST['captcha'] === (int)$_SESSION['nrv_captcha_answer'];
        }
        if (!nrv_csrf_valid()) {
            $loginError = 'نشستت منقضی شده — دوباره تلاش کن.';
        } elseif (!$captchaOk) {
            $loginError = 'کد امنیتی اشتباه است.';
        } elseif ($u === $cfg['admin_username'] && password_verify($p, $cfg['admin_password_hash'])) {
            unset($rlAll[$rlIp]); @file_put_contents($rlFile, json_encode($rlAll), LOCK_EX);
            unset($_SESSION['nrv_captcha_answer'], $_SESSION['nrv_captcha_code']);
            session_regenerate_id(true);
            $_SESSION['nrv_logged_in'] = true;
            $_SESSION['nrv_last_healthcheck'] = nrv_run_login_healthcheck($cfg);
            header('Location: ' . basename(__FILE__));
            exit;
        } else {
            $rl['fails'] = (int)($rl['fails'] ?? 0) + 1;
            if ($rl['fails'] >= 7) { $rl['until'] = time() + 300; $rl['fails'] = 0; }
            $rlAll[$rlIp] = $rl;
            if (count($rlAll) > 200) $rlAll = array_slice($rlAll, -200, null, true);
            @file_put_contents($rlFile, json_encode($rlAll), LOCK_EX);
            $loginError = 'نام کاربری یا رمز اشتباه است.';
        }
    }
    // A fresh challenge every render (including after a failed attempt) so a
    // captured/replayed answer can't be reused — a self-hosted image CAPTCHA
    // (no external service dependency, works even on heavily-censored
    // networks where a third-party CAPTCHA might not load), falling back to
    // a simple arithmetic question only if this host's PHP has no GD.
    $useImageCaptcha = nrv_captcha_available();
    if ($useImageCaptcha) {
        $captchaCode = nrv_captcha_generate_code();
        $_SESSION['nrv_captcha_code'] = $captchaCode;
        unset($_SESSION['nrv_captcha_answer']);
        $captchaImageUri = nrv_captcha_image_data_uri($captchaCode);
    } else {
        $captchaA = random_int(1, 9);
        $captchaB = random_int(1, 9);
        $_SESSION['nrv_captcha_answer'] = $captchaA + $captchaB;
        unset($_SESSION['nrv_captcha_code']);
    }
    ?>
    <!DOCTYPE html>
    <html lang="fa" dir="rtl">
    <head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Parsa VPN — ورود</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700;800&display=swap" media="print" onload="this.media='all'">
    <style><?php include __DIR__ . '/_nrv_style_inline.css.php'; ?></style>
    </head>
    <body>
    <div class="orb orb-1"></div><div class="orb orb-2"></div>
    <div class="setup-wrap">
      <div class="setup-card">
        <div class="logo-badge">⚡</div>
        <h1>Parsa VPN</h1>
        <div class="subtitle">ورود به پنل مدیریت</div>
        <?php if ($loginError): ?><div class="alert bad"><?= htmlspecialchars($loginError) ?></div><?php endif; ?>
        <form method="post">
          <?= nrv_csrf_field() ?>
          <label>نام کاربری</label>
          <input type="text" name="username" required autocomplete="username">
          <label>رمز عبور</label>
          <div class="pass-wrap">
            <input type="password" name="password" id="login-password" required autocomplete="current-password">
            <button type="button" class="eye" onclick="var i=document.getElementById('login-password');i.type=i.type==='password'?'text':'password';" aria-label="نمایش رمز">👁</button>
          </div>
          <?php if ($useImageCaptcha): ?>
            <label>کد امنیتی زیر را وارد کن</label>
            <img src="<?= $captchaImageUri ?>" alt="Verification code" width="160" height="52" style="display:block;border-radius:8px;margin-bottom:8px;">
            <input type="text" name="captcha" autocomplete="off" maxlength="8" style="text-transform:uppercase;" required>
          <?php else: ?>
            <label><?= $captchaA ?> + <?= $captchaB ?> = ?</label>
            <input type="text" name="captcha" inputmode="numeric" autocomplete="off" required>
          <?php endif; ?>
          <button class="btn" type="submit">ورود</button>
        </form>
      </div>
    </div>
    </body>
    </html>
    <?php
    exit;
}

// Every authenticated page load gets a cheap, rate-limited liveness check —
// this is what makes a dead Xray/daemon process self-heal without an admin
// noticing and manually clicking Restart.
if ($_SERVER['REQUEST_METHOD'] === 'GET') session_write_close(); // release lock; refreshes never queue
// watchdog runs in cron/login/settings only, not every page load

// ============================================================
// AUTHENTICATED ACTIONS (POST)
// ============================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['nrv_action'])) {
    $action = $_POST['nrv_action'];

    if (!nrv_csrf_valid()) {
        $_SESSION['nrv_flash_error'] = 'Your session expired — please try the action again.';
        header('Location: ?page=' . ($_GET['page'] ?? 'dashboard'));
        exit;
    }

    if ($action === 'create_user') {
        $name = trim($_POST['name'] ?: ('user_' . substr(md5(uniqid()), 0, 5)));
        $limitGb = max(0, (float)($_POST['limit_gb'] ?? 0));
        $expire = trim((string)($_POST['expire'] ?? ''));
        if ($expire !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $expire)) $expire = '';
        $cfg = nrv_update_config(function (&$c) use ($name, $limitGb, $expire) {
            $c['users'][] = [
                'id' => nrv_uuid(), 'name' => $name, 'enabled' => true,
                'created' => date('c'), 'limit_gb' => $limitGb, 'expire' => $expire,
                'sub_token' => bin2hex(random_bytes(16)),
                'stats' => ['up' => 0, 'down' => 0, 'last_up' => 0, 'last_down' => 0],
            ];
            return true;
        }) ?? $cfg;
        nrv_apply_users_and_restart($cfg);
        header('Location: ?page=users&created=1');
        exit;
    }

    if ($action === 'edit_user') {
        $id = $_POST['id'];
        $expire = trim((string)($_POST['expire'] ?? ''));
        if ($expire !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $expire)) $expire = '';
        foreach ($cfg['users'] as &$u) {
            if ($u['id'] === $id) {
                $u['name'] = trim($_POST['name']) ?: $u['name'];
                if (isset($_POST['limit_gb'])) $u['limit_gb'] = max(0, (float)$_POST['limit_gb']);
                if (isset($_POST['expire'])) $u['expire'] = $expire;
                break;
            }
        }
        unset($u);
        nrv_save_config($cfg);
        // Quota/expiry changes can move the user in or out of the active set.
        nrv_apply_users_and_restart($cfg);
        if (($_POST['return_to'] ?? '') === 'user') {
            header('Location: ?page=user&id=' . urlencode($id));
        } else {
            header('Location: ?page=users&updated=1');
        }
        exit;
    }

    if ($action === 'toggle_user') {
        $id = $_POST['id'];
        foreach ($cfg['users'] as &$u) {
            if ($u['id'] === $id) { $u['enabled'] = !($u['enabled'] ?? true); break; }
        }
        unset($u);
        nrv_save_config($cfg);
        nrv_apply_users_and_restart($cfg);
        if (($_POST['return_to'] ?? '') === 'user') {
            header('Location: ?page=user&id=' . urlencode($id));
        } else {
            header('Location: ?page=users&toggled=1');
        }
        exit;
    }

    if ($action === 'regenerate_uuid') {
        $id = $_POST['id'];
        nrvp_sync_stats($cfg, true, false);
        $newId = $id;
        foreach ($cfg['users'] as &$u) {
            if ($u['id'] === $id) {
                $u['id'] = nrv_uuid();
                $newId = $u['id'];
                // New UUID starts with fresh Xray counters; totals are kept.
                $u['stats']['last_up'] = 0;
                $u['stats']['last_down'] = 0;
                break;
            }
        }
        unset($u);
        nrv_save_config($cfg);
        nrv_apply_users_and_restart($cfg);
        if (($_POST['return_to'] ?? '') === 'user') {
            header('Location: ?page=user&id=' . urlencode($newId));
        } else {
            header('Location: ?page=users&regenerated=1');
        }
        exit;
    }

    if ($action === 'reset_usage') {
        $id = $_POST['id'];
        nrvp_sync_stats($cfg, true, false);
        foreach ($cfg['users'] as &$u) {
            if ($u['id'] === $id) {
                // Zero totals but keep last_* so live counters are not
                // counted again on the next sync.
                $u['stats']['up'] = 0;
                $u['stats']['down'] = 0;
                break;
            }
        }
        unset($u);
        nrv_save_config($cfg);
        // A quota-exhausted user becomes active again.
        nrv_apply_users_and_restart($cfg);
        $_SESSION['nrv_flash_info'] = 'مصرف کاربر صفر شد.';
        header('Location: ?page=user&id=' . urlencode($id));
        exit;
    }

    if ($action === 'regen_sub') {
        $id = $_POST['id'];
        foreach ($cfg['users'] as &$u) {
            if ($u['id'] === $id) { $u['sub_token'] = bin2hex(random_bytes(16)); break; }
        }
        unset($u);
        nrv_save_config($cfg);
        $_SESSION['nrv_flash_info'] = 'لینک اشتراک جدید ساخته شد؛ لینک قبلی دیگر کار نمی‌کند.';
        header('Location: ?page=user&id=' . urlencode($id));
        exit;
    }

    if ($action === 'enforce_now') {
        nrvp_sync_stats($cfg, true, true);
        $_SESSION['nrv_flash_info'] = 'مصرف همگام و محدودیت‌های حجم/انقضا اعمال شد.';
        header('Location: ?page=' . (($_GET['page'] ?? 'dashboard') === 'settings' ? 'settings' : 'dashboard'));
        exit;
    }

    if ($action === 'change_admin') {
        $current = (string)($_POST['current_password'] ?? '');
        $newPass = (string)($_POST['new_password'] ?? '');
        $newPass2 = (string)($_POST['new_password2'] ?? '');
        $newUser = trim((string)($_POST['new_username'] ?? ''));
        if (!password_verify($current, $cfg['admin_password_hash'])) {
            $_SESSION['nrv_flash_error'] = 'رمز فعلی اشتباه است.';
        } elseif (strlen($newPass) < 8) {
            $_SESSION['nrv_flash_error'] = 'رمز جدید باید حداقل ۸ کاراکتر باشد.';
        } elseif (!hash_equals($newPass, $newPass2)) {
            $_SESSION['nrv_flash_error'] = 'رمز جدید و تکرارش یکی نیستند.';
        } else {
            if ($newUser !== '') $cfg['admin_username'] = $newUser;
            $cfg['admin_password_hash'] = password_hash($newPass, PASSWORD_DEFAULT);
            nrv_save_config($cfg);
            $_SESSION['nrv_flash_info'] = 'رمز مدیر عوض شد.';
        }
        header('Location: ?page=settings');
        exit;
    }

    if ($action === 'import_users') {
        $data = json_decode((string)($_POST['import_json'] ?? ''), true);
        $list = $data['users'] ?? (is_array($data) ? $data : null);
        if (!is_array($list)) {
            $_SESSION['nrv_flash_error'] = 'JSON نامعتبر است.';
        } else {
            $existing = array_column($cfg['users'], 'id');
            $added = 0;
            foreach ($list as $u) {
                if (empty($u['id']) || empty($u['name']) || in_array($u['id'], $existing, true)) continue;
                if (!preg_match('/^[0-9a-fA-F-]{36}$/', (string)$u['id'])) continue;
                if (!empty($u['sub_token']) && !preg_match('/^[0-9a-f]{32}$/', (string)$u['sub_token'])) $u['sub_token'] = bin2hex(random_bytes(16));
                if (!empty($u['expire']) && !preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)$u['expire'])) $u['expire'] = '';
                $u['limit_gb'] = max(0, (float)($u['limit_gb'] ?? 0));
                $cfg['users'][] = [
                    'id' => $u['id'], 'name' => $u['name'], 'enabled' => $u['enabled'] ?? true,
                    'created' => $u['created'] ?? date('Y-m-d'), 'limit_gb' => $u['limit_gb'] ?? 0,
                    'expire' => $u['expire'] ?? '', 'sub_token' => $u['sub_token'] ?? bin2hex(random_bytes(16)),
                    'stats' => $u['stats'] ?? ['up'=>0,'down'=>0,'last_up'=>0,'last_down'=>0],
                ];
                $added++;
            }
            nrv_save_config($cfg);
            if (function_exists('nrvp_sync_stats')) nrvp_sync_stats($cfg, true);
            $_SESSION['nrv_flash_info'] = $added . ' کاربر وارد شد.';
        }
        header('Location: ?page=settings'); exit;
    }
    if ($action === 'clear_logs') {
        foreach (['xray.log','daemon.log','proxy-debug.log','watchdog.log'] as $lf) {
            @file_put_contents($cfg['paths']['base_dir'] . '/' . $lf, '');
        }
        $_SESSION['nrv_flash_info'] = 'لاگ‌ها پاک شدند.';
        header('Location: ?page=settings'); exit;
    }
    if ($action === 'export_users') {
        $export = [
            'exported_at' => date('c'),
            'panel' => 'Parsa VPN (NoRoot)',
            'public_host' => $cfg['xray']['public_host'] ?? null,
            'users' => array_map(function ($u) {
                return [
                    'id' => $u['id'],
                    'name' => $u['name'],
                    'enabled' => $u['enabled'] ?? true,
                    'created' => $u['created'] ?? null,
                    'limit_gb' => $u['limit_gb'] ?? 0,
                    'expire' => $u['expire'] ?? '',
                    'sub_token' => $u['sub_token'] ?? '',
                    'stats' => $u['stats'] ?? null,
                ];
            }, $cfg['users']),
        ];
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="parsa-vpn-users-' . date('Ymd-His') . '.json"');
        header('Cache-Control: no-store');
        echo json_encode($export, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    if ($action === 'update_warp') {
        $enabled = !empty($_POST['warp_enabled']);
        $jsonText = trim((string)($_POST['warp_json'] ?? ''));
        $outbound = $cfg['warp']['outbound'] ?? null;
        $error = null;
        if ($jsonText !== '') {
            $decoded = json_decode($jsonText, true);
            if (!is_array($decoded)) {
                $error = 'JSON واردشده معتبر نیست.';
            } elseif (($decoded['protocol'] ?? '') !== 'wireguard') {
                $error = 'فقط outbound از نوع wireguard قبول است.';
            } elseif (empty($decoded['settings']['secretKey']) || empty($decoded['settings']['address']) || empty($decoded['settings']['peers'][0]['publicKey']) || empty($decoded['settings']['peers'][0]['endpoint'])) {
                $error = 'کانفیگ WARP ناقص است: secretKey و address و peers (publicKey + endpoint) لازم‌اند.';
            } else {
                $outbound = $decoded;
            }
        }
        if ($error === null && $enabled && !is_array($outbound)) {
            $error = 'برای فعال کردن WARP اول کانفیگش را بچسبان.';
        }
        if ($error !== null) {
            $_SESSION['nrv_flash_error'] = $error;
            header('Location: ?page=settings');
            exit;
        }
        // Validate with Xray itself before committing: build the would-be
        // config, run `xray run -test`, restore the old file on failure.
        $testCfg = $cfg;
        $testCfg['warp'] = ['enabled' => $enabled, 'outbound' => $outbound];
        $configFile = $cfg['paths']['xray_config'];
        $oldConfigJson = @file_get_contents($configFile);
        nrv_build_xray_config($testCfg);
        $testOk = true;
        $testOut = '';
        if (nrv_exec_available() && is_executable($cfg['paths']['xray_bin'])) {
            $out = [];
            $code = 1;
            @exec('GOMAXPROCS=1 ' . escapeshellarg($cfg['paths']['xray_bin']) . ' run -test -config ' . escapeshellarg($configFile) . ' 2>&1', $out, $code);
            $testOk = ($code === 0);
            $testOut = trim(implode(' ', $out));
        }
        if (!$testOk) {
            if ($oldConfigJson !== false) file_put_contents($configFile, $oldConfigJson);
            $_SESSION['nrv_flash_error'] = 'Xray این کانفیگ WARP را قبول نکرد؛ چیزی عوض نشد. ' . substr($testOut, -300);
            header('Location: ?page=settings');
            exit;
        }
        $cfg['warp'] = ['enabled' => $enabled, 'outbound' => $outbound];
        nrv_save_config($cfg);
        nrvp_sync_stats($cfg, true, false);
        $restarted = nrv_xray_restart($cfg);
        if ($restarted) {
            $_SESSION['nrv_flash_info'] = $enabled ? 'WARP فعال شد و Xray ری‌استارت شد.' : 'WARP غیرفعال شد و Xray ری‌استارت شد.';
        } else {
            $_SESSION['nrv_flash_error'] = 'تنظیم WARP ذخیره شد ولی Xray بالا نیامد: ' . nrv_xray_last_error();
        }
        header('Location: ?page=settings');
        exit;
    }


    if ($action === 'warp_auto') {
        // Fetch WARP automatically (register like warp-wg) but do NOT apply
        // yet: show the generated JSON in the paste box so the user can see
        // exactly what was received, then they press save/apply themselves.
        $gen = nrvp_warp_auto_generate();
        if (!empty($gen['error'])) {
            $_SESSION['nrv_flash_error'] = $gen['error'];
        } else {
            $_SESSION['nrv_warp_fetched_json'] = json_encode($gen['outbound'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            $_SESSION['nrv_flash_info'] = 'کانفیگ WARP دریافت شد و در کادر زیر قرار گرفت. بررسی‌اش کن و برای فعال‌سازی «ذخیره و اعمال WARP» را بزن.';
        }
        header('Location: ?page=settings#warp');
        exit;
    }

    if ($action === 'warp_delete') {
        // Remove WARP entirely: clear stored outbound, disable, restart.
        [$ok, $msg] = nrvp_apply_warp($cfg, false, null);
        $_SESSION[$ok ? 'nrv_flash_info' : 'nrv_flash_error'] = $ok
            ? 'WARP حذف شد. خروجی تونل مستقیم از سرور است.'
            : $msg;
        header('Location: ?page=settings');
        exit;
    }

    if ($action === 'delete_user') {
        $id = $_POST['id'];
        $cfg['users'] = array_values(array_filter($cfg['users'], fn($u) => $u['id'] !== $id));
        nrv_save_config($cfg);
        nrv_apply_users_and_restart($cfg);
        header('Location: ?page=users&deleted=1');
        exit;
    }

    if ($action === 'xray_start') {
        nrv_watchdog_reset($cfg);
        if (!nrv_xray_start($cfg)) $_SESSION['nrv_flash_error'] = nrv_xray_last_error();
        header('Location: ?page=settings');
        exit;
    }
    if ($action === 'xray_stop') { nrv_xray_stop($cfg); header('Location: ?page=settings'); exit; }
    if ($action === 'xray_restart') {
        nrv_watchdog_reset($cfg);
        if (!nrv_xray_restart($cfg)) $_SESSION['nrv_flash_error'] = nrv_xray_last_error();
        header('Location: ?page=settings');
        exit;
    }
    if ($action === 'rebuild_config') {
        nrv_watchdog_reset($cfg);
        nrv_apply_users_and_restart($cfg);
        $r = nrv_daemon_restart($cfg);
        if (!$r['ok']) $_SESSION['nrv_flash_error'] = $r['error'];
        header('Location: ?page=settings&rebuilt=1');
        exit;
    }
    if ($action === 'daemon_start') {
        nrv_watchdog_reset($cfg);
        $r = nrv_daemon_start($cfg);
        if (!$r['ok']) $_SESSION['nrv_flash_error'] = $r['error'];
        header('Location: ?page=settings');
        exit;
    }
    if ($action === 'daemon_stop') { nrv_daemon_stop($cfg); header('Location: ?page=settings'); exit; }
    if ($action === 'daemon_restart') {
        nrv_watchdog_reset($cfg);
        $r = nrv_daemon_restart($cfg);
        if (!$r['ok']) $_SESSION['nrv_flash_error'] = $r['error'];
        header('Location: ?page=settings');
        exit;
    }

    if ($action === 'force_cleanup') {
        nrv_watchdog_reset($cfg);
        $r = nrv_force_cleanup_stray_processes($cfg);
        if ($r['ok']) {
            $_SESSION['nrv_flash_info'] = 'Cleanup ran. ' . (empty($r['output']) ? 'No matching stray processes found.' : implode(' ', $r['output']));
        } else {
            $_SESSION['nrv_flash_error'] = $r['error'];
        }
        header('Location: ?page=settings&cleanup=1');
        exit;
    }

    if ($action === 'run_network_diagnostics') {
        $_SESSION['nrv_network_diag'] = nrv_run_network_diagnostics();
        header('Location: ?page=settings&diag=1');
        exit;
    }

    if ($action === 'update_xmux') {
        $cfg['xray']['xmux_max_concurrency'] = max(1, min(20, (int)$_POST['max_concurrency']));
        $cfg['xray']['xmux_max_connections'] = max(1, min(20, (int)$_POST['max_connections']));
        nrv_save_config($cfg);
        nrv_apply_users_and_restart($cfg);
        header('Location: ?page=settings&xmux_updated=1');
        exit;
    }

    if ($action === 'update_tls') {
        $cfg['xray']['public_tls'] = !empty($_POST['public_tls']);
        nrv_save_config($cfg);
        header('Location: ?page=settings&tls_updated=1');
        exit;
    }
}

// ============================================================
// DASHBOARD LAYOUT (Parsa VPN theme, Persian RTL)
// ============================================================
// stats synced by cron every 5min; dashboard never spawns xray
$page = $_GET['page'] ?? 'dashboard';
$xrayPid = nrv_xray_pid($cfg);
$daemonPid = nrv_daemon_pid($cfg);
$nrvNewVersion = nrv_update_available();
$totalUsers = count($cfg['users']);
$activeUsers = 0; $unlimitedUsers = 0; $totalUsed = 0;
foreach ($cfg['users'] as $u) {
    if (nrvp_is_active($u)) $activeUsers++;
    if (nrvp_limit_bytes($u) === 0) $unlimitedUsers++;
    $totalUsed += nrvp_used_bytes($u);
}
?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Parsa VPN — پنل مدیریت</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700;800&display=swap" media="print" onload="this.media='all'">
<style><?php include __DIR__ . '/_nrv_style_inline.css.php'; ?></style>
</head>
<body>
<div class="orb orb-1"></div><div class="orb orb-2"></div>
<div class="mobile-topbar">
  <div class="brand">⚡ Parsa VPN</div>
  <nav>
    <a href="?page=dashboard" class="<?= $page === 'dashboard' ? 'active' : '' ?>">داشبورد</a>
    <a href="?page=users" class="<?= $page === 'users' || $page === 'user' ? 'active' : '' ?>">کاربران</a>
    <a href="?page=settings" class="<?= $page === 'settings' ? 'active' : '' ?>">تنظیمات</a>
    <form method="post" class="logout-form"><?= nrv_csrf_field() ?><input type="hidden" name="nrv_action" value="logout"><button type="submit" class="logout">خروج</button></form>
  </nav>
</div>
<div class="app">
  <aside class="sidebar">
    <div class="brand">⚡ Parsa VPN</div>
    <div class="version-row">
      <span class="version-tag">NoRoot v<?= NRV_VERSION ?></span>
      <?php if ($nrvNewVersion): ?>
        <a class="update-badge" href="https://github.com/<?= NRV_UPDATE_REPO ?>/releases" target="_blank" rel="noopener">نسخه <?= htmlspecialchars($nrvNewVersion) ?> موجود است</a>
      <?php endif; ?>
    </div>
    <nav>
      <a href="?page=dashboard" class="<?= $page === 'dashboard' ? 'active' : '' ?>"><span class="icon">●</span> داشبورد</a>
      <a href="?page=users" class="<?= $page === 'users' || $page === 'user' ? 'active' : '' ?>"><span class="icon">○</span> کاربران</a>
      <a href="?page=settings" class="<?= $page === 'settings' ? 'active' : '' ?>"><span class="icon">⚙</span> تنظیمات</a>
      <form method="post" class="logout-form"><?= nrv_csrf_field() ?><input type="hidden" name="nrv_action" value="logout"><button type="submit" class="logout"><span class="icon">✕</span> خروج</button></form>
    </nav>
  </aside>

  <main class="content">
    <?php if (!empty($_SESSION['nrv_flash_error'])): ?>
      <div class="alert bad"><?= htmlspecialchars($_SESSION['nrv_flash_error']) ?></div>
      <?php unset($_SESSION['nrv_flash_error']); ?>
    <?php endif; ?>
    <?php if (!empty($_SESSION['nrv_flash_info'])): ?>
      <div class="alert good"><?= htmlspecialchars($_SESSION['nrv_flash_info']) ?></div>
      <?php unset($_SESSION['nrv_flash_info']); ?>
    <?php endif; ?>

    <?php if ($page === 'dashboard'): ?>
      <h1>داشبورد مدیریت</h1>
      <?php if (!empty($_SESSION['nrv_last_healthcheck'])): ?>
        <?php $hc = $_SESSION['nrv_last_healthcheck']; unset($_SESSION['nrv_last_healthcheck']); ?>
        <?php if (!empty($hc['repairs'])): ?>
          <div class="alert good">بررسی هنگام ورود: <?= count($hc['repairs']) ?> مورد تعمیر شد — <?= htmlspecialchars(implode('; ', $hc['repairs'])) ?></div>
        <?php endif; ?>
        <?php if (!$hc['xray_ok'] || !$hc['daemon_ok']): ?>
          <div class="alert bad"><?= !$hc['xray_ok'] ? 'Xray در حال اجرا نیست. ' : '' ?><?= !$hc['daemon_ok'] ? 'Daemon در حال اجرا نیست.' : '' ?> از تنظیمات دستی روشنش کن.</div>
        <?php endif; ?>
        <?php foreach ($hc['warnings'] ?? [] as $w): ?>
          <div class="alert bad"><?= htmlspecialchars($w) ?></div>
        <?php endforeach; ?>
      <?php endif; ?>

      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">کل کاربرها</div><div class="stat-value"><?= $totalUsers ?></div></div>
        <div class="stat-card"><div class="stat-label">کاربر فعال</div><div class="stat-value"><?= $activeUsers ?></div></div>
        <div class="stat-card"><div class="stat-label">مجموع مصرف</div><div class="stat-value"><?= nrvp_fmt_gb($totalUsed) ?> <small>GB</small></div></div>
        <div class="stat-card"><div class="stat-label">کاربر نامحدود</div><div class="stat-value"><?= $unlimitedUsers ?></div></div>
      </div>

      <div class="stat-grid sys">
        <?php
        $cpu = nrv_cpu_percent(); $mem = nrv_mem_percent(); $disk = nrv_disk_percent(NRV_DIR);
        foreach ([['CPU', $cpu], ['حافظه', $mem], ['دیسک', $disk]] as [$label, $val]):
        ?>
        <div class="stat-card">
          <div class="stat-label"><?= $label ?></div>
          <div class="stat-value"><?= $val === null ? '—' : $val . '٪' ?></div>
          <div class="stat-bar"><div class="stat-bar-fill" style="width: <?= $val ?? 0 ?>%"></div></div>
        </div>
        <?php endforeach; ?>
      </div>

      <div class="panel-box">
        <h2>وضعیت سرویس</h2>
        <p>Xray: <?= $xrayPid !== null ? '<span class="badge ok status-pill">در حال اجرا</span> (PID ' . ($xrayPid ?: 'نامشخص') . ')' : '<span class="badge fail">متوقف</span>' ?></p>
        <p>Daemon: <?= $daemonPid !== null ? '<span class="badge ok status-pill">در حال اجرا</span> (PID ' . ($daemonPid ?: 'نامشخص') . ')' : '<span class="badge fail">متوقف — اتصال‌ها کار نمی‌کنند</span>' ?></p>
        <p>نقطه اتصال عمومی: <code><?= htmlspecialchars($cfg['xray']['public_host']) ?>:<?= $cfg['xray']['public_port'] ?></code>
        <?php if (!empty($cfg['warp']['enabled'])): ?> · خروجی: <span class="badge warn">WARP</span><?php endif; ?></p>
        <form method="post" style="display:inline">
          <input type="hidden" name="nrv_action" value="enforce_now"><?= nrv_csrf_field() ?>
          <button class="btn small" type="submit">همگام‌سازی مصرف و اعمال محدودیت‌ها</button>
        </form>
      </div>

      <?php nrvp_render_add_user_form(); ?>

      <div class="panel-box">
        <h2>کاربران</h2>
        <input type="text" class="search-box" placeholder="جستجوی کاربر…" oninput="filterUsers(this.value)">
        <?php nrvp_render_users_table($cfg); ?>
      </div>
      <?php nrvp_render_user_modals($cfg); ?>

    <?php elseif ($page === 'users'): ?>
      <h1>کاربران</h1>
      <?php if (isset($_GET['created'])): ?><div class="alert good">کاربر ساخته شد.</div><?php endif; ?>
      <?php if (isset($_GET['deleted'])): ?><div class="alert good">کاربر حذف شد.</div><?php endif; ?>
      <?php if (isset($_GET['updated'])): ?><div class="alert good">کاربر به‌روزرسانی شد.</div><?php endif; ?>
      <?php if (isset($_GET['toggled'])): ?><div class="alert good">وضعیت کاربر عوض شد.</div><?php endif; ?>
      <?php if (isset($_GET['regenerated'])): ?><div class="alert good">UUID جدید ساخته شد — کانفیگ قبلی کاربر دیگر کار نمی‌کند؛ جدید را برایش بفرست.</div><?php endif; ?>
      <?php nrvp_render_add_user_form(); ?>
      <div class="panel-box">
        <h2>همه کاربران</h2>
        <input type="text" class="search-box" placeholder="جستجوی کاربر…" oninput="filterUsers(this.value)">
        <?php nrvp_render_users_table($cfg); ?>
      </div>
      <?php nrvp_render_user_modals($cfg); ?>

    <?php elseif ($page === 'user'): ?>
      <?php $u = nrvp_find_user_by_id($cfg, $_GET['id'] ?? ''); ?>
      <?php if ($u === null): ?>
        <h1>کاربر پیدا نشد</h1>
        <p class="muted">چنین کاربری وجود ندارد. <a href="?page=users">برگرد به کاربران</a></p>
      <?php else:
        [$statusKey, $statusLabel] = nrvp_status($u);
        $used = nrvp_used_bytes($u); $limit = nrvp_limit_bytes($u);
        $remain = nrvp_remain_bytes($u); $days = nrvp_days_left($u);
        $percent = nrvp_usage_percent($u); $enabled = $u['enabled'] ?? true;
      ?>
      <div class="user-head">
        <div class="avatar big"><?= htmlspecialchars(nrvp_avatar_letter($u['name'])) ?></div>
        <div>
          <h1><?= htmlspecialchars($u['name']) ?></h1>
          <code><?= htmlspecialchars(substr($u['id'], 0, 13)) ?>…</code>
          <span class="badge <?= $statusKey === 'active' ? 'ok' : 'fail' ?> status-pill"><?= htmlspecialchars($statusLabel) ?></span>
        </div>
      </div>

      <div class="info-grid">
        <div class="info-box"><div class="info-label">مصرف فعلی</div><div class="info-value"><?= nrvp_fmt_bytes($used) ?></div>
          <div class="usage-text">آپلود <?= nrvp_fmt_bytes($u['stats']['up']) ?> · دانلود <?= nrvp_fmt_bytes($u['stats']['down']) ?></div></div>
        <div class="info-box"><div class="info-label">محدودیت حجم</div><div class="info-value"><?= $limit === 0 ? 'نامحدود' : nrvp_fmt_bytes($limit) ?></div>
          <?php if ($limit > 0): ?><div class="usage-bar"><div class="usage-fill <?= $percent >= 90 ? 'danger' : '' ?>" style="width: <?= $percent ?>%"></div></div>
          <div class="usage-text"><?= $percent ?>٪ مصرف · <?= nrvp_fmt_bytes($remain) ?> مانده</div><?php endif; ?></div>
        <div class="info-box"><div class="info-label">تاریخ انقضا</div><div class="info-value"><?= !empty($u['expire']) ? htmlspecialchars($u['expire']) : 'نامحدود' ?></div>
          <?php if ($days !== null): ?><div class="usage-text"><?= $days >= 0 ? $days . ' روز مانده' : 'گذشته' ?></div><?php endif; ?></div>
        <div class="info-box"><div class="info-label">UUID</div><div class="info-value" style="font-size:12px;"><code><?= htmlspecialchars($u['id']) ?></code></div></div>
      </div>

      <div class="panel-box gradient-border">
        <h2>اشتراک کاربر</h2>
        <label>لینک اشتراک (Subscription)</label>
        <div class="copy-row">
          <input type="text" id="user-sub" readonly value="<?= htmlspecialchars(nrvp_sub_url($cfg, $u)) ?>">
          <button class="btn small" onclick="nrvCopy('user-sub', this)">کپی</button>
        </div>
        <label>لینک صفحه شخصی کاربر (پورتال)</label>
        <div class="copy-row">
          <input type="text" id="user-portal" readonly value="<?= htmlspecialchars(nrvp_portal_url($cfg, $u)) ?>">
          <button class="btn small" onclick="nrvCopy('user-portal', this)">کپی</button>
        </div>
        <p class="muted" style="margin-top:12px;">لینک اشتراک را در v2rayNG / v2rayN / Streisand به‌عنوان Subscription اضافه کن؛ همه کانفیگ‌ها با مصرف و انقضای به‌روز می‌آیند و هر ۱۲ ساعت خودکار آپدیت می‌شوند.</p>
        <div style="text-align:center;margin:16px 0;"><?= nrvp_qr_svg(nrvp_sub_url($cfg, $u), 220) ?></div>
        <button class="btn small" onclick="nrvShowConfig('<?= htmlspecialchars(addslashes($u['id'])) ?>')">نمایش همه کانفیگ‌ها</button>
      </div>

      <div class="panel-box">
        <h2>ویرایش کاربر</h2>
        <form method="post">
          <input type="hidden" name="nrv_action" value="edit_user"><?= nrv_csrf_field() ?>
          <input type="hidden" name="id" value="<?= htmlspecialchars($u['id']) ?>">
          <input type="hidden" name="return_to" value="user">
          <div class="form-grid">
            <div><label>نام</label><input type="text" name="name" value="<?= htmlspecialchars($u['name']) ?>" required></div>
            <div><label>حجم GB (۰ = نامحدود)</label><input type="number" name="limit_gb" min="0" step="any" value="<?= htmlspecialchars((string)($u['limit_gb'] ?? 0)) ?>"></div>
            <div><label>تاریخ انقضا</label><input type="date" name="expire" value="<?= htmlspecialchars((string)($u['expire'] ?? '')) ?>"></div>
          </div>
          <button class="btn" type="submit">ذخیره تغییرات</button>
        </form>
      </div>

      <div class="panel-box">
        <h2>عملیات</h2>
        <form method="post" style="display:inline">
          <input type="hidden" name="nrv_action" value="toggle_user"><?= nrv_csrf_field() ?>
          <input type="hidden" name="id" value="<?= htmlspecialchars($u['id']) ?>">
          <input type="hidden" name="return_to" value="user">
          <button class="btn small ghost" type="submit"><?= $enabled ? 'غیرفعال کردن' : 'فعال کردن' ?></button>
        </form>
        <form method="post" style="display:inline" data-confirm="مصرف این کاربر صفر شود؟">
          <input type="hidden" name="nrv_action" value="reset_usage"><?= nrv_csrf_field() ?>
          <input type="hidden" name="id" value="<?= htmlspecialchars($u['id']) ?>">
          <button class="btn small ghost" type="submit">صفر کردن مصرف</button>
        </form>
        <form method="post" style="display:inline" data-confirm="لینک اشتراک و پورتال قبلی باطل می‌شوند. ادامه می‌دهی؟">
          <input type="hidden" name="nrv_action" value="regen_sub"><?= nrv_csrf_field() ?>
          <input type="hidden" name="id" value="<?= htmlspecialchars($u['id']) ?>">
          <button class="btn small ghost" type="submit">ساخت لینک اشتراک جدید</button>
        </form>
        <form method="post" style="display:inline" data-confirm="کانفیگ فعلی کاربر همه‌جا باطل می‌شود. ادامه می‌دهی؟">
          <input type="hidden" name="nrv_action" value="regenerate_uuid"><?= nrv_csrf_field() ?>
          <input type="hidden" name="id" value="<?= htmlspecialchars($u['id']) ?>">
          <input type="hidden" name="return_to" value="user">
          <button class="btn small danger" type="submit">ساخت UUID جدید</button>
        </form>
        <form method="post" style="display:inline" data-confirm="این کاربر برای همیشه حذف شود؟">
          <input type="hidden" name="nrv_action" value="delete_user"><?= nrv_csrf_field() ?>
          <input type="hidden" name="id" value="<?= htmlspecialchars($u['id']) ?>">
          <button class="btn small danger" type="submit">حذف کاربر</button>
        </form>
      </div>
      <?php nrvp_render_user_modals($cfg); ?>
      <?php endif; ?>

    <?php elseif ($page === 'settings'): ?>
      <h1>تنظیمات</h1>
      <?php $procCtlAvailable = nrv_process_control_available(); ?>
      <div class="panel-box">
        <h2>کنترل Xray</h2>
        <p>وضعیت: <?= $xrayPid !== null ? '<span class="badge ok status-pill">در حال اجرا</span> (PID ' . ($xrayPid ?: 'نامشخص') . ')' : '<span class="badge fail">متوقف</span>' ?></p>
        <?php if (!$procCtlAvailable): ?>
          <div class="alert bad">نه exec() و نه proc_open() روی این هاست فعال نیست — دکمه‌ها غیرفعال‌اند. دستی روشنش کن: <code><?= htmlspecialchars($cfg['paths']['xray_bin']) ?> run -config <?= htmlspecialchars($cfg['paths']['xray_config']) ?></code></div>
        <?php endif; ?>
        <form method="post" style="display:inline"><input type="hidden" name="nrv_action" value="xray_start"><?= nrv_csrf_field() ?><button class="btn small" type="submit" <?= $procCtlAvailable ? '' : 'disabled' ?>>روشن</button></form>
        <form method="post" style="display:inline"><input type="hidden" name="nrv_action" value="xray_stop"><?= nrv_csrf_field() ?><button class="btn small danger" type="submit" <?= $procCtlAvailable ? '' : 'disabled' ?>>خاموش</button></form>
        <form method="post" style="display:inline"><input type="hidden" name="nrv_action" value="xray_restart"><?= nrv_csrf_field() ?><button class="btn small" type="submit" <?= $procCtlAvailable ? '' : 'disabled' ?>>ری‌استارت</button></form>
        <form method="post" style="display:inline"><input type="hidden" name="nrv_action" value="rebuild_config"><?= nrv_csrf_field() ?><button class="btn small" type="submit" <?= $procCtlAvailable ? '' : 'disabled' ?>>بازسازی کانفیگ و ری‌استارت</button></form>
        <form method="post" style="display:inline"><input type="hidden" name="nrv_action" value="enforce_now"><?= nrv_csrf_field() ?><button class="btn small ghost" type="submit">اعمال محدودیت‌ها</button></form>
        <?php if (isset($_GET['rebuilt'])): ?><div class="alert good" style="margin-top:12px;">کانفیگ Xray از کاربران فعلی بازسازی و ری‌استارت شد.</div><?php endif; ?>
      </div>

      <div class="panel-box">
        <h2>Daemon واسط اتصال</h2>
        <p class="muted">پروسه پس‌زمینه‌ای که بخش کند و طولانی هر اتصال را نگه می‌دارد تا درخواست‌های وب سریع بمانند. برای کار تونل لازم است.</p>
        <p>وضعیت: <?= $daemonPid !== null ? '<span class="badge ok status-pill">در حال اجرا</span> (PID ' . ($daemonPid ?: 'نامشخص') . ')' : '<span class="badge fail">متوقف</span>' ?></p>
        <?php if (!$procCtlAvailable): ?>
          <div class="alert bad">دستی روشنش کن: <code><?= htmlspecialchars(nrv_find_php_binary()) ?> <?= htmlspecialchars(NRV_DIR . '/daemon.php') ?></code></div>
        <?php endif; ?>
        <form method="post" style="display:inline"><input type="hidden" name="nrv_action" value="daemon_start"><?= nrv_csrf_field() ?><button class="btn small" type="submit" <?= $procCtlAvailable ? '' : 'disabled' ?>>روشن</button></form>
        <form method="post" style="display:inline"><input type="hidden" name="nrv_action" value="daemon_stop"><?= nrv_csrf_field() ?><button class="btn small danger" type="submit" <?= $procCtlAvailable ? '' : 'disabled' ?>>خاموش</button></form>
        <form method="post" style="display:inline"><input type="hidden" name="nrv_action" value="daemon_restart"><?= nrv_csrf_field() ?><button class="btn small" type="submit" <?= $procCtlAvailable ? '' : 'disabled' ?>>ری‌استارت</button></form>
      </div>

      <div class="panel-box">
        <h2 id="warp">خروجی WARP (WireGuard)</h2>
        <p class="muted">خروجی تونل را از Cloudflare WARP عبور بده تا سرعت و آی‌پی خروجی بهتر شود. با دکمه زیر، حساب رایگان WARP همین‌جا و به‌صورت خودکار ساخته می‌شود و کانفیگش در کادر پایین قرار می‌گیرد؛ بعد خودت با «ذخیره و اعمال WARP» فعالش می‌کنی. نیازی به ابزار خارجی (مثل warp-wg) نیست.</p>
        <form method="post" style="display:inline">
          <input type="hidden" name="nrv_action" value="warp_auto"><?= nrv_csrf_field() ?>
          <button class="btn" type="submit">دریافت خودکار WARP</button>
        </form>
        <?php if (!empty($cfg['warp']['outbound'])): ?>
        <form method="post" style="display:inline" onsubmit="return confirm('WARP حذف شود؟ خروجی مستقیم می‌شود.')">
          <input type="hidden" name="nrv_action" value="warp_delete"><?= nrv_csrf_field() ?>
          <button class="btn danger" type="submit">حذف WARP</button>
        </form>
        <?php endif; ?>
        <p class="muted">یا اگر کانفیگ آماده داری، آبجکت outbound وایرگارد را اینجا بچسبان؛ قبل از اعمال با خود Xray تست می‌شود و اگر خراب باشد چیزی عوض نمی‌شود. خالی گذاشتن یعنی کانفیگ ذخیره‌شده قبلی نگه داشته شود.</p>
        <form method="post">
          <input type="hidden" name="nrv_action" value="update_warp"><?= nrv_csrf_field() ?>
          <label style="display:flex;align-items:center;gap:8px;">
            <input type="checkbox" name="warp_enabled" value="1" style="width:auto;" <?= (!empty($cfg['warp']['enabled']) || !empty($_SESSION['nrv_warp_fetched_json'])) ? 'checked' : '' ?>>
            عبور خروجی از WARP فعال باشد
          </label>
          <label>WireGuard outbound JSON</label>
          <?php $fetchedWarpJson = $_SESSION['nrv_warp_fetched_json'] ?? ''; unset($_SESSION['nrv_warp_fetched_json']); ?>
          <textarea name="warp_json" rows="10" dir="ltr" placeholder='{"protocol":"wireguard","settings":{"secretKey":"...","address":["172.16.0.2/32"],"peers":[{"publicKey":"...","endpoint":"engage.cloudflareclient.com:2408"}]}}'><?= htmlspecialchars($fetchedWarpJson) ?></textarea>
          <?php if (!empty($cfg['warp']['outbound'])): ?><p class="muted">یک کانفیگ WARP ذخیره شده است (کلیدها نمایش داده نمی‌شوند).</p><?php endif; ?>
          <button class="btn" type="submit">ذخیره و اعمال WARP</button>
        </form>
      </div>

      <div class="panel-box">
        <h2>حساب مدیر</h2>
        <form method="post">
          <input type="hidden" name="nrv_action" value="change_admin"><?= nrv_csrf_field() ?>
          <label>نام کاربری جدید (خالی = بدون تغییر)</label>
          <input type="text" name="new_username" value="<?= htmlspecialchars($cfg['admin_username']) ?>">
          <label>رمز فعلی</label>
          <input type="password" name="current_password" required autocomplete="current-password">
          <label>رمز جدید (حداقل ۸ کاراکتر)</label>
          <input type="password" name="new_password" required minlength="8" autocomplete="new-password">
          <label>تکرار رمز جدید</label>
          <input type="password" name="new_password2" required minlength="8" autocomplete="new-password">
          <button class="btn" type="submit">تغییر رمز مدیر</button>
        </form>
        <hr>
        <form method="post">
          <input type="hidden" name="nrv_action" value="export_users"><?= nrv_csrf_field() ?>
          <button class="btn small ghost" type="submit">دانلود پشتیبان کاربران (JSON)</button>
        </form>
        <form method="post" style="margin-top:10px">
          <input type="hidden" name="nrv_action" value="import_users"><?= nrv_csrf_field() ?>
          <label>وارد کردن پشتیبان کاربران (JSON را بچسبان)</label>
          <textarea name="import_json" rows="4" placeholder='{"users":[...]}'></textarea>
          <button class="btn small ghost" type="submit">Import کاربران</button>
        </form>
      </div>

      <div class="panel-box">
        <h2>بازیابی تضمینی با Cron</h2>
        <p class="muted">این خط را در Cron Jobs هاست (cPanel ← Advanced ← Cron Jobs) با اجرای هر دقیقه اضافه کن. همین cron مصرف کاربران را همگام و انقضا/اتمام حجم را اعمال می‌کند:</p>
        <pre class="log-box"><?= htmlspecialchars('* * * * * ' . nrv_find_php_binary() . ' ' . NRV_DIR . '/cron.php ' . nrv_ensure_cron_token($cfg) . (NRV_IS_WINDOWS ? ' >NUL 2>&1' : ' >/dev/null 2>&1')) ?></pre>
        <?php if (!NRV_IS_WINDOWS): ?>
          <p class="muted">اگر هنگام روشن کردن خطای «Address already in use» گرفتی، پروسه‌های سرگردان را از اینجا بکش:</p>
          <form method="post" style="display:inline">
            <input type="hidden" name="nrv_action" value="force_cleanup"><?= nrv_csrf_field() ?>
            <button class="btn small danger" type="submit" <?= nrv_exec_available() ? '' : 'disabled' ?>>کشتن پروسه‌های سرگردان Xray/daemon</button>
          </form>
        <?php endif; ?>
      </div>

      <div class="panel-box">
        <h2>محدودیت هم‌زمانی (xmux)</h2>
        <p class="muted">تعداد اتصال هم‌زمان هر کلاینت. هر اتصال یک پروسه PHP روی هاست اشتراکی مصرف می‌کند؛ پایین نگهش دار تا تونل زیر بار سنگین گیر نکند.</p>
        <?php if (isset($_GET['xmux_updated'])): ?><div class="alert good">به‌روزرسانی و روی همه کاربران اعمال شد.</div><?php endif; ?>
        <form method="post">
          <input type="hidden" name="nrv_action" value="update_xmux"><?= nrv_csrf_field() ?>
          <label>حداکثر اتصال هم‌زمان هر کلاینت (maxConcurrency)</label>
          <input type="text" name="max_concurrency" value="<?= (int)($cfg['xray']['xmux_max_concurrency'] ?? 1) ?>">
          <label>حداکثر اتصال زیرین (maxConnections)</label>
          <input type="text" name="max_connections" value="<?= (int)($cfg['xray']['xmux_max_connections'] ?? 1) ?>">
          <button class="btn" type="submit">ذخیره و بازسازی</button>
        </form>
      </div>

      <div class="panel-box">
        <h2>مسیرها و شبکه</h2>
        <table class="table">
          <tr><td>پوشه پایه</td><td><code><?= htmlspecialchars($cfg['paths']['base_dir']) ?></code></td></tr>
          <tr><td>باینری Xray</td><td><code><?= htmlspecialchars($cfg['paths']['xray_bin']) ?></code></td></tr>
          <tr><td>کانفیگ Xray</td><td><code><?= htmlspecialchars($cfg['paths']['xray_config']) ?></code></td></tr>
          <tr><td>پورت محلی Xray</td><td><code><?= $cfg['xray']['local_port'] ?></code></td></tr>
          <tr><td>پورت API آمار</td><td><code><?= (int)($cfg['xray']['api_port'] ?? 0) ?></code></td></tr>
          <tr><td>هاست عمومی</td><td><code><?= htmlspecialchars($cfg['xray']['public_host']) ?>:<?= $cfg['xray']['public_port'] ?></code></td></tr>
          <tr><td>نقطه پروکسی</td><td><code><?= htmlspecialchars($cfg['xray']['proxy_public_path'] ?? '/proxy.php') ?></code></td></tr>
        </table>
        <?php if (isset($_GET['tls_updated'])): ?><div class="alert good" style="margin-top:12px;">تنظیم TLS برای کانفیگ‌های جدید به‌روز شد.</div><?php endif; ?>
        <form method="post" style="margin-top:14px;">
          <input type="hidden" name="nrv_action" value="update_tls"><?= nrv_csrf_field() ?>
          <label style="display:flex;align-items:center;gap:8px;">
            <input type="checkbox" name="public_tls" value="1" style="width:auto;" <?= !empty($cfg['xray']['public_tls']) ? 'checked' : '' ?>>
            نقطه عمومی HTTPS/TLS است (کانفیگ‌ها با security=tls ساخته می‌شوند)
          </label>
          <button class="btn small" type="submit">ذخیره</button>
        </form>
      </div>

      <div class="panel-box">
        <h2>محافظت اضافه روی Nginx</h2>
        <p class="muted">قوانین .htaccess فقط روی Apache کار می‌کنند؛ اگر سایت روی Nginx است این بلوک را خودت به سرور اضافه کن:</p>
        <pre class="log-box"><?= htmlspecialchars(nrv_nginx_snippet($cfg)) ?></pre>
      </div>

      <div class="panel-box">
        <h2>مانیتورینگ و لاگ‌ها</h2>
        <?php foreach (['Xray'=>'xray.log','Daemon'=>'daemon.log','Proxy'=>'proxy-debug.log','Watchdog'=>'watchdog.log'] as $label=>$lf): ?>
          <p class="muted"><?= $label ?> (<?= $lf ?>)</p>
          <pre class="log-box"><?php
            $log = @file_get_contents($cfg['paths']['base_dir'] . '/' . $lf);
            echo $log ? htmlspecialchars(implode("\n", array_slice(explode("\n", trim($log)), -20))) : '(خالی)';
          ?></pre>
        <?php endforeach; ?>
        <form method="post">
          <input type="hidden" name="nrv_action" value="clear_logs"><?= nrv_csrf_field() ?>
          <button class="btn small danger" type="submit">پاک‌سازی همه لاگ‌ها</button>
        </form>
      </div>

      <div class="panel-box">
        <h2>تشخیص شبکه</h2>
        <p class="muted">شبکه خروجی خود هاست را مستقیم تست می‌کند؛ اگر اینجا کند یا خراب بود، مشکل از مسیر شبکه هاست است نه تونل.</p>
        <form method="post">
          <input type="hidden" name="nrv_action" value="run_network_diagnostics"><?= nrv_csrf_field() ?>
          <button class="btn small" type="submit">اجرای تست</button>
        </form>
        <?php if (!empty($_SESSION['nrv_network_diag'])): ?>
          <table class="table" style="margin-top:14px;">
            <thead><tr><th>مقصد</th><th>نتیجه</th><th>اتصال</th><th>مجموع</th></tr></thead>
            <tbody>
            <?php foreach ($_SESSION['nrv_network_diag'] as $r): ?>
              <tr>
                <td><?= htmlspecialchars($r['label']) ?></td>
                <td><?php if ($r['ok']): ?><span class="badge ok">OK (<?= (int)$r['http_code'] ?>)</span><?php else: ?><span class="badge fail">ناموفق<?= $r['error'] ? ': ' . htmlspecialchars($r['error']) : '' ?></span><?php endif; ?></td>
                <td><?= $r['connect_ms'] ?>ms</td>
                <td><?= $r['total_ms'] ?>ms</td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
          <?php unset($_SESSION['nrv_network_diag']); ?>
        <?php endif; ?>
      </div>
    <?php endif; ?>
  </main>
</div>
</body>
</html>
<?php
} // end if (!defined('NRV_INCLUDED_AS_LIB'))
