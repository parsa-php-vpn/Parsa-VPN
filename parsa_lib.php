<?php
/**
 * Parsa VPN feature layer for NoRootVpn-Panel.
 *
 * Ports the feature set of the original Parsa VPN panel (Flask/Xray on a
 * VPS) to what is possible on cPanel shared hosting: per-user traffic
 * quotas, expiry dates, cumulative traffic accounting via the Xray Stats
 * API, subscription links with standard headers, a public user portal,
 * and cron-driven enforcement. Reality/WS/VMess inbounds and the
 * Cloudflare Worker path need a raw public port / root and cannot run
 * here; the transport stays VLESS+XHTTP through proxy.php.
 *
 * This file only defines functions; it is included by NoRoot-Panel.php.
 */

// ============================================================
// User schema migration (backward compatible)
// ============================================================
function nrvp_migrate_user(&$u) {
    $changed = false;
    $defaults = [
        'enabled' => true,
        'created' => date('c'),
        'limit_gb' => 0,          // 0 = unlimited, like the old panel
        'expire' => '',           // 'Y-m-d' or '' = no expiry
        'sub_token' => '',
        'stats' => ['up' => 0, 'down' => 0, 'last_up' => 0, 'last_down' => 0],
    ];
    foreach ($defaults as $k => $v) {
        if (!array_key_exists($k, $u)) { $u[$k] = $v; $changed = true; }
    }
    if (empty($u['sub_token'])) {
        $u['sub_token'] = bin2hex(random_bytes(16)); // 32 hex, like secrets.token_hex(16)
        $changed = true;
    }
    if (!is_array($u['stats'])) { $u['stats'] = $defaults['stats']; $changed = true; }
    foreach (['up', 'down', 'last_up', 'last_down'] as $k) {
        if (!isset($u['stats'][$k])) { $u['stats'][$k] = 0; $changed = true; }
    }
    return $changed;
}

function nrvp_migrate_cfg(&$cfg) {
    if (!is_array($cfg)) return false;
    $changed = false;
    if (!isset($cfg['users']) || !is_array($cfg['users'])) { $cfg['users'] = []; $changed = true; }
    foreach ($cfg['users'] as &$u) {
        if (nrvp_migrate_user($u)) $changed = true;
    }
    unset($u);
    if (empty($cfg['xray']['api_port'])) {
        $cfg['xray']['api_port'] = (int)($cfg['xray']['local_port'] ?? 10000) + 2;
        $changed = true;
    }
    // A public port of 443 with TLS off produces broken http://host:443
    // links and security=none configs; correct that inconsistent state.
    if ((int)($cfg['xray']['public_port'] ?? 0) === 443 && empty($cfg['xray']['public_tls'])) {
        $cfg['xray']['public_tls'] = true;
        $changed = true;
    }
    if (!array_key_exists('warp', $cfg)) {
        $cfg['warp'] = ['enabled' => false, 'outbound' => null];
        $changed = true;
    }
    if ($changed && !empty($cfg['installed'])) {
        nrv_save_config($cfg);
    }
    return $changed;
}

// ============================================================
// Usage / quota / expiry logic (mirrors old is_active())
// ============================================================
function nrvp_used_bytes($u) {
    return (int)($u['stats']['up'] ?? 0) + (int)($u['stats']['down'] ?? 0);
}
function nrvp_limit_bytes($u) {
    $gb = (float)($u['limit_gb'] ?? 0);
    return $gb > 0 ? (int)round($gb * 1073741824) : 0;
}
function nrvp_is_expired($u) {
    $exp = trim((string)($u['expire'] ?? ''));
    if ($exp === '') return false;
    // Expiry day itself is still active, like the old panel.
    return $exp < date('Y-m-d');
}
function nrvp_is_quota_exhausted($u) {
    $limit = nrvp_limit_bytes($u);
    return $limit > 0 && nrvp_used_bytes($u) >= $limit;
}
function nrvp_is_active($u) {
    if (array_key_exists('enabled', $u) && !$u['enabled']) return false;
    if (nrvp_is_expired($u)) return false;
    if (nrvp_is_quota_exhausted($u)) return false;
    return true;
}
function nrvp_status($u) {
    if (array_key_exists('enabled', $u) && !$u['enabled']) return ['disabled', 'غیرفعال'];
    if (nrvp_is_expired($u)) return ['expired', 'منقضی شده'];
    if (nrvp_is_quota_exhausted($u)) return ['quota', 'اتمام حجم'];
    return ['active', 'فعال'];
}
function nrvp_days_left($u) {
    $exp = trim((string)($u['expire'] ?? ''));
    if ($exp === '') return null;
    $today = strtotime(date('Y-m-d'));
    $end = strtotime($exp);
    if ($end === false) return null;
    return (int)round(($end - $today) / 86400);
}
function nrvp_remain_bytes($u) {
    $limit = nrvp_limit_bytes($u);
    if ($limit <= 0) return null; // unlimited
    return max(0, $limit - nrvp_used_bytes($u));
}
function nrvp_usage_percent($u) {
    $limit = nrvp_limit_bytes($u);
    if ($limit <= 0) return 0;
    return min(100, (int)round(nrvp_used_bytes($u) * 100 / $limit));
}
function nrvp_fmt_bytes($bytes) {
    $bytes = (float)$bytes;
    if ($bytes >= 1073741824) return number_format($bytes / 1073741824, 2) . ' GB';
    if ($bytes >= 1048576) return number_format($bytes / 1048576, 1) . ' MB';
    if ($bytes >= 1024) return number_format($bytes / 1024, 1) . ' KB';
    return (int)$bytes . ' B';
}
function nrvp_fmt_gb($bytes) {
    return number_format(((float)$bytes) / 1073741824, 2);
}
function nrvp_avatar_letter($name) {
    $name = trim((string)$name);
    if ($name === '') return '?';
    $ch = function_exists('mb_substr') ? mb_substr($name, 0, 1, 'UTF-8') : substr($name, 0, 1);
    return function_exists('mb_strtoupper') ? mb_strtoupper($ch, 'UTF-8') : strtoupper($ch);
}
function nrvp_find_user_by_id($cfg, $id) {
    foreach ($cfg['users'] ?? [] as $u) {
        if (($u['id'] ?? '') === $id) return $u;
    }
    return null;
}
function nrvp_find_user_by_token($cfg, $token) {
    $token = (string)$token;
    if ($token === '' || !preg_match('/^[a-f0-9]{32}$/', $token)) return null;
    foreach ($cfg['users'] ?? [] as $u) {
        if (!empty($u['sub_token']) && hash_equals((string)$u['sub_token'], $token)) return $u;
    }
    return null;
}

// ============================================================
// Public URLs (subscription / portal)
// ============================================================
function nrvp_panel_base_url($cfg) {
    $scheme = (!empty($cfg['xray']['public_tls']) || (int)($cfg['xray']['public_port'] ?? 0) === 443) ? 'https' : 'http';
    $host = $cfg['xray']['public_host'] ?? ($_SERVER['HTTP_HOST'] ?? '');
    $port = (int)($cfg['xray']['public_port'] ?? 443);
    $proxyPath = $cfg['xray']['proxy_public_path'] ?? '/proxy.php';
    $dir = rtrim(str_replace('\\', '/', dirname($proxyPath)), '/');
    $authority = $host;
    if (!(($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80))) {
        $authority .= ':' . $port;
    }
    return $scheme . '://' . $authority . $dir . '/NoRoot-Panel.php';
}
function nrvp_sub_url($cfg, $u) {
    return nrvp_panel_base_url($cfg) . '?sub=' . urlencode($u['sub_token']);
}
function nrvp_portal_url($cfg, $u) {
    return nrvp_panel_base_url($cfg) . '?portal=' . urlencode($u['sub_token']);
}

// ============================================================
// Client config variants (all VLESS+XHTTP; the only transport
// shared hosting allows — variants differ by fingerprint/mode).
// ALPN is http/1.1 for every variant: this host does not negotiate h2
// (verified: no ALPN h2, HTTP/1.1 framing), and offering h2 makes
// clients speak HTTP/2 into an HTTP/1.1 response and fail outright.
// Mode is packet-up for every variant too: stream-up's single chunked
// upload POST is buffered by the front proxy and never reaches PHP
// (verified live), so a stream-up config can never ping here. The
// Stream/HTTP2 labels are kept for familiarity; both are packet-up
// over HTTP/1.1 like the main config.
// ============================================================
function nrvp_vless_uri($cfg, $u, $label, $fp = 'chrome', $mode = 'packet-up', $alpn = 'http/1.1', $warp = false) {
    $host = $cfg['xray']['public_host'];
    $port = (int)$cfg['xray']['public_port'];
    $path = $cfg['xray']['proxy_public_path'] ?? '/proxy.php';
    if ($warp) $path = rtrim($path, '/') . '/warp'; // proxy.php routes /warp/* to the WARP inbound
    $useTls = !empty($cfg['xray']['public_tls']);
    $xmux = [
        'maxConcurrency' => (int)($cfg['xray']['xmux_max_concurrency'] ?? 2),
        'maxConnections' => (int)($cfg['xray']['xmux_max_connections'] ?? 2),
    ];
    $q = [
        'type' => 'xhttp',
        'path' => $path,
        'mode' => $mode,
        'host' => $host,
        'security' => $useTls ? 'tls' : 'none',
    ];
    if ($useTls) {
        $q['sni'] = $host;
        $q['fp'] = $fp;
        $q['alpn'] = $alpn;
    }
    $q['extra'] = json_encode(['sessionPlacement' => 'query', 'seqPlacement' => 'query'], JSON_UNESCAPED_SLASHES);
    $q['xmux'] = json_encode($xmux, JSON_UNESCAPED_SLASHES);
    return 'vless://' . $u['id'] . '@' . $host . ':' . $port . '?' . http_build_query($q) . '#' . rawurlencode($label);
}


// Flag emoji for the server's own country, detected from the server IP
// (so whoever installs this panel anywhere gets their host's flag).
// Cached in bin/.geo.json for a week; falls back to a globe.
function nrvp_server_flag($cfg) {
    static $cachedFlag = null;
    if ($cachedFlag !== null) return $cachedFlag;
    $base = $cfg['paths']['base_dir'] ?? (__DIR__ . '/bin');
    $cacheFile = $base . '/.geo.json';
    $ip = $_SERVER['SERVER_ADDR'] ?? '';
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        $host = (string)($cfg['xray']['public_host'] ?? '');
        $ip = $host !== '' ? gethostbyname($host) : '';
    }
    $cache = json_decode((string)@file_get_contents($cacheFile), true);
    if (is_array($cache) && isset($cache['cc'])
        && ($cache['ip'] ?? '') === $ip
        && time() - ($cache['ts'] ?? 0) < (!empty($cache['cc']) ? 7 * 86400 : 3600)) {
        $cc = $cache['cc'];
    } else {
        $cc = '';
        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            foreach (['https://ipapi.co/' . $ip . '/country/',
                      'http://ip-api.com/line/' . $ip . '?fields=countryCode'] as $url) {
                $ctx = stream_context_create(['http' => ['timeout' => 1.5, 'ignore_errors' => true],
                                              'https' => ['timeout' => 1.5, 'ignore_errors' => true]]);
                $resp = trim((string)@file_get_contents($url, false, $ctx));
                if (preg_match('/^[A-Z]{2}$/', $resp)) { $cc = $resp; break; }
            }
        }
        if ($cc !== '') {
            @file_put_contents($cacheFile, json_encode(['cc' => $cc, 'ip' => $ip, 'ts' => time()]));
        } elseif (is_array($cache) && !empty($cache['cc'])) {
            $cc = $cache['cc']; // stale beats nothing
            @file_put_contents($cacheFile, json_encode(['cc' => $cc, 'ip' => $ip, 'ts' => time() - 6 * 86400]));
        } else {
            // Negative cache (1h): don't stall every subscription fetch
            // for seconds when geo APIs are unreachable from this host.
            @file_put_contents($cacheFile, json_encode(['cc' => '', 'ip' => $ip, 'ts' => time()]));
        }
    }
    if (!preg_match('/^[A-Z]{2}$/', (string)$cc)) return $cachedFlag = '🌐';
    $flag = '';
    foreach (str_split($cc) as $ch) {
        $flag .= mb_chr(0x1F1E6 + ord($ch) - 65, 'UTF-8');
    }
    return $cachedFlag = $flag;
}

function nrvp_client_variants($cfg, $u) {
    $days = nrvp_days_left($u);
    $remain = nrvp_remain_bytes($u);
    $dyn = 'انقضا: ' . ($days === null ? 'نامحدود' : max(0, $days) . ' روز')
        . ' | باقی مانده: ' . ($remain === null ? 'نامحدود' : nrvp_fmt_gb($remain) . ' گیگ')
        . ' | ' . $u['name'];
    $flag = nrvp_server_flag($cfg);
    $warpOn = !empty($cfg['warp']['enabled']) && is_array($cfg['warp']['outbound'] ?? null);
    $warpState = $warpOn ? 'on' : 'off';
    return [
        nrvp_vless_uri($cfg, $u, $flag . ' Parsa VPN', 'chrome', 'packet-up', 'http/1.1'),
        nrvp_vless_uri($cfg, $u, $flag . ' ' . $dyn, 'chrome', 'packet-up', 'http/1.1'),
        nrvp_vless_uri($cfg, $u, $flag . ' Parsa VPN | Firefox', 'firefox', 'packet-up', 'http/1.1'),
        nrvp_vless_uri($cfg, $u, $flag . ' Parsa VPN | Safari', 'safari', 'packet-up', 'http/1.1'),
        nrvp_vless_uri($cfg, $u, $flag . ' Parsa VPN | Stream', 'chrome', 'packet-up', 'http/1.1'),
        nrvp_vless_uri($cfg, $u, $flag . ' Parsa VPN | HTTP2', 'chrome', 'packet-up', 'http/1.1'),
        // WARP-only configs: routed via WARP when enabled, blackholed
        // (ping -1) when off. Label shows the live state.
        nrvp_vless_uri($cfg, $u, '☁️ WARP 1 = ' . $warpState, 'chrome', 'packet-up', 'http/1.1', true),
        nrvp_vless_uri($cfg, $u, '☁️ WARP 2 = ' . $warpState, 'firefox', 'packet-up', 'http/1.1', true),
        nrvp_vless_uri($cfg, $u, '☁️ WARP 3 = ' . $warpState, 'safari', 'packet-up', 'http/1.1', true),
    ];
}

function nrvp_subscription_body($cfg, $u) {
    return base64_encode(implode("\n", nrvp_client_variants($cfg, $u)));
}

// ============================================================
// Traffic accounting via Xray Stats API
// ============================================================
function nrvp_query_xray_stats($cfg) {
    // Returns [uuid => ['up' => int, 'down' => int]] or null on failure.
    if (!nrv_exec_available()) return null;
    $bin = $cfg['paths']['xray_bin'] ?? '';
    if ($bin === '' || !is_executable($bin)) return null;
    $apiPort = (int)($cfg['xray']['api_port'] ?? ((int)($cfg['xray']['local_port'] ?? 10000) + 2));
    $cmd = 'GOMAXPROCS=1 ' . escapeshellarg($bin) . ' api statsquery --server=' . escapeshellarg('127.0.0.1:' . $apiPort)
        . ' -pattern ' . escapeshellarg('user>>>') . ' 2>/dev/null';
    $out = [];
    $code = 1;
    @exec($cmd, $out, $code);
    if ($code !== 0 || empty($out)) return null;
    $data = json_decode(implode("\n", $out), true);
    if (!is_array($data) || !isset($data['stat']) || !is_array($data['stat'])) return null;
    $stats = [];
    foreach ($data['stat'] as $row) {
        $name = (string)($row['name'] ?? '');
        // user>>>UUID>>>traffic>>>uplink|downlink
        if (!preg_match('/^user>>>([^>]+)>>>traffic>>>(uplink|downlink)$/', $name, $m)) continue;
        $uuid = $m[1];
        $dir = $m[2] === 'uplink' ? 'up' : 'down';
        if (!isset($stats[$uuid])) $stats[$uuid] = ['up' => 0, 'down' => 0];
        $stats[$uuid][$dir] = (int)($row['value'] ?? 0);
    }
    return $stats;
}

function nrvp_active_client_ids($cfg) {
    $ids = [];
    foreach ($cfg['users'] ?? [] as $u) {
        if (nrvp_is_active($u)) $ids[] = $u['id'];
    }
    sort($ids);
    return $ids;
}

function nrvp_config_file_client_ids($cfg) {
    $file = $cfg['paths']['xray_config'] ?? '';
    if ($file === '' || !file_exists($file)) return null;
    $conf = json_decode((string)@file_get_contents($file), true);
    if (!is_array($conf)) return null;
    foreach ($conf['inbounds'] ?? [] as $in) {
        if (($in['protocol'] ?? '') === 'vless') {
            $ids = [];
            foreach ($in['settings']['clients'] ?? [] as $c) {
                if (!empty($c['id'])) $ids[] = $c['id'];
            }
            sort($ids);
            return $ids;
        }
    }
    return [];
}

/**
 * Pull live counters from Xray, fold the delta into cumulative totals
 * (surviving Xray restarts, like the old panel), then enforce
 * quota/expiry by rebuilding the Xray config if the active set changed.
 * Rate-limited unless $force; cron passes force every minute.
 */
function nrvp_sync_stats(&$cfg, $force = false, $enforce = true) {
    static $syncing = false;
    if ($syncing) return false;
    if (empty($cfg['installed'])) return false;
    $now = time();
    $syncFile = ($cfg['paths']['base_dir'] ?? __DIR__ . '/bin') . '/.last_stats_sync';
    $lastSync = max((int)($cfg['last_stats_sync'] ?? 0), (int)@file_get_contents($syncFile));
    if (!$force && $lastSync && ($now - $lastSync) < 1800 // stats every 30min: 40MB binary spawn saturates 1MB/s disk) {
        return false;
    }
    $syncing = true;
    try {
        nrvp_migrate_cfg($cfg);
        $live = null;
        if (function_exists('nrv_xray_pid') && nrv_xray_pid($cfg) !== null) {
            $live = nrvp_query_xray_stats($cfg);
        }
        $changed = false;
        if (is_array($live)) {
            foreach ($cfg['users'] as &$u) {
                $cur = $live[$u['id']] ?? ['up' => 0, 'down' => 0];
                foreach (['up', 'down'] as $dir) {
                    $lastKey = 'last_' . $dir;
                    $current = (int)$cur[$dir];
                    $last = (int)($u['stats'][$lastKey] ?? 0);
                    // Counter went backwards => Xray restarted; everything
                    // counted since the restart is new traffic.
                    $delta = $current >= $last ? $current - $last : $current;
                    if ($delta > 0) {
                        $u['stats'][$dir] = (int)$u['stats'][$dir] + $delta;
                        $u['last_seen'] = $now;
                        $changed = true;
                    }
                    if ($u['stats'][$lastKey] !== $current) {
                        $u['stats'][$lastKey] = $current;
                        $changed = true;
                    }
                }
            }
            unset($u);
        }
        $cfg['last_stats_sync'] = $now;
        // Persist only on real change: unconditional saves race admin edits
        // (cron reads, admin adds a user, cron overwrites). Sync timestamp
        // lives in a side file for the same reason.
        $syncFile = ($cfg['paths']['base_dir'] ?? __DIR__ . '/bin') . '/.last_stats_sync';
        @file_put_contents($syncFile, (string)$now);
        if ($changed) nrv_save_config($cfg);

        if ($enforce) {
            $activeIds = nrvp_active_client_ids($cfg);
            $fileIds = nrvp_config_file_client_ids($cfg);
            if ($fileIds === null || $activeIds !== $fileIds) {
                nrv_apply_users_and_restart($cfg);
                // apply() may have reset last_* on disk after a restart;
                // reload so the caller's copy is not stale.
                $fresh = nrv_load_config();
                if (is_array($fresh)) $cfg = $fresh;
            }
        }
        return $changed;
    } finally {
        $syncing = false;
    }
}

function nrvp_reset_last_counters_on_disk() {
    $cfg = nrv_load_config();
    if (!is_array($cfg)) return;
    $changed = false;
    foreach ($cfg['users'] ?? [] as &$u) {
        if (($u['stats']['last_up'] ?? 0) !== 0 || ($u['stats']['last_down'] ?? 0) !== 0) {
            $u['stats']['last_up'] = 0;
            $u['stats']['last_down'] = 0;
            $changed = true;
        }
    }
    unset($u);
    if ($changed) nrv_save_config($cfg);
}

// ============================================================
// Public endpoints: subscription + portal (token only, no login)
// ============================================================
function nrvp_handle_public(&$cfg) {
    if (isset($_GET['sub'])) {
        $u = nrvp_find_user_by_token($cfg, $_GET['sub']);
        if ($u !== null) { nrvp_sync_stats($cfg, false, false); $u = nrvp_find_user_by_token($cfg, $_GET['sub']); }
        header('Cache-Control: no-store');
        if ($u === null) {
            http_response_code(404);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'Not found';
            exit;
        }
        if (!nrvp_is_active($u)) {
            http_response_code(403);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'Subscription is inactive';
            exit;
        }
        $expireTs = 0;
        if (!empty($u['expire'])) {
            $ts = strtotime($u['expire'] . ' 23:59:59');
            $expireTs = $ts === false ? 0 : $ts;
        }
        header('Content-Type: text/plain; charset=utf-8');
        header('Subscription-Userinfo: upload=' . (int)$u['stats']['up']
            . '; download=' . (int)$u['stats']['down']
            . '; total=' . nrvp_limit_bytes($u)
            . '; expire=' . $expireTs);
        header('Profile-Title: parsa_vpn');
        header('Profile-Update-Interval: 12');
        echo nrvp_subscription_body($cfg, $u);
        exit;
    }

    if (isset($_GET['qr'])) {
        nrvp_sync_stats($cfg, false, false); // public refresh never restarts Xray for others
        $u = nrvp_find_user_by_token($cfg, $_GET['qr']);
        header('Cache-Control: no-store');
        if ($u === null) {
            http_response_code(404);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'Not found';
            exit;
        }
        if (!nrvp_is_active($u)) {
            http_response_code(403);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'Subscription is inactive';
            exit;
        }
        header('Content-Type: image/svg+xml; charset=utf-8');
        echo nrvp_qr_svg(nrvp_sub_url($cfg, $u), 320);
        exit;
    }

    if (isset($_GET['portal'])) {
        nrvp_sync_stats($cfg, false, false); // public refresh never restarts Xray for others
        $u = nrvp_find_user_by_token($cfg, $_GET['portal']);
        header('Cache-Control: no-store');
        if ($u === null) {
            http_response_code(404);
            header('Content-Type: text/html; charset=utf-8');
            echo '<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="UTF-8"><title>Parsa VPN</title></head>'
                . '<body style="font-family:Tahoma,sans-serif;background:#05070f;color:#eef0fb;text-align:center;padding:60px 20px;">'
                . '<h2>لینک نامعتبر است</h2></body></html>';
            exit;
        }
        nrvp_render_portal($cfg, $u);
        exit;
    }
}

function nrvp_render_portal($cfg, $u) {
    [$statusKey, $statusLabel] = nrvp_status($u);
    $active = $statusKey === 'active';
    $used = nrvp_used_bytes($u);
    $limit = nrvp_limit_bytes($u);
    $remain = nrvp_remain_bytes($u);
    $days = nrvp_days_left($u);
    $percent = nrvp_usage_percent($u);
    $subUrl = nrvp_sub_url($cfg, $u);
    ?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Parsa VPN — <?= htmlspecialchars($u['name']) ?></title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700;800&display=swap" media="print" onload="this.media='all'">
<style><?php include __DIR__ . '/_nrv_style_inline.css.php'; ?></style>
</head>
<body>
<div class="orb orb-1"></div><div class="orb orb-2"></div>
<div class="setup-wrap">
  <div class="setup-card portal-card">
    <div class="logo-badge">⚡</div>
    <h1>Parsa VPN</h1>
    <div class="subtitle"><?= htmlspecialchars($u['name']) ?></div>
    <p style="text-align:center;">
      <span class="badge <?= $active ? 'ok' : 'fail' ?> status-pill"><?= htmlspecialchars($statusLabel) ?></span>
    </p>
    <div class="info-grid">
      <div class="info-box"><div class="info-label">مصرف فعلی</div><div class="info-value"><?= nrvp_fmt_bytes($used) ?></div></div>
      <div class="info-box"><div class="info-label">باقی‌مانده</div><div class="info-value"><?= $remain === null ? 'نامحدود' : nrvp_fmt_bytes($remain) ?></div></div>
      <div class="info-box"><div class="info-label">روزهای باقی‌مانده</div><div class="info-value"><?= $days === null ? 'نامحدود' : max(0, $days) . ' روز' ?></div></div>
      <div class="info-box"><div class="info-label">سقف حجم</div><div class="info-value"><?= $limit === 0 ? 'نامحدود' : nrvp_fmt_bytes($limit) ?></div></div>
    </div>
    <?php if ($limit > 0): ?>
    <div class="usage-bar"><div class="usage-fill <?= $percent >= 90 ? 'danger' : '' ?>" style="width: <?= $percent ?>%"></div></div>
    <p class="muted" style="text-align:center;"><?= $percent ?>٪ از حجم مصرف شده</p>
    <?php endif; ?>
    <?php if ($active): ?>
    <div class="sub-box">
      <label>لینک اشتراک (Subscription)</label>
      <textarea id="sub-url" rows="3" readonly dir="ltr"><?= htmlspecialchars($subUrl) ?></textarea>
      <button class="btn" onclick="nrvpCopy('sub-url', this)">کپی لینک اشتراک</button>
      <div style="text-align:center;margin-top:16px;"><?= nrvp_qr_svg($subUrl, 220) ?></div>
      <p class="muted" style="text-align:center;">با اسکن این QR در v2rayNG همه کانفیگ‌ها خودکار اضافه می‌شن.</p>
      <p class="muted" style="margin-top:12px;">این لینک رو توی v2rayNG / v2rayN / Streisand به‌عنوان Subscription اضافه کن؛ کانفیگ‌ها خودکار آپدیت می‌شن.</p>
    </div>
    <?php else: ?>
    <div class="alert bad" style="text-align:center;margin-top:16px;">اشتراک شما غیرفعال است. برای تمدید با مدیر تماس بگیرید.</div>
    <?php endif; ?>
  </div>
</div>
<script>
function nrvpCopy(id, btn) {
  var el = document.getElementById(id);
  el.select();
  if (navigator.clipboard) { navigator.clipboard.writeText(el.value); }
  else { document.execCommand('copy'); }
  if (btn) { var t = btn.textContent; btn.textContent = 'کپی شد ✓'; setTimeout(function(){ btn.textContent = t; }, 1600); }
}
</script>
</body>
</html>
    <?php
}

// ============================================================
// Admin UI fragments: users table + config/edit modals
// ============================================================
function nrvp_render_users_table($cfg) {
    if (empty($cfg['users'])) {
        echo '<p class="muted">هنوز کاربری ساخته نشده.</p>';
        return;
    }
    ?>
    <div class="table-wrap">
    <table class="table" id="users-table">
      <thead><tr><th>کاربر</th><th>مصرف</th><th>انقضا</th><th>آخرین اتصال</th><th>وضعیت</th><th>عملیات</th></tr></thead>
      <tbody>
      <?php foreach ($cfg['users'] as $u):
        [$statusKey, $statusLabel] = nrvp_status($u);
        $enabled = $u['enabled'] ?? true;
        $used = nrvp_used_bytes($u);
        $limit = nrvp_limit_bytes($u);
        $percent = nrvp_usage_percent($u);
        $days = nrvp_days_left($u);
      ?>
        <tr data-name="<?= htmlspecialchars(strtolower($u['name'])) ?>">
          <td>
            <div class="user-cell">
              <div class="avatar"><?= htmlspecialchars(nrvp_avatar_letter($u['name'])) ?></div>
              <div>
                <div><a href="?page=user&amp;id=<?= urlencode($u['id']) ?>"><?= htmlspecialchars($u['name']) ?></a></div>
                <code><?= htmlspecialchars(substr($u['id'], 0, 8)) ?>…</code>
              </div>
            </div>
          </td>
          <td>
            <span class="usage-text"><?= nrvp_fmt_bytes($used) ?> / <?= $limit === 0 ? 'نامحدود' : nrvp_fmt_bytes($limit) ?></span>
            <?php if ($limit > 0): ?>
            <div class="usage-bar"><div class="usage-fill <?= $percent >= 90 ? 'danger' : '' ?>" style="width: <?= $percent ?>%"></div></div>
            <?php endif; ?>
          </td>
          <td>
            <?php if (!empty($u['expire'])): ?>
              <?= htmlspecialchars($u['expire']) ?>
              <div class="usage-text"><?= $days === null ? '' : ($days >= 0 ? $days . ' روز مانده' : 'گذشته') ?></div>
            <?php else: ?>نامحدود<?php endif; ?>
          </td>
          <td><?= !empty($u['last_seen']) ? htmlspecialchars(date('Y-m-d H:i', (int)$u['last_seen'])) : '—' ?></td>
          <td><span class="badge <?= $statusKey === 'active' ? 'ok' : 'fail' ?> status-pill"><?= htmlspecialchars($statusLabel) ?></span></td>
          <td class="actions">
            <a class="btn small ghost" href="?page=user&amp;id=<?= urlencode($u['id']) ?>">جزئیات</a>
            <button class="btn small" onclick="nrvShowConfig('<?= htmlspecialchars(addslashes($u['id'])) ?>')">کانفیگ</button>
            <button class="btn small ghost" onclick="nrvShowEdit('<?= htmlspecialchars(addslashes($u['id'])) ?>')">ویرایش</button>
            <form method="post" style="display:inline">
              <input type="hidden" name="nrv_action" value="toggle_user"><?= nrv_csrf_field() ?>
              <input type="hidden" name="id" value="<?= htmlspecialchars($u['id']) ?>">
              <button class="btn small ghost" type="submit"><?= $enabled ? 'غیرفعال' : 'فعال' ?></button>
            </form>
            <form method="post" style="display:inline" data-confirm="این کاربر حذف شود؟">
              <input type="hidden" name="nrv_action" value="delete_user"><?= nrv_csrf_field() ?>
              <input type="hidden" name="id" value="<?= htmlspecialchars($u['id']) ?>">
              <button class="btn small danger" type="submit">حذف</button>
            </form>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    </div>
    <?php
}

function nrvp_render_user_modals($cfg) {
    $map = [];
    foreach ($cfg['users'] ?? [] as $u) {
        $links = nrv_client_links($cfg, $u);
        $map[$u['id']] = [
            'name' => $u['name'],
            'limit_gb' => (float)($u['limit_gb'] ?? 0),
            'expire' => (string)($u['expire'] ?? ''),
            'sub' => nrvp_sub_url($cfg, $u),
            'portal' => nrvp_portal_url($cfg, $u),
            'uri' => $links['uri'],
            'base64' => nrvp_subscription_body($cfg, $u),
            'json' => $links['json'],
        ];
    }
    ?>
    <div id="nrv-edit-modal" class="modal hidden">
      <div class="modal-box">
        <h2>ویرایش کاربر</h2>
        <form method="post">
          <input type="hidden" name="nrv_action" value="edit_user"><?= nrv_csrf_field() ?>
          <input type="hidden" name="id" id="nrv-edit-id">
          <label>نام</label>
          <input type="text" name="name" id="nrv-edit-name" required>
          <label>حجم (گیگابایت — ۰ یعنی نامحدود)</label>
          <input type="number" name="limit_gb" id="nrv-edit-limit" min="0" step="any">
          <label>تاریخ انقضا (خالی یعنی نامحدود)</label>
          <input type="date" name="expire" id="nrv-edit-expire">
          <button class="btn" type="submit">ذخیره</button>
        </form>
        <hr>
        <p class="muted">ساخت UUID جدید، کانفیگ فعلی کاربر را روی همه دستگاه‌ها باطل می‌کند؛ فقط اگر لو رفته استفاده کن.</p>
        <form method="post" data-confirm="کانفیگ فعلی کاربر همه‌جا باطل می‌شود. ادامه می‌دهی؟">
          <input type="hidden" name="nrv_action" value="regenerate_uuid"><?= nrv_csrf_field() ?>
          <input type="hidden" name="id" id="nrv-edit-id-2">
          <button class="btn danger" type="submit">ساخت UUID جدید</button>
        </form>
        <div class="modal-actions">
          <button class="btn ghost" onclick="document.getElementById('nrv-edit-modal').classList.add('hidden')">بستن</button>
        </div>
      </div>
    </div>

    <div id="nrv-config-modal" class="modal hidden">
      <div class="modal-box">
        <h2 id="nrv-modal-title">کانفیگ کاربر</h2>
        <label>لینک اشتراک (Subscription)</label>
        <textarea id="nrv-cfg-sub" rows="2" readonly dir="ltr"></textarea>
        <button class="btn small" onclick="nrvCopy('nrv-cfg-sub', this)">کپی</button>
        <label>لینک صفحه شخصی کاربر (پورتال)</label>
        <textarea id="nrv-cfg-portal" rows="2" readonly dir="ltr"></textarea>
        <button class="btn small" onclick="nrvCopy('nrv-cfg-portal', this)">کپی</button>
        <label>کانفیگ VLESS (وارد کردن در v2rayNG / v2rayN)</label>
        <textarea id="nrv-cfg-uri" rows="3" readonly dir="ltr"></textarea>
        <button class="btn small" onclick="nrvCopy('nrv-cfg-uri', this)">کپی</button>
        <label>اشتراک Base64 (همه کانفیگ‌ها)</label>
        <textarea id="nrv-cfg-b64" rows="3" readonly dir="ltr"></textarea>
        <button class="btn small" onclick="nrvCopy('nrv-cfg-b64', this)">کپی</button>
        <label>کانفیگ کامل JSON</label>
        <textarea id="nrv-cfg-json" rows="8" readonly dir="ltr"></textarea>
        <button class="btn small" onclick="nrvCopy('nrv-cfg-json', this)">کپی</button>
        <button class="btn" onclick="document.getElementById('nrv-config-modal').classList.add('hidden')">بستن</button>
      </div>
    </div>

    <div id="nrv-confirm-modal" class="modal hidden">
      <div class="modal-box" style="max-width:420px;">
        <h2>تأیید عملیات</h2>
        <p class="muted" id="nrv-confirm-text"></p>
        <div class="modal-actions">
          <button class="btn ghost" id="nrv-confirm-cancel">انصراف</button>
          <button class="btn danger" id="nrv-confirm-ok" style="width:auto;margin-top:0;">تأیید</button>
        </div>
      </div>
    </div>

    <script>
    (function() {
      var pendingForm = null;
      var modal = document.getElementById('nrv-confirm-modal');
      document.querySelectorAll('form[data-confirm]').forEach(function(form) {
        form.addEventListener('submit', function(ev) {
          if (form.dataset.confirmed === '1') return;
          ev.preventDefault();
          pendingForm = form;
          document.getElementById('nrv-confirm-text').textContent = form.dataset.confirm;
          modal.classList.remove('hidden');
        });
      });
      document.getElementById('nrv-confirm-cancel').addEventListener('click', function() {
        modal.classList.add('hidden'); pendingForm = null;
      });
      document.getElementById('nrv-confirm-ok').addEventListener('click', function() {
        if (!pendingForm) return;
        pendingForm.dataset.confirmed = '1';
        modal.classList.add('hidden');
        pendingForm.requestSubmit ? pendingForm.requestSubmit() : pendingForm.submit();
      });
    })();
    const NRV_USERS = <?= json_encode($map, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;
    function nrvShowConfig(id) {
      const c = NRV_USERS[id]; if (!c) return;
      document.getElementById('nrv-modal-title').textContent = 'کانفیگ — ' + c.name;
      document.getElementById('nrv-cfg-sub').value = c.sub;
      document.getElementById('nrv-cfg-portal').value = c.portal;
      document.getElementById('nrv-cfg-uri').value = c.uri;
      document.getElementById('nrv-cfg-b64').value = c.base64;
      document.getElementById('nrv-cfg-json').value = c.json;
      document.getElementById('nrv-config-modal').classList.remove('hidden');
    }
    function nrvShowEdit(id) {
      const c = NRV_USERS[id]; if (!c) return;
      document.getElementById('nrv-edit-id').value = id;
      document.getElementById('nrv-edit-id-2').value = id;
      document.getElementById('nrv-edit-name').value = c.name;
      document.getElementById('nrv-edit-limit').value = c.limit_gb;
      document.getElementById('nrv-edit-expire').value = c.expire;
      document.getElementById('nrv-edit-modal').classList.remove('hidden');
    }
    function nrvCopy(id, btn) {
      const el = document.getElementById(id);
      el.select();
      if (navigator.clipboard) { navigator.clipboard.writeText(el.value); }
      else { document.execCommand('copy'); }
      if (btn) { const t = btn.textContent; btn.textContent = 'کپی شد ✓'; setTimeout(function(){ btn.textContent = t; }, 1600); }
    }
    function filterUsers(q) {
      q = (q || '').trim().toLowerCase();
      document.querySelectorAll('#users-table tbody tr').forEach(function(row) {
        row.style.display = (!q || (row.dataset.name || '').indexOf(q) !== -1) ? '' : 'none';
      });
    }
    </script>
    <?php
}

function nrvp_render_add_user_form() {
    ?>
    <div class="panel-box">
      <h2>افزودن کاربر جدید</h2>
      <form method="post">
        <input type="hidden" name="nrv_action" value="create_user"><?= nrv_csrf_field() ?>
        <div class="form-grid">
          <div>
            <label>نام کاربر</label>
            <input type="text" name="name" placeholder="مثلاً علی" required>
          </div>
          <div>
            <label>حجم GB (۰ = نامحدود)</label>
            <input type="number" name="limit_gb" min="0" step="any" value="0">
          </div>
          <div>
            <label>تاریخ انقضا</label>
            <input type="date" name="expire">
          </div>
        </div>
        <button class="btn" type="submit">ساخت کاربر</button>
      </form>
    </div>
    <?php
}

// ============================================================
// Minimal QR encoder (byte mode, ECC level M, versions 1-10)
// Written for subscription-link QR codes so no external service
// ever sees the token. Fixed mask pattern 0: penalty-based mask
// selection is only a readability optimisation, any mask with
// correct format info decodes fine.
// ============================================================
function nrvp_qr_tables() {
    // version => [total codewords, ecc per block, num blocks, remainder bits, alignment centers]
    return [
        1 => [26, 10, 1, 0, []],
        2 => [44, 16, 1, 7, [6, 18]],
        3 => [70, 26, 1, 7, [6, 22]],
        4 => [100, 18, 2, 7, [6, 26]],
        5 => [134, 24, 2, 7, [6, 30]],
        6 => [172, 16, 4, 7, [6, 34]],
        7 => [196, 18, 4, 0, [6, 22, 38]],
        8 => [242, 22, 4, 0, [6, 24, 42]],
        9 => [292, 22, 5, 0, [6, 26, 46]],
        10 => [346, 26, 5, 0, [6, 28, 50]],
    ];
}

function nrvp_qr_gf_mul($x, $y) {
    $z = 0;
    for ($i = 7; $i >= 0; $i--) {
        $z = ($z << 1) ^ (($z >> 7) * 0x11D);
        if ((($y >> $i) & 1) !== 0) $z ^= $x;
    }
    return $z & 0xFF;
}

function nrvp_qr_rs_divisor($degree) {
    $result = array_fill(0, $degree, 0);
    $result[$degree - 1] = 1;
    $root = 1;
    for ($i = 0; $i < $degree; $i++) {
        for ($j = 0; $j < count($result); $j++) {
            $result[$j] = nrvp_qr_gf_mul($result[$j], $root);
            if ($j + 1 < count($result)) $result[$j] ^= $result[$j + 1];
        }
        $root = nrvp_qr_gf_mul($root, 0x02);
    }
    return $result;
}

function nrvp_qr_rs_remainder($data, $divisor) {
    $result = array_fill(0, count($divisor), 0);
    foreach ($data as $b) {
        $factor = $b ^ array_shift($result);
        $result[] = 0;
        foreach ($divisor as $i => $coef) {
            $result[$i] ^= nrvp_qr_gf_mul($coef, $factor);
        }
    }
    return $result;
}

function nrvp_qr_matrix($text) {
    $tables = nrvp_qr_tables();
    $len = strlen($text);
    $version = null; $dataCw = null;
    foreach ($tables as $v => [$total, $eccPerBlock, $numBlocks, $remBits, $align]) {
        $dcw = $total - $eccPerBlock * $numBlocks;
        $lenBits = $v <= 9 ? 8 : 16;
        if (4 + $lenBits + 8 * $len <= $dcw * 8) {
            $version = $v; $dataCw = $dcw;
            break;
        }
    }
    if ($version === null) return null;
    [$total, $eccPerBlock, $numBlocks, $remBits, $alignCenters] = $tables[$version];

    // Bitstream: mode 0100, length, data, terminator, padding.
    $bits = [];
    $append = function ($val, $n) use (&$bits) {
        for ($i = $n - 1; $i >= 0; $i--) $bits[] = ($val >> $i) & 1;
    };
    $append(0x4, 4);
    $append($len, $version <= 9 ? 8 : 16);
    for ($i = 0; $i < $len; $i++) $append(ord($text[$i]), 8);
    $capacity = $dataCw * 8;
    $append(0, min(4, $capacity - count($bits)));
    $append(0, (8 - count($bits) % 8) % 8);
    for ($pad = 0xEC; count($bits) < $capacity; $pad ^= 0xEC ^ 0x11) {
        $append($pad, 8);
    }
    $dataBytes = [];
    for ($i = 0; $i < count($bits); $i += 8) {
        $byte = 0;
        for ($j = 0; $j < 8; $j++) $byte = ($byte << 1) | $bits[$i + $j];
        $dataBytes[] = $byte;
    }

    // Split into blocks, compute ECC, interleave.
    $shortLen = intdiv($dataCw, $numBlocks);
    $numLong = $dataCw % $numBlocks;
    $numShort = $numBlocks - $numLong;
    $divisor = nrvp_qr_rs_divisor($eccPerBlock);
    $blocks = [];
    $k = 0;
    for ($i = 0; $i < $numBlocks; $i++) {
        $blockLen = $shortLen + ($i >= $numShort ? 1 : 0);
        $block = array_slice($dataBytes, $k, $blockLen);
        $k += $blockLen;
        $blocks[] = [$block, nrvp_qr_rs_remainder($block, $divisor)];
    }
    $finalBits = [];
    $maxData = $shortLen + 1;
    for ($i = 0; $i < $maxData; $i++) {
        foreach ($blocks as [$block, $ecc]) {
            if ($i < count($block)) {
                for ($j = 7; $j >= 0; $j--) $finalBits[] = ($block[$i] >> $j) & 1;
            }
        }
    }
    for ($i = 0; $i < $eccPerBlock; $i++) {
        foreach ($blocks as [$block, $ecc]) {
            for ($j = 7; $j >= 0; $j--) $finalBits[] = ($ecc[$i] >> $j) & 1;
        }
    }
    for ($i = 0; $i < $remBits; $i++) $finalBits[] = 0;

    // Matrix with function modules.
    $size = $version * 4 + 17;
    $modules = array_fill(0, $size, array_fill(0, $size, null));
    $set = function ($x, $y, $val) use (&$modules, $size) {
        if ($x >= 0 && $x < $size && $y >= 0 && $y < $size) $modules[$y][$x] = $val;
    };
    // Timing
    for ($i = 0; $i < $size; $i++) {
        $set($i, 6, $i % 2 === 0);
        $set(6, $i, $i % 2 === 0);
    }
    // Finder patterns with separators
    $finder = function ($cx, $cy) use ($set) {
        for ($dy = -4; $dy <= 4; $dy++) {
            for ($dx = -4; $dx <= 4; $dx++) {
                $dist = max(abs($dx), abs($dy));
                $set($cx + $dx, $cy + $dy, $dist !== 2 && $dist !== 4);
            }
        }
    };
    $finder(3, 3);
    $finder($size - 4, 3);
    $finder(3, $size - 4);
    // Alignment patterns
    foreach ($alignCenters as $cy) {
        foreach ($alignCenters as $cx) {
            // Skip overlapping finder corners
            $nearCorner = ($cx <= 8 && $cy <= 8) || ($cx >= $size - 9 && $cy <= 8) || ($cx <= 8 && $cy >= $size - 9);
            if ($nearCorner && count($alignCenters) > 1) {
                // Only the three corner combinations overlap finders; the
                // check above with centre lists starting at 6 handles them.
                if (($cx === $alignCenters[0] && $cy === $alignCenters[0])
                    || ($cx === $alignCenters[count($alignCenters) - 1] && $cy === $alignCenters[0])
                    || ($cx === $alignCenters[0] && $cy === $alignCenters[count($alignCenters) - 1])) {
                    continue;
                }
            }
            for ($dy = -2; $dy <= 2; $dy++) {
                for ($dx = -2; $dx <= 2; $dx++) {
                    $set($cx + $dx, $cy + $dy, max(abs($dx), abs($dy)) !== 1);
                }
            }
        }
    }
    // Reserve format info areas (filled later) + dark module
    for ($i = 0; $i < 9; $i++) {
        if ($modules[8][$i] === null) $modules[8][$i] = false;
        if ($modules[$i][8] === null) $modules[$i][8] = false;
    }
    for ($i = 0; $i < 8; $i++) {
        if ($modules[8][$size - 1 - $i] === null) $modules[8][$size - 1 - $i] = false;
        if ($modules[$size - 1 - $i][8] === null) $modules[$size - 1 - $i][8] = false;
    }
    $modules[$size - 8][8] = true; // dark module
    // Version info areas
    if ($version >= 7) {
        for ($i = 0; $i < 6; $i++) {
            for ($j = 0; $j < 3; $j++) {
                $modules[$i][$size - 11 + $j] = false;
                $modules[$size - 11 + $j][$i] = false;
            }
        }
    }

    // Place data bits (mask 0: flip when (row+col) even)
    $bitIdx = 0;
    $upward = true;
    for ($right = $size - 1; $right >= 1; $right -= 2) {
        if ($right === 6) $right = 5;
        for ($vert = 0; $vert < $size; $vert++) {
            $y = $upward ? $size - 1 - $vert : $vert;
            for ($j = 0; $j < 2; $j++) {
                $x = $right - $j;
                if ($modules[$y][$x] === null) {
                    $bit = $bitIdx < count($finalBits) ? $finalBits[$bitIdx] : 0;
                    $bitIdx++;
                    if (($x + $y) % 2 === 0) $bit ^= 1;
                    $modules[$y][$x] = ($bit === 1);
                }
            }
        }
        $upward = !$upward;
    }

    // Format info: ECC M indicator 00, mask 000
    $formatData = (0 << 3) | 0;
    $rem = $formatData;
    for ($i = 0; $i < 10; $i++) {
        $rem = ($rem << 1) ^ ((($rem >> 9) & 1) * 0x537);
    }
    $formatBits = (($formatData << 10) | ($rem & 0x3FF)) ^ 0x5412;
    $getBit = function ($bitsVal, $i) { return (($bitsVal >> $i) & 1) === 1; };
    // Placement coordinates are (x, y); $modules is [y][x].
    for ($i = 0; $i <= 5; $i++) $modules[$i][8] = $getBit($formatBits, $i);
    $modules[7][8] = $getBit($formatBits, 6);
    $modules[8][8] = $getBit($formatBits, 7);
    $modules[8][7] = $getBit($formatBits, 8);
    for ($i = 9; $i < 15; $i++) $modules[8][14 - $i] = $getBit($formatBits, $i);
    // Second copy
    for ($i = 0; $i < 8; $i++) $modules[8][$size - 1 - $i] = $getBit($formatBits, $i);
    for ($i = 8; $i < 15; $i++) $modules[$size - 15 + $i][8] = $getBit($formatBits, $i);
    $modules[$size - 8][8] = true; // dark module at (8, size-8)

    // Version info
    if ($version >= 7) {
        $rem = $version;
        for ($i = 0; $i < 12; $i++) {
            $rem = ($rem << 1) ^ ((($rem >> 11) & 1) * 0x1F25);
        }
        $versionBits = ($version << 12) | ($rem & 0xFFF);
        for ($i = 0; $i < 18; $i++) {
            $bit = $getBit($versionBits, $i);
            $modules[intdiv($i, 3)][$size - 11 + $i % 3] = $bit;
            $modules[$size - 11 + $i % 3][intdiv($i, 3)] = $bit;
        }
    }

    return $modules;
}

function nrvp_qr_svg($text, $pixelSize = 220) {
    $modules = nrvp_qr_matrix($text);
    if ($modules === null) return '';
    $size = count($modules);
    $quiet = 4;
    $total = $size + $quiet * 2;
    $path = '';
    for ($y = 0; $y < $size; $y++) {
        for ($x = 0; $x < $size; $x++) {
            if ($modules[$y][$x]) {
                $path .= 'M' . ($x + $quiet) . ' ' . ($y + $quiet) . 'h1v1h-1z';
            }
        }
    }
    return '<svg xmlns="http://www.w3.org/2000/svg" width="' . (int)$pixelSize . '" height="' . (int)$pixelSize
        . '" viewBox="0 0 ' . $total . ' ' . $total . '" role="img" aria-label="QR">'
        . '<rect width="' . $total . '" height="' . $total . '" fill="#ffffff"/>'
        . '<path d="' . $path . '" fill="#000000"/></svg>';
}

// ============================================================
// WARP auto-registration (like warp-wg, but inside the panel)
// Generates a WireGuard keypair, registers a free Cloudflare WARP
// account via the same API the official client uses, and returns a
// ready Xray wireguard outbound. No external tool needed.
// ============================================================
function nrvp_warp_auto_generate() {
    if (!function_exists('sodium_crypto_box_keypair')) {
        return ['error' => 'افزونه sodium روی این هاست فعال نیست؛ ساخت خودکار WARP ممکن نیست.'];
    }
    $kp = sodium_crypto_box_keypair();
    $secret = sodium_crypto_box_secretkey($kp);
    $public = sodium_crypto_box_publickey($kp);
    // WireGuard private-key clamping
    $secret[0] = chr(ord($secret[0]) & 248);
    $secret[31] = chr((ord($secret[31]) & 127) | 64);

    $apiBase = 'https://api.cloudflareclient.com/v0a2158';
    $reqFn = function ($method, $url, $payload, $extraHeaders = []) {
        $headers = array_merge([
            'Content-Type: application/json',
            'User-Agent: okhttp/3.12.1',
            'CF-Client-Version: a-6.10-2158',
        ], $extraHeaders);
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_POSTFIELDS => $payload,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => 25,
            ]);
            $resp = curl_exec($ch);
            $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);
            return [$resp, $code];
        }
        $ctx = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $headers),
            'content' => $payload,
            'timeout' => 25,
            'ignore_errors' => true,
        ]]);
        $resp = @file_get_contents($url, false, $ctx);
        return [$resp, $resp !== false ? 200 : 0];
    };
    $body = json_encode([
        'key' => base64_encode($public),
        'install_id' => '',
        'fcm_token' => '',
        'tos' => gmdate('Y-m-d\TH:i:s.000\Z'),
        'model' => 'PC',
        'serial_number' => '',
        'locale' => 'en_US',
    ]);
    [$resp, $httpCode] = $reqFn('POST', $apiBase . '/reg', $body);
    $data = is_string($resp) ? json_decode($resp, true) : null;
    if (is_array($data) && !empty($data['id']) && !empty($data['token'])) {
        [$patchResp, $patchCode] = $reqFn(
            'PATCH',
            $apiBase . '/reg/' . rawurlencode($data['id']),
            json_encode(['warp_enabled' => true]),
            ['Authorization: Bearer ' . $data['token']]
        );
        $patchData = is_string($patchResp) ? json_decode($patchResp, true) : null;
        if (empty($patchData['warp_enabled'])) {
            return ['error' => 'حساب WARP ساخته شد ولی فعال‌سازی‌اش در کلودفلر ناموفق بود (HTTP ' . $patchCode . '). دوباره تلاش کن.'];
        }
        // Re-fetch so addresses/peers/client_id match the enabled account.
        [$getResp] = $reqFn('GET', $apiBase . '/reg/' . rawurlencode($data['id']), null, ['Authorization: Bearer ' . $data['token']]);
        $getData = is_string($getResp) ? json_decode($getResp, true) : null;
        if (is_array($getData) && !empty($getData['config'])) $data = $getData;
    }
    $peer = $data['config']['peers'][0] ?? null;
    $addrs = $data['config']['interface']['addresses'] ?? null;
    if (!is_array($data) || !$peer || !$addrs || empty($peer['public_key'])) {
        return ['error' => 'ثبت‌نام WARP در کلودفلر ناموفق بود (HTTP ' . $httpCode . '). چند دقیقه بعد دوباره تلاش کن.'];
    }
    $address = [];
    if (!empty($addrs['v4'])) $address[] = $addrs['v4'] . '/32';
    if (!empty($addrs['v6'])) $address[] = $addrs['v6'] . '/128';
    // Use the IPv4 endpoint, not the hostname: engage.cloudflareclient.com
    // often resolves to IPv6 first and shared hosts usually have no IPv6
    // UDP route, so the WireGuard handshake dies with
    // "sendto: operation not permitted" and every config shows -1.
    $endpoint = $peer['endpoint']['host'] ?? 'engage.cloudflareclient.com:2408';
    if (!empty($peer['endpoint']['v4'])) {
        $v4host = preg_replace('/:\d+$/', '', $peer['endpoint']['v4']);
        if (filter_var($v4host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $endpoint = $v4host . ':2408';
        }
    }
    $reserved = [];
    if (!empty($data['config']['client_id'])) {
        $raw = base64_decode($data['config']['client_id'], true);
        if ($raw !== false && strlen($raw) >= 3) {
            $reserved = [ord($raw[0]), ord($raw[1]), ord($raw[2])];
        }
    }
    return ['outbound' => [
        'protocol' => 'wireguard',
        'settings' => [
            'secretKey' => base64_encode($secret),
            'address' => $address,
            'peers' => [[
                'publicKey' => $peer['public_key'],
                'endpoint' => $endpoint,
                'allowedIPs' => ['0.0.0.0/0', '::/0'],
                'keepAlive' => 25,
            ]],
            'reserved' => $reserved,
            'mtu' => 1420,
        ],
    ]];
}

// Validate a would-be WARP state with Xray itself, then commit + restart.
// Returns [bool $ok, string $message]. On failure nothing changes.
function nrvp_apply_warp(&$cfg, $enabled, $outbound) {
    $testCfg = $cfg;
    $testCfg['warp'] = ['enabled' => $enabled, 'outbound' => $outbound];
    $configFile = $cfg['paths']['xray_config'];
    $oldConfigJson = @file_get_contents($configFile);
    nrv_build_xray_config($testCfg);
    $testOk = true;
    $testOut = '';
    if (function_exists('nrv_exec_available') && nrv_exec_available() && is_executable($cfg['paths']['xray_bin'])) {
        $out = [];
        $code = 1;
        @exec('GOMAXPROCS=1 ' . escapeshellarg($cfg['paths']['xray_bin']) . ' run -test -config ' . escapeshellarg($configFile) . ' 2>&1', $out, $code);
        $testOk = ($code === 0);
        $testOut = trim(implode(' ', $out));
    }
    if (!$testOk) {
        if ($oldConfigJson !== false) file_put_contents($configFile, $oldConfigJson);
        return [false, 'Xray این کانفیگ WARP را قبول نکرد؛ چیزی عوض نشد. ' . substr($testOut, -300)];
    }
    $cfg['warp'] = ['enabled' => $enabled, 'outbound' => $outbound];
    nrv_save_config($cfg);
    if (function_exists('nrvp_sync_stats')) nrvp_sync_stats($cfg, true, false);
    $restarted = nrv_xray_restart($cfg);
    if (!$restarted) {
        return [false, 'تنظیم WARP ذخیره شد ولی Xray بالا نیامد: ' . nrv_xray_last_error()];
    }
    return [true, $enabled ? 'WARP فعال شد و Xray ری‌استارت شد.' : 'WARP غیرفعال شد و Xray ری‌استارت شد.'];
}
