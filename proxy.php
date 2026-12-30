<?php
/**
 * NoRoot VPN Panel — Traffic Proxy (thin client to the session-broker daemon)
 * Bulletproof Edition:
 *  - APCu RAM cache for NoRoot-Config.json (zero disk read per packet)
 *  - 2-second async self-heal kick ONLY when daemon/Xray actually 502s (30s cooldown)
 *  - Zero debug disk I/O unless bin/.debug exists
 *  - Strict sessionId validation, method allowlist (GET/POST), bounded 4MB POST read
 */

error_reporting(0);
ini_set('display_errors', 0);

ini_set('output_buffering', 'off');
ini_set('zlib.output_compression', 'off');
if (function_exists('apache_setenv')) {
    @apache_setenv('no-gzip', 1);
    @apache_setenv('no-brotli', 1);
}
while (ob_get_level() > 0) { @ob_end_clean(); }
if (function_exists('ob_implicit_flush')) { ob_implicit_flush(true); }

ignore_user_abort(true);
set_time_limit(0);

header_remove('X-Powered-By');
header('X-Accel-Buffering: no');
header('X-LiteSpeed-Cache-Control: no-cache');
header('Cache-Control: no-cache, no-store');

// ============================================================
// Load config (APCu RAM cached)
// ============================================================
$configPath = __DIR__ . '/NoRoot-Config.json';
$cfg = function_exists('apcu_fetch') ? apcu_fetch('nrv_proxy_cfg_v1') : false;
if (!is_array($cfg)) {
    if (!file_exists($configPath)) { http_response_code(502); exit; }
    $cfg = json_decode((string)@file_get_contents($configPath), true);
    if (is_array($cfg) && function_exists('apcu_store')) apcu_store('nrv_proxy_cfg_v1', $cfg, 60);
}
if (!is_array($cfg) || empty($cfg['installed'])) { http_response_code(502); exit; }
$localPort = (int)($cfg['xray']['local_port'] ?? 0);
$daemonPort = (int)($cfg['xray']['daemon_port'] ?? 10001);
if ($localPort <= 0) { http_response_code(502); exit; }

// ============================================================
// Parse & validate path/method
// ============================================================
$requestUri = $_SERVER['REQUEST_URI'] ?? '/';
if ($requestUri === '' || $requestUri[0] !== '/') {
    $requestUri = '/' . ltrim($requestUri, '/');
}
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if (!in_array($method, ['GET', 'POST'], true)) {
    http_response_code(405);
    exit;
}

$proxyPublicPath = $cfg['xray']['proxy_public_path'] ?? '/proxy.php';
$uriParts = parse_url($requestUri);
$uriPath = preg_replace('#/+#', '/', $uriParts['path'] ?? $proxyPublicPath);
$query = [];
if (!empty($uriParts['query'])) parse_str($uriParts['query'], $query);
$sessionId = $query['x_session'] ?? null;
$seq = $query['x_seq'] ?? null;
$warpMode = false;
if (strpos($uriPath, $proxyPublicPath) === 0) {
    $rest = trim(substr($uriPath, strlen($proxyPublicPath)), '/');
    if ($rest !== '') {
        $segments = explode('/', $rest);
        if ($segments[0] === 'warp') {
            $warpMode = true;
            array_shift($segments);
        }
        if (!$sessionId && !empty($segments[0])) $sessionId = urldecode($segments[0]);
        if ($seq === null && isset($segments[1]) && $segments[1] !== '') $seq = urldecode($segments[1]);
    }
}
if ($sessionId !== null && $sessionId !== '' && !preg_match('/^[a-zA-Z0-9_-]{8,64}$/', $sessionId)) {
    http_response_code(400);
    exit;
}
if ($warpMode) $localPort += 3;

$forwardPath = rtrim($proxyPublicPath, '/');
if ($sessionId) {
    $forwardPath .= '/' . rawurlencode($sessionId);
    if ($method !== 'GET' && $seq !== null && $seq !== '') {
        $forwardPath .= '?x_seq=' . rawurlencode($seq);
        if (!empty($query['x_padding'])) $forwardPath .= '&x_padding=' . rawurlencode($query['x_padding']);
    }
} else {
    $forwardPath .= '/' . (!empty($query) ? '?' . http_build_query($query) : '');
}

// ============================================================
// Debug logging (strictly off unless bin/.debug exists)
// ============================================================
define('NRVP_DEBUG_LOG', __DIR__ . '/bin/proxy-debug.log');
$nrvpDebugEnabled = file_exists(__DIR__ . '/bin/.debug');
$nrvpDebugStart = $nrvpDebugEnabled ? microtime(true) : 0;
$GLOBALS['nrvp_logged'] = !$nrvpDebugEnabled; // zero shutdown overhead in production

if ($nrvpDebugEnabled) {
    $GLOBALS['nrvp_method'] = $method;
    $GLOBALS['nrvp_forwardPath'] = $requestUri;
    $GLOBALS['nrvp_debug_start'] = $nrvpDebugStart;
    register_shutdown_function(function () {
        if ($GLOBALS['nrvp_logged']) return;
        $err = error_get_last();
        $note = $err ? ('FATAL: ' . str_replace(["\r", "\n"], ' ', $err['message']) . ' @ ' . $err['file'] . ':' . $err['line']) : 'shutdown-without-explicit-log';
        nrvp_write_log('n/a', 'none', 0, $note);
    });
}

function nrvp_write_log($daemonNote, $status, $bytesOut, $extra = '') {
    if (!empty($GLOBALS['nrvp_logged'])) return;
    $GLOBALS['nrvp_logged'] = true;
    if (@filesize(NRVP_DEBUG_LOG) > 1048576) @rename(NRVP_DEBUG_LOG, NRVP_DEBUG_LOG . '.old');
    $duration = round((microtime(true) - $GLOBALS['nrvp_debug_start']) * 1000);
    @file_put_contents(
        NRVP_DEBUG_LOG,
        sprintf(
            "[%s] %s %s | daemon=%s status=%s bytes_out=%s duration_ms=%d %s\n",
            date('H:i:s'), $GLOBALS['nrvp_method'], $GLOBALS['nrvp_forwardPath'],
            $daemonNote, $status, $bytesOut, $duration, $extra
        ),
        FILE_APPEND | LOCK_EX
    );
}

// ============================================================
// Fast self-heal trigger: runs ONLY when daemon or Xray is unreachable (502)
// ============================================================
function nrvp_trigger_fast_heal($cfg) {
    if (empty($cfg['cron_token'])) return;
    if (function_exists('apcu_add')) {
        if (!apcu_add('nrv_heal_cd_v1', 1, 25)) return;
    } else {
        $cdFile = __DIR__ . '/bin/.heal_cd';
        $mt = @filemtime($cdFile);
        if ($mt && (time() - $mt) < 25) return;
        @touch($cdFile);
    }
    $cronFile = __DIR__ . '/cron.php';
    $token = (string)$cfg['cron_token'];
    if (function_exists('exec')) {
        $disabled = explode(',', str_replace(' ', '', (string)ini_get('disable_functions')));
        if (!in_array('exec', $disabled, true)) {
            foreach (['/usr/local/bin/php', '/usr/bin/php', '/opt/cpanel/ea-php83/root/usr/bin/php', '/opt/cpanel/ea-php82/root/usr/bin/php', '/opt/cpanel/ea-php81/root/usr/bin/php'] as $c) {
                if (@is_executable($c)) {
                    $cmd = escapeshellarg($c) . ' ' . escapeshellarg($cronFile) . ' ' . escapeshellarg($token) . ' wake';
                    @exec('(command -v setsid >/dev/null 2>&1 && setsid nohup ' . $cmd . ' || nohup ' . $cmd . ') >/dev/null 2>&1 &');
                    return;
                }
            }
        }
    }
    $host = preg_replace('/:\d+$/', '', (string)($cfg['xray']['public_host'] ?? '127.0.0.1'));
    $baseDir = rtrim(str_replace('\\', '/', dirname($cfg['xray']['proxy_public_path'] ?? '/proxy.php')), '/');
    $cronUrlPath = ($baseDir === '.' || $baseDir === '/' ? '' : $baseDir) . '/cron.php?token=' . rawurlencode($token);
    $port = (int)($cfg['xray']['public_port'] ?? 80);
    $useTls = !empty($cfg['xray']['public_tls']) || $port === 443;
    $sock = @stream_socket_client(($useTls ? 'ssl://' : 'tcp://') . $host . ':' . $port, $e, $es, 1.0);
    if ($sock) {
        @fwrite($sock, "GET $cronUrlPath HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n");
        @fclose($sock);
    }
}

function nrvp_write_all($sock, $data) {
    $off = 0; $len = strlen($data);
    $deadline = microtime(true) + 2.0;
    while ($off < $len) {
        if (microtime(true) > $deadline) return false;
        $w = @fwrite($sock, substr($data, $off));
        if ($w === false) return false;
        if ($w === 0) { usleep(5000); continue; }
        $off += $w;
    }
    return true;
}

// ============================================================
// Talk to local daemon
// ============================================================
function nrvp_daemon_call($daemonPort, $command, $timeoutSec = 3) {
    $sock = @stream_socket_client("tcp://127.0.0.1:$daemonPort", $errno, $errstr, $timeoutSec);
    if (!$sock) return null;
    stream_set_timeout($sock, $timeoutSec);
    fwrite($sock, $command);
    $resp = '';
    while (!feof($sock)) {
        $chunk = fread($sock, 65536);
        if ($chunk === '' || $chunk === false) break;
        $resp .= $chunk;
    }
    $meta = stream_get_meta_data($sock);
    fclose($sock);
    if (!empty($meta['timed_out']) || $resp === '' || strpos($resp, "\n") === false) return null;
    $nl = strpos($resp, "\n");
    if ($nl !== false) {
        $head = explode(' ', trim(substr($resp, 0, $nl)));
        if (isset($head[1]) && strlen($resp) - $nl - 1 < (int)$head[1]) return null;
    }
    return $resp;
}

$nrvpDaemonOk = true;
$ensureResp = null;

if ($sessionId) {
    $realGetPath = ($method === 'GET') ? $forwardPath : '';
    $ensureResp = nrvp_daemon_call($daemonPort, 'ENSURE ' . $sessionId . ' ' . base64_encode($realGetPath) . ' ' . $localPort . "\n");
    if ($ensureResp === null) nrvp_trigger_fast_heal($cfg);
    $nrvpDaemonOk = ($ensureResp !== null && trim($ensureResp) === 'OK');
}

$nrvpStatusCode = null;
$nrvpBytesOut = 0;
$nrvpFirstDaemonStatus = '-';
$nrvpBodyLen = '-';

if ($method === 'GET' && !$nrvpDaemonOk) {
    http_response_code(502);
    $nrvpStatusCode = 502;
} elseif ($method === 'GET') {
    $idleTimeoutSec = 10.0;
    $absoluteMaxSec = 45;
    $daemonCallTimeoutSec = 4;
    $deadline = microtime(true) + $absoluteMaxSec;
    $getStartedAt = microtime(true);
    $lastActivity = microtime(true);
    $headerSent = false;
    while (microtime(true) < $deadline) {
        if (connection_aborted()) break;
        $idleLimit = $nrvpBytesOut === 0 ? 10.0 : $idleTimeoutSec;
        if (microtime(true) - $lastActivity > $idleLimit) break;
        $resp = nrvp_daemon_call($daemonPort, "GET $sessionId\n", $daemonCallTimeoutSec);
        if ($resp === null) {
            nrvp_trigger_fast_heal($cfg);
            if ($nrvpStatusCode === null) { http_response_code(502); $nrvpStatusCode = 502; }
            break;
        }
        $nl = strpos($resp, "\n");
        $head = $nl !== false ? substr($resp, 0, $nl) : $resp;
        $headParts = explode(' ', trim($head));
        $status = $headParts[0] ?? 'DEAD';
        if ($nrvpFirstDaemonStatus === '-') $nrvpFirstDaemonStatus = $status;
        $len = isset($headParts[1]) ? (int)$headParts[1] : 0;
        $payload = $nl !== false ? substr($resp, $nl + 1, $len) : '';
        if (!$headerSent) {
            http_response_code(200);
            header('Content-Type: application/octet-stream');
            $headerSent = true;
            $nrvpStatusCode = 200;
        }
        if ($len > 0) {
            echo $payload;
            @flush();
            $nrvpBytesOut += $len;
            $lastActivity = microtime(true);
        }
        if ($status === 'DEAD') {
            if ($nrvpBytesOut === 0 && microtime(true) - $getStartedAt < 8) {
                usleep(200000);
                $ensureResp = nrvp_daemon_call($daemonPort, 'ENSURE ' . $sessionId . ' ' . base64_encode($forwardPath) . ' ' . $localPort . "\n");
                $nrvpDaemonOk = ($ensureResp !== null && trim($ensureResp) === 'OK');
                if ($ensureResp === null) { nrvp_trigger_fast_heal($cfg); break; }
                if (!$nrvpDaemonOk) break;
                $lastActivity = microtime(true);
                continue;
            }
            break;
        }
    }

    if ($nrvpStatusCode === null) {
        http_response_code(200);
        header('Content-Type: application/octet-stream');
        $nrvpStatusCode = 200;
    }
} elseif ($method === 'POST' && ($seq === null || $seq === '')) {
    // stream-up upload: chunked POST with no x_seq
    $keepHeaders = ['content-type', 'x-padding', 'referer'];
    $reqHeaders = [];
    if (function_exists('getallheaders')) {
        foreach ((array)getallheaders() as $name => $value) {
            if (in_array(strtolower($name), $keepHeaders, true)) {
                $reqHeaders[] = $name . ': ' . $value;
            }
        }
    }
    $xsock = @stream_socket_client("tcp://127.0.0.1:$localPort", $errno, $errstr, 5);
    if (!$xsock) {
        nrvp_trigger_fast_heal($cfg);
        http_response_code(502);
        $nrvpStatusCode = 502;
    } else {
        $head = "POST $forwardPath HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            . ($reqHeaders ? implode("\r\n", $reqHeaders) . "\r\n" : '')
            . "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        fwrite($xsock, $head);
        $in = fopen('php://input', 'rb');
        stream_set_blocking($in, false);
        stream_set_blocking($xsock, false);
        $sent = 0;
        $respHead = '';
        $respDone = false;
        $lastActivity = microtime(true);
        while (microtime(true) - $lastActivity < 60) {
            $read = [];
            if (!feof($in)) $read[] = $in;
            if (!$respDone) $read[] = $xsock;
            if (!$read) break;
            $write = null; $except = null;
            $n = @stream_select($read, $write, $except, 1);
            if ($n === false) break;
            if ($n === 0) continue;
            foreach ($read as $r) {
                if ($r === $in) {
                    $chunk = fread($in, 65536);
                    if ($chunk === false || $chunk === '') {
                        if (feof($in)) nrvp_write_all($xsock, "0\r\n\r\n");
                        continue;
                    }
                    $sent += strlen($chunk);
                    if (!nrvp_write_all($xsock, dechex(strlen($chunk)) . "\r\n" . $chunk . "\r\n")) { $respDone = true; break; }
                    $lastActivity = microtime(true);
                } else {
                    $chunk = fread($xsock, 65536);
                    if ($chunk === false || $chunk === '') {
                        if (feof($xsock)) $respDone = true;
                        continue;
                    }
                    $lastActivity = microtime(true);
                    if ($nrvpStatusCode === null) {
                        $respHead .= $chunk;
                        $pos = strpos($respHead, "\r\n\r\n");
                        if ($pos !== false) {
                            if (preg_match('#^HTTP/\S+\s+(\d+)#', $respHead, $m)) {
                                http_response_code((int)$m[1]);
                                $nrvpStatusCode = (int)$m[1];
                            } else {
                                http_response_code(200);
                                $nrvpStatusCode = 200;
                            }
                            $rest = substr($respHead, $pos + 4);
                            if ($rest !== '') { echo $rest; @flush(); $nrvpBytesOut += strlen($rest); }
                        }
                    } else {
                        echo $chunk;
                        @flush();
                        $nrvpBytesOut += strlen($chunk);
                    }
                }
            }
            if ($respDone) break;
            if (connection_aborted()) break;
        }
        $nrvpBodyLen = $sent;
        @fclose($in);
        @fclose($xsock);
        if ($nrvpStatusCode === null) {
            http_response_code(200);
            $nrvpStatusCode = 200;
        }
    }
} else {
    // packet-up upload: bounded 4MB read
    $body = '';
    $inFh = @fopen('php://input', 'rb');
    if ($inFh) {
        while (!feof($inFh)) {
            $piece = fread($inFh, 65536);
            if ($piece === false || $piece === '') break;
            $body .= $piece;
            if (strlen($body) > 4194304) {
                @fclose($inFh);
                $GLOBALS['nrvp_logged'] = true;
                http_response_code(413);
                exit;
            }
        }
        fclose($inFh);
    }
    $nrvpBodyLen = strlen($body);

    function nrvp_get_request_headers() {
        if (function_exists('getallheaders')) {
            $h = getallheaders();
            if (is_array($h)) return $h;
        }
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (strpos($key, 'HTTP_') === 0) {
                $headers[str_replace('_', '-', substr($key, 5))] = $value;
            }
        }
        if (isset($_SERVER['CONTENT_TYPE'])) $headers['Content-Type'] = $_SERVER['CONTENT_TYPE'];
        if (isset($_SERVER['CONTENT_LENGTH'])) $headers['Content-Length'] = $_SERVER['CONTENT_LENGTH'];
        return $headers;
    }

    $reqHeadersAll = nrvp_get_request_headers();
    if ($nrvpDebugEnabled) $GLOBALS['nrvp_header_names'] = implode(',', array_keys($reqHeadersAll));

    $keepHeaders = ['content-type', 'x-padding', 'referer'];
    $forwardHeaders = [];
    foreach ($reqHeadersAll as $name => $value) {
        if (!in_array(strtolower($name), $keepHeaders, true)) continue;
        $forwardHeaders[] = $name . ': ' . $value;
    }

    $targetUrl = 'http://127.0.0.1:' . $localPort . $forwardPath;
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => $targetUrl,
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => $forwardHeaders,
        CURLOPT_POSTFIELDS => $body,
        CURLOPT_HEADER => false,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => 30,
        CURLOPT_LOW_SPEED_LIMIT => 1,
        CURLOPT_LOW_SPEED_TIME => 15,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
        CURLOPT_HEADERFUNCTION => function ($ch, $headerLine) use (&$nrvpStatusCode) {
            $len = strlen($headerLine);
            $trimmed = trim($headerLine);
            if ($trimmed === '') return $len;
            if (preg_match('#^HTTP/\S+\s+(\d+)#', $trimmed, $m)) {
                $code = (int)$m[1];
                if ($code >= 100 && $code < 200) return $len; // ignore 100 Continue
                http_response_code($code);
                $nrvpStatusCode = $code;
                return $len;
            }
            $colonPos = strpos($trimmed, ':');
            if ($colonPos === false) return $len;
            $name = trim(substr($trimmed, 0, $colonPos));
            $lname = strtolower($name);
            $skip = ['connection', 'transfer-encoding', 'content-length', 'keep-alive', 'upgrade'];
            if (in_array($lname, $skip, true)) return $len;
            header($name . ': ' . trim(substr($trimmed, $colonPos + 1)), false);
            return $len;
        },
        CURLOPT_WRITEFUNCTION => function ($ch, $data) use (&$nrvpBytesOut) {
            echo $data;
            @flush();
            $nrvpBytesOut += strlen($data);
            return strlen($data);
        },
    ]);
    curl_exec($ch);
    curl_close($ch);

    if ($nrvpStatusCode === null) {
        nrvp_trigger_fast_heal($cfg);
        http_response_code(502);
        $nrvpStatusCode = 502;
    }
}

if ($nrvpDebugEnabled) {
    nrvp_write_log(
        $nrvpDaemonOk ? 'ok' : ('FAIL(' . ($ensureResp === null ? 'unreachable' : trim($ensureResp)) . ')'),
        $nrvpStatusCode ?? 'none',
        $nrvpBytesOut,
        'fwd=' . $forwardPath . ' ensure=' . ($ensureResp === null ? 'null' : trim($ensureResp))
            . ' firstDaemon=' . $nrvpFirstDaemonStatus . ' bodyLen=' . $nrvpBodyLen . ' headers=' . ($GLOBALS['nrvp_header_names'] ?? '-')
    );
}

exit;