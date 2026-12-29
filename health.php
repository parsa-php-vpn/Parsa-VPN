<?php
// Lightweight health check for UptimeRobot: daemon PING/PONG + xray port.
$cfg = json_decode((string)@file_get_contents(__DIR__ . '/NoRoot-Config.json'), true);
$daemonPort = (int)($cfg['xray']['daemon_port'] ?? 10001);
$xrayPort = (int)($cfg['xray']['local_port'] ?? 10000);
$ok = false;
$s = @stream_socket_client("tcp://127.0.0.1:$daemonPort", $e, $es, 2);
if ($s) { fwrite($s, "PING\n"); stream_set_timeout($s, 2); $ok = trim((string)fgets($s)) === 'PONG'; fclose($s); }
$x = @stream_socket_client("tcp://127.0.0.1:$xrayPort", $e, $es, 2);
if ($x) fclose($x); else $ok = false;
http_response_code($ok ? 200 : 503);
header('Content-Type: text/plain');
echo $ok ? 'OK' : 'DOWN';
