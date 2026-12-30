<?php
define('NRV_INCLUDED_AS_LIB', true);
require __DIR__ . '/NoRoot-Panel.php';
$cfg = nrv_load_config();
if ($cfg && !empty($cfg['installed'])) {
    nrv_ensure_services_running($cfg);
}
header('Content-Type: application/json');
echo json_encode(['ok' => true, 'daemon' => nrv_daemon_pid($cfg) !== null, 'xray' => nrv_xray_pid($cfg) !== null]);
