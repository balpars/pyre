<?php
require __DIR__ . '/_guard.php';
$sock = @fsockopen($_GET['host'] ?? '', (int) ($_GET['port'] ?? 0), $errno, $errstr, 3);
if ($sock === false) {
    http_response_code(502);
    exit("connect failed: $errstr\n");
}
$data = $_GET['data'] ?? '';
if ($data !== '') {
    fwrite($sock, $data . "\n");
}
fclose($sock);
echo "connected\n";
