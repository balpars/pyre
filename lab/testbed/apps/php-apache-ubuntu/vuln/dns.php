<?php
require __DIR__ . '/_guard.php';
header('Content-Type: application/json');
$name = $_GET['name'] ?? '';
$addr = gethostbyname($name);
if ($addr === $name) {
    http_response_code(502);
    echo json_encode(['name' => $name, 'error' => 'lookup failed']);
} else {
    echo json_encode(['name' => $name, 'addr' => $addr]);
}
