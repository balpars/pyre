<?php
require __DIR__ . '/_guard.php';
$data = @file_get_contents($_GET['path'] ?? '');
if ($data === false) {
    http_response_code(404);
    exit("not found\n");
}
header('Content-Type: application/octet-stream');
echo $data;
