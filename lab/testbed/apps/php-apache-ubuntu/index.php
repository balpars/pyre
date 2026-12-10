<?php
// PYRE testbed app: PHP under Apache on Ubuntu. Lab-only; deliberately simple.
header('Content-Type: application/json');
$variant = trim((string) @file_get_contents('/etc/pyre-variant')) ?: 'vulnerable';
echo json_encode(['app' => 'php-apache-ubuntu', 'variant' => $variant]);
