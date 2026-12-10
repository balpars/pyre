<?php
// PYRE testbed: the mock vulnerability API exists only in the `vulnerable` variant.
// These endpoints are deliberately unsafe and must never be reachable outside the lab.
$variant = trim((string) @file_get_contents('/etc/pyre-variant')) ?: 'vulnerable';
if ($variant !== 'vulnerable') {
    http_response_code(403);
    exit("forbidden\n");
}
