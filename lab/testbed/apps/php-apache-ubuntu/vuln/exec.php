<?php
require __DIR__ . '/_guard.php';
$commands = ['id' => ['id'], 'uname' => ['uname', '-a']]; // fixed, harmless commands only
$argv = $commands[$_GET['cmd'] ?? 'id'] ?? null;
if ($argv === null) {
    http_response_code(400);
    exit("unknown command\n");
}
// An array command is executed directly, without a shell.
$proc = proc_open($argv, [1 => ['pipe', 'w']], $pipes);
header('Content-Type: text/plain');
echo stream_get_contents($pipes[1]);
proc_close($proc);
