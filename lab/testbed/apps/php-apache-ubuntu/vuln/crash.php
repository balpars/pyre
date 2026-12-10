<?php
require __DIR__ . '/_guard.php';
// Not supported here: www-data children cannot stop the root Apache master (PID 1), and a
// dead child is simply replaced. The legit-crash scenario skips this app (`not_for`).
http_response_code(501);
echo "not supported on this app\n";
