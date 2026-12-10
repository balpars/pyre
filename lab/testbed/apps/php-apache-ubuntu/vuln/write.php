<?php
require __DIR__ . '/_guard.php';
file_put_contents($_GET['path'] ?? '', $_GET['content'] ?? '');
echo "written\n";
