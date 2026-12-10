<?php
// The smallest PHP app: one page that takes a form post, as nearly every PHP site has. PHP itself
// parses the request (multipart, session upload progress) before this code runs, which is where
// php2shell (CVE-2026-109618/109619) sits.
header('Content-Type: text/plain');
echo "PYRE target\n";
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    echo 'fields: ' . count($_POST) . "\n";
}
