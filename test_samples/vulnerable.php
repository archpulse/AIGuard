<?php

// SEC-014: Mailgun API Key
$mailgun_key = "key-0123456789abcdef0123456789abcdef";

// VLN-018: PHP Code Injection (preg_replace /e)
$text = $_GET['text'];
$replacement = preg_replace("/(.*)/e", "strtoupper('\\1')", $text);
echo $replacement;

// VLN-019: Predictable Pseudorandom Number Generator
$session_token = md5(mt_rand());
echo "Session: " . $session_token;

?>
