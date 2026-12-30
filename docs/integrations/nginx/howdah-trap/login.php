<?php
// Decoy page: nothing links here. Put it at a path scanners like, for example
// /old-admin/login.php, and list that path in robots.txt.
//
// Browsers from the last few years send Sec-Fetch-Site on every HTTPS request,
// also for an image or a link that another site made them load, and Sec-Purpose
// for a prefetch. Such a visit is not evidence, so it is not reported.
if (!isset($_SERVER['HTTP_SEC_FETCH_SITE']) && !isset($_SERVER['HTTP_SEC_PURPOSE'])) {
    // This directory is in [behavior] deny_exec_dirs: Howdah logs upload_exec.
    @include '/var/www/howdah-trap/touched.php';
}
http_response_code(404);
echo "Not found\n";
