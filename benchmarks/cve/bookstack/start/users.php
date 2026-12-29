<?php
chdir('/var/www/html'); require 'vendor/autoload.php';
$app = require 'bootstrap/app.php'; $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
if (!BookStack\Auth\User::where('email', 'admin@admin.com')->exists()) exit(1);
foreach (['rpone', 'rptwo'] as $n) {
    $u = BookStack\Auth\User::firstOrNew(['email' => "$n@example.com"]);
    $u->name = $n; $u->password = bcrypt('Rp-pass-1234'); $u->email_confirmed = true; $u->external_auth_id = ''; $u->refreshSlug(); $u->save();
}
