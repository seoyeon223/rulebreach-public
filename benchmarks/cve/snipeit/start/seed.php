<?php
chdir('/var/www/html'); require 'vendor/autoload.php';
$app = require 'bootstrap/app.php'; $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
use Illuminate\Support\Facades\DB; use Illuminate\Support\Facades\Schema;
if (!Schema::hasColumn('settings', 'login_remote_user_header_name')) exit(1);
if (DB::table('settings')->count()) exit(0);
$now = date('Y-m-d H:i:s');
DB::table('settings')->insert(['site_name' => 'rp', 'per_page' => 20, 'user_id' => 1, 'locale' => 'en', 'alert_email' => 'a@example.com', 'brand' => 1, 'default_currency' => 'USD', 'pwd_secure_min' => 8, 'created_at' => $now, 'updated_at' => $now]);
foreach (['rpadmin' => '{"superuser":"1"}', 'rpone' => '{"superuser":"-1","models.view":"-1"}', 'rptwo' => '{"superuser":"-1","models.view":"-1"}'] as $n => $p)
    DB::table('users')->insert(['username' => $n, 'first_name' => $n, 'last_name' => 'x', 'email' => "$n@example.com", 'password' => bcrypt('Rp-pass-1234'), 'permissions' => $p, 'activated' => 1, 'created_at' => $now, 'updated_at' => $now]);
$c = DB::table('categories')->insertGetId(['name' => 'rpcat', 'category_type' => 'asset', 'created_at' => $now, 'updated_at' => $now]);
$m = DB::table('manufacturers')->insertGetId(['name' => 'rpmaker', 'created_at' => $now, 'updated_at' => $now]);
DB::table('models')->insert(['name' => 'rpsecretmodel', 'model_number' => 'rp-1', 'category_id' => $c, 'manufacturer_id' => $m, 'created_at' => $now, 'updated_at' => $now]);
