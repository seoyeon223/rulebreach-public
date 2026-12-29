php -r '$d = new PDO("sqlite:/var/www/html/Lychee/database/database.sqlite");
$d->prepare("update users set token = ? where username = ?")->execute([hash("SHA512", "rp-api-token-1"), "rpowner"]);'
exec nginx
