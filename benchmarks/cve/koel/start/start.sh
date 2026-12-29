# 설정 파일을 만들고 데이터베이스를 기다린다
cd /var/www/html
sed -e 's|^APP_URL=.*|APP_URL=http://target|' -e 's|^APP_KEY=.*|APP_KEY=base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=|' -e 's|^DB_HOST=.*|DB_HOST=db|' -e 's|^DB_USERNAME=.*|DB_USERNAME=app|' -e 's|^DB_PASSWORD=.*|DB_PASSWORD=rootpass|' .env.example > .env
chown www-data .env
until php -r 'new PDO("mysql:host=db;dbname=koel","app","rootpass");' 2>/dev/null; do sleep 2; done
su -s /bin/sh -c 'php artisan koel:init --no-assets --no-scheduler --no-interaction' www-data
exec docker-php-entrypoint apache2-foreground
