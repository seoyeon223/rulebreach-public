# 설치를 마치고 읽기만 할 수 있는 사용자를 만든다
cd /var/www/html
until php -r 'new PDO("mysql:host=db;dbname=leantime","app","rootpass");' 2>/dev/null; do sleep 2; done
php bin/leantime db:migrate -n --email=admin@example.com --password='Rp-pass-1234!Aa' --company-name=rp --first-name=a --last-name=b
php bin/leantime user:add -n --email=rpone@example.com --password='Rp-pass-1234!Aa' --role=readonly --first-name=c --last-name=d
exec /start.sh
