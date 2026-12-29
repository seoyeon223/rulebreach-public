# 처음 설정을 마친 상태로 만들고, 권한이 없는 사용자 둘과 모델 하나를 넣는다
cd /var/www/html
sed 's|^exec supervisord|php /service/seed.php\nexec supervisord|' /startup.sh > /tmp/startup.sh
sed -i 's|^php /service/seed.php|&; chown -R docker storage|' /tmp/startup.sh
until php -r 'new PDO("mysql:host=db;dbname=snipeit","app","rootpass");' 2>/dev/null; do sleep 2; done
exec bash /tmp/startup.sh
