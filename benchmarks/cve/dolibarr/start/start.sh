# 회사 정보를 채워 처음 설정 화면을 지나고, 입금 기록 하나를 넣는다
mkdir -p /var/www/scripts/docker-init.d
cp /service/seed.sql /var/www/scripts/docker-init.d/
exec docker-run.sh apache2-foreground
