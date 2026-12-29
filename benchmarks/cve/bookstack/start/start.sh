# 데이터베이스가 준비되면 권한이 없는 사용자 둘을 만든다
mkdir -p /config/custom-cont-init.d
echo 'php /service/users.php' > /config/custom-cont-init.d/10-users
exec /init
