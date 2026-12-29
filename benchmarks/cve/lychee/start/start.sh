# IPv6가 없는 컴퓨터에서도 nginx가 뜨게 하고, 점검에 쓸 API 토큰을 관리자에게 준다
sed -i '/::/d' /etc/nginx/nginx.conf
exec /entrypoint.sh sh /service/token.sh
