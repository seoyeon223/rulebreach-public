# 격리된 네트워크에는 IPv6가 없다
sed -i '/\[::\]/d' /tpls/etc/nginx/nginx.conf
exec /init
