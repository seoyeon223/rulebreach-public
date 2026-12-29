# 격리된 네트워크에는 IPv6가 없다. 데이터베이스가 준비되면 사용자 셋과 장비 하나를 넣는다
sed -i '/\[::\]/d' /tpls/etc/nginx/nginx.conf
cat > /etc/cont-init.d/05-seed.sh <<'S'
#!/usr/bin/with-contenv sh
cd /opt/librenms
sed -i "/^INSTALL=/d" .env
artisan config:cache -n
for u in rpadmin:admin rpone:user rptwo:user; do lnms user:add -n -p Rp-pass-1234 -r ${u#*:} ${u%:*}; done
php /service/device.php
S
chmod +x /etc/cont-init.d/05-seed.sh
exec /init
