#!/bin/sh
set -eu
IP="${1:-203.190.43.51}"
mkdir -p data/pub
[ -f data/server.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -subj "/CN=$IP" -addext "subjectAltName=IP:$IP" -keyout data/server.key -out data/server.pem
[ -f .env ] || (umask 077; printf 'PUBLIC_IP=%s\nDB_PASSWORD=%s\nADMIN_PASSWORD=%s\n' \
  "$IP" "$(openssl rand -hex 16)" "$(openssl rand -hex 10)" > .env)
modprobe ppp_generic
modprobe wireguard
printf 'ppp_generic\nwireguard\n' > /etc/modules-load.d/tunnel.conf
docker compose up -d --build
echo "Login dashboard: admin / $(grep ^ADMIN_PASSWORD .env | cut -d= -f2)"
