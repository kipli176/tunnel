#!/bin/sh
set -eu
IP="${1:-203.190.43.51}"
mkdir -p data/pub
# Bersihkan sisa bind-mount yang sempat jadi direktori (akibat docker compose up tanpa setup.sh)
[ -d data/server.pem ] && rm -rf data/server.pem
[ -d data/server.key ] && rm -rf data/server.key
[ -f data/server.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -subj "/CN=$IP" -addext "subjectAltName=IP:$IP" -keyout data/server.key -out data/server.pem
[ -f .env ] || (umask 077; printf 'PUBLIC_IP=%s\nDB_PASSWORD=%s\nADMIN_PASSWORD=%s\n' \
  "$IP" "$(openssl rand -hex 16)" "$(openssl rand -hex 10)" > .env)
# modprobe ada di /sbin atau /usr/sbin yang kadang tidak masuk PATH
if command -v modprobe >/dev/null 2>&1; then
  MODPROBE=modprobe
elif [ -x /sbin/modprobe ]; then
  MODPROBE=/sbin/modprobe
elif [ -x /usr/sbin/modprobe ]; then
  MODPROBE=/usr/sbin/modprobe
else
  echo "modprobe tidak ditemukan. Pasang kmod: sudo apt-get install -y kmod" >&2
  exit 1
fi
"$MODPROBE" ppp_generic
"$MODPROBE" wireguard
printf 'ppp_generic\nwireguard\n' > /etc/modules-load.d/tunnel.conf
docker compose up -d --build
echo "Login dashboard: admin / $(grep ^ADMIN_PASSWORD .env | cut -d= -f2)"
