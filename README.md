# Panel Tunnel MikroTik

## Pasang (mini PC, Linux + Docker Compose)
    unzip tunnel.zip && cd tunnel
    sudo sh setup.sh 203.190.43.51

Dashboard: https://IP_LAN_MINIPC:8000 (user `admin`, password ada di `.env`).
Peringatan sertifikat di browser wajar (self-signed). Jangan forward port 8000 dari internet.

## CCR2004 (ganti 10.99.99.2 dengan IP mini PC)
    /ip firewall nat
    add chain=dstnat dst-address=203.190.43.51 protocol=tcp dst-port=8443,20001-20100 action=dst-nat to-addresses=10.99.99.2
    add chain=dstnat dst-address=203.190.43.51 protocol=udp dst-port=1701,13231 action=dst-nat to-addresses=10.99.99.2

Tetap isolasi mini PC di DMZ (drop koneksi baru dari DMZ ke LAN dan router).

## Cek
    docker compose ps
    docker compose logs -f vpn

Backup folder `data/`, file `.env`, dan database.
