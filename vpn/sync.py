import os
import subprocess
import sys
import time
from pathlib import Path
from typing import NamedTuple

import psycopg2


class Tunnel(NamedTuple):
    slot: int
    name: str
    protocol: str
    password: str | None
    public_key: str | None
    target_port: int

    @property
    def ip(self) -> str:
        octet = 67 if self.protocol == "wireguard" else 66
        return f"10.{octet}.0.{self.slot + 1}"


def run(*cmd: str, stdin: str | None = None, check: bool = True) -> str:
    return subprocess.run(cmd, input=stdin, text=True, capture_output=True,
                          check=check, timeout=30).stdout


def private(path: str, text: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.touch(mode=0o600)
    p.write_text(text)


def apply(tunnels: list[Tunnel]) -> None:
    private("/etc/ppp/chap-secrets", "".join(
        f"{t.name} * {t.password} {t.ip}\n" for t in tunnels if t.protocol in ("sstp", "l2tp")))
    conf = f"[Interface]\nListenPort = 13231\nPrivateKey = {Path('/data/wg.key').read_text().strip()}\n"
    conf += "".join(f"[Peer]\nPublicKey = {t.public_key}\nAllowedIPs = {t.ip}/32\n"
                    for t in tunnels if t.protocol == "wireguard")
    private("/run/wg.conf", conf)
    run("wg", "syncconf", "wg0", "/run/wg.conf")
    dnat = "".join(f'iifname "eth0" tcp dport {20000 + t.slot} dnat to {t.ip}:{t.target_port}\n'
                   for t in tunnels)
    run("nft", "-f", "-", stdin=f"""
add table ip tunnel
flush table ip tunnel
table ip tunnel {{
  chain pre {{
    type nat hook prerouting priority dstnat;
    {dnat}
  }}
  chain post {{
    type nat hook postrouting priority srcnat;
    oifname "ppp*" ct status dnat masquerade
    oifname "wg0" ct status dnat masquerade
  }}
  chain forward {{
    type filter hook forward priority filter;
    iifname "ppp*" ct state new drop
    iifname "wg0" ct state new drop
  }}
  chain input {{
    type filter hook input priority filter;
    iifname "ppp*" ct state new drop
    iifname "wg0" ct state new drop
  }}
}}
""")


def setup_wg() -> None:
    key = Path("/data/wg.key")
    if not key.exists():
        private(str(key), run("wg", "genkey"))
    Path("/data/pub").mkdir(parents=True, exist_ok=True)
    Path("/data/pub/wg.pub").write_text(run("wg", "pubkey", stdin=key.read_text()))
    run("ip", "link", "add", "wg0", "type", "wireguard", check=False)
    run("ip", "address", "replace", "10.67.0.1/24", "dev", "wg0")
    run("ip", "link", "set", "wg0", "mtu", "1420", "up")


def online_names(tunnels: list[Tunnel]) -> list[str]:
    ppp = run("accel-cmd", "show", "sessions", "username", check=False).split()
    recent = {
        key for key, stamp in (line.split() for line in
                               run("wg", "show", "wg0", "latest-handshakes").splitlines())
        if time.time() - int(stamp) < 180
    }
    return [t.name for t in tunnels
            if (t.protocol in ("sstp", "l2tp") and t.name in ppp) or t.public_key in recent]


def main() -> None:
    setup_wg()
    apply([])
    accel = subprocess.Popen(["accel-pppd", "-c", "/etc/accel-ppp.conf"])
    current: set[Tunnel] = set()
    while accel.poll() is None:
        time.sleep(5)
        try:
            db = psycopg2.connect(os.environ["DATABASE_URL"], connect_timeout=5)
            try:
                with db, db.cursor() as cur:
                    cur.execute("SELECT slot, name, protocol, password, public_key, target_port "
                                "FROM tunnels WHERE enabled AND expires_at > now()")
                    wanted = {Tunnel(*row) for row in cur.fetchall()}
                    if wanted != current:
                        apply(list(wanted))
                        run("accel-cmd", "reload")
                        for old in current - wanted:
                            if old.protocol in ("sstp", "l2tp"):
                                run("accel-cmd", "terminate", "username", old.name, check=False)
                            run("conntrack", "-D", "--reply-src", old.ip, check=False)
                        current = wanted
                    cur.execute("UPDATE tunnels SET online = (name = ANY(%s::text[]))",
                                (online_names(list(wanted)),))
            finally:
                db.close()
        except (psycopg2.Error, subprocess.SubprocessError, OSError, ValueError) as exc:
            print(f"sync gagal: {exc} {getattr(exc, 'stderr', '') or ''}", file=sys.stderr)
    sys.exit(accel.returncode or 1)


if __name__ == "__main__":
    main()
