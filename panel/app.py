import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Literal

import asyncpg
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field, model_validator

PUBLIC_IP = os.environ["PUBLIC_IP"]
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
basic = HTTPBasic()


def auth(request: Request, cred: HTTPBasicCredentials = Depends(basic)) -> None:
    ok = secrets.compare_digest(cred.password.encode(), ADMIN_PASSWORD.encode())
    if cred.username != "admin" or not ok:
        raise HTTPException(401, "Login salah", {"WWW-Authenticate": "Basic"})
    # Header kustom memicu preflight, sehingga situs lain tidak bisa CSRF
    if request.method != "GET" and request.headers.get("x-requested-with") != "panel":
        raise HTTPException(403, "Permintaan ditolak")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.db = await asyncpg.create_pool(os.environ["DATABASE_URL"])
    yield
    await app.state.db.close()


app = FastAPI(lifespan=lifespan, dependencies=[Depends(auth)], docs_url=None,
              redoc_url=None, openapi_url=None)


class TunnelIn(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9_-]{3,32}$")
    protocol: Literal["sstp", "wireguard", "l2tp"]
    public_key: str | None = Field(None, pattern=r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")
    target_port: int = Field(8291, ge=1, le=65535)
    days: int = Field(30, ge=1, le=3650)

    @model_validator(mode="after")
    def check_key(self) -> "TunnelIn":
        if self.protocol == "wireguard" and not self.public_key:
            raise ValueError("WireGuard membutuhkan public key MikroTik")
        return self


def script_for(t: asyncpg.Record) -> str:
    accept = ("/ip firewall filter add chain=input in-interface=tunnel-remote protocol=tcp "
              f"dst-port={t['target_port']} action=accept")
    if t["protocol"] == "sstp":
        return "\n".join([
            "# Upload server.pem ke router terlebih dahulu",
            '/certificate import file-name=server.pem passphrase=""',
            "# v7",
            f"/interface sstp-client add name=tunnel-remote connect-to={PUBLIC_IP} port=8443 "
            f"user={t['name']} password={t['password']} verify-server-certificate=yes disabled=no",
            "# v6 (pakai ini sebagai ganti baris v7)",
            f"/interface sstp-client add name=tunnel-remote connect-to={PUBLIC_IP}:8443 "
            f"user={t['name']} password={t['password']} verify-server-certificate=yes disabled=no",
            accept,
        ])
    if t["protocol"] == "l2tp":
        return "\n".join([
            f"/interface l2tp-client add name=tunnel-remote connect-to={PUBLIC_IP}:1701 "
            f"user={t['name']} password={t['password']} use-ipsec=no disabled=no",
            accept,
        ])
    key_file = Path("/pub/wg.pub")
    server_key = key_file.read_text().strip() if key_file.exists() else "<VPN_BELUM_SIAP>"
    return "\n".join([
        "# Interface tunnel-remote sudah dibuat (public key-nya yang Anda daftarkan)",
        f'/interface wireguard peers add interface=tunnel-remote public-key="{server_key}" '
        f"endpoint-address={PUBLIC_IP} endpoint-port=13231 allowed-address=10.67.0.1/32 "
        "persistent-keepalive=25s",
        f"/ip address add address=10.67.0.{t['slot'] + 1}/24 interface=tunnel-remote",
        accept,
    ])


@app.get("/")
async def index() -> FileResponse:
    return FileResponse("index.html")


@app.get("/cert")
async def cert() -> FileResponse:
    return FileResponse("/certs/server.pem", filename="server.pem")


@app.get("/api/tunnels")
async def list_tunnels() -> list[dict[str, Any]]:
    rows = await app.state.db.fetch(
        "SELECT *, expires_at < now() AS expired FROM tunnels ORDER BY slot")
    return [{**{k: r[k] for k in ("id", "name", "protocol", "enabled", "online",
                                  "expired", "expires_at", "target_port")},
             "remote": f"{PUBLIC_IP}:{20000 + r['slot']}", "script": script_for(r)}
            for r in rows]


@app.post("/api/tunnels", status_code=201)
async def create_tunnel(t: TunnelIn) -> dict[str, int]:
    password = secrets.token_hex(12) if t.protocol in ("sstp", "l2tp") else None
    key = t.public_key if t.protocol == "wireguard" else None
    try:
        row = await app.state.db.fetchrow(
            """INSERT INTO tunnels (slot, name, protocol, password, public_key, target_port, expires_at)
               SELECT s, $1, $2, $3, $4, $5, now() + make_interval(days => $6)
               FROM generate_series(1, 100) s
               WHERE NOT EXISTS (SELECT 1 FROM tunnels WHERE slot = s)
               ORDER BY s LIMIT 1 RETURNING id""",
            t.name, t.protocol, password, key, t.target_port, t.days)
    except asyncpg.UniqueViolationError:
        raise HTTPException(409, "Nama atau public key sudah dipakai, atau coba ulang")
    if row is None:
        raise HTTPException(409, "Kuota 100 tunnel sudah penuh")
    return {"id": row["id"]}


async def change(sql: str, tunnel_id: int) -> None:
    if await app.state.db.fetchval(sql, tunnel_id) is None:
        raise HTTPException(404, "Tunnel tidak ditemukan")


@app.post("/api/tunnels/{tunnel_id}/toggle")
async def toggle(tunnel_id: int) -> None:
    await change("UPDATE tunnels SET enabled = NOT enabled WHERE id = $1 RETURNING id", tunnel_id)


@app.post("/api/tunnels/{tunnel_id}/extend")
async def extend(tunnel_id: int) -> None:
    await change("UPDATE tunnels SET expires_at = greatest(expires_at, now()) + interval '30 days' "
                 "WHERE id = $1 RETURNING id", tunnel_id)


@app.delete("/api/tunnels/{tunnel_id}")
async def remove(tunnel_id: int) -> None:
    await change("DELETE FROM tunnels WHERE id = $1 RETURNING id", tunnel_id)
