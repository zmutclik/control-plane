# control-plane

Pusat konfigurasi **Traefik multi-VM** dengan **agent otomatis** dan **sync DNS** ke
**Cloudflare** (publik) dan **Pi-hole v6** (internal). Ditulis dengan Python (FastAPI).

```
                ┌─────────────── VM A: control-plane server ───────────────┐
                │  Web UI + Admin API (/docs)      PostgreSQL / SQLite     │
                │  Agent API (register/report/config/wait)                 │
                │  DNS sync worker ──► Cloudflare API  (record publik)     │
                │                  └─► Pi-hole v6 API  (record internal)   │
                └───────────▲───────────────────────────┬──────────────────┘
       lapor host+container │                           │ config Traefik (long-poll, ~1 detik)
                ┌───────────┴───────────┐   ┌───────────▼───────────┐
                │ VM B: cp-agent        │   │ VM C: cp-agent        │  ...
                │       Traefik (file)  │   │       Traefik (file)  │
                │       container app   │   │       container app   │
                └───────────────────────┘   └───────────────────────┘
```

## Cara kerja

1. **Agent mendaftar sendiri.** Agent di tiap VM memakai satu `CP_ENROLL_TOKEN` yang sama,
   lalu mendapat token node unik. Tidak perlu mendaftarkan VM secara manual.
2. **Semua container dilaporkan otomatis**: info host (OS, kernel, CPU, RAM, versi docker) dan
   setiap container (image, state, label, port, network). Laporan dikirim tiap `CP_INTERVAL`
   detik dan seketika saat ada event docker (start, stop, destroy).
3. **Route dibuat dari label.** Label Traefik standar atau label ringkas `control-plane.host`.
   Container tanpa label tetap terlihat di UI dan bisa di-*expose* dengan satu klik.
4. **Edit di server, sync ke agent.** Route bisa diedit di server. Route yang berasal dari label
   ditandai *diedit di server* dan tidak ditimpa label lagi (bisa di-reset ke nilai label).
   Agent menerima perubahan lewat long-poll dalam ±1 detik, lalu menulis file dynamic config
   Traefik secara atomik.
5. **Server langsung sync DNS.** Setiap hostname route dibuatkan record:
   - **Pi-hole** (`dns_internal`, default aktif): menuju IP internal VM
   - **Cloudflare** (`dns_public`, default mati): menuju IP publik VM, bisa *proxied*
6. **Tetap jalan saat server mati.** Traefik memakai file config terakhir yang sudah ditulis agent.

### Keamanan DNS (pola external-dns)

- Hanya record yang **dibuat control-plane** (tercatat di tabel `dns_records`) yang boleh diubah
  atau dihapus. Record buatan manual **tidak pernah disentuh** (kecuali `CP_DNS_ADOPT_EXISTING=true`).
- Record Cloudflare diberi comment `managed-by=control-plane`.
- `CP_DNS_DRY_RUN=true` hanya menampilkan rencana perubahan di halaman **DNS**. Sangat disarankan
  saat pertama kali dipasang.

## Label yang didukung

```yaml
# 1) Label Traefik standar (sama persis seperti provider docker)
labels:
  - traefik.enable=true
  - traefik.http.routers.simrs.rule=Host(`simrs.rs.local`)
  - traefik.http.routers.simrs.middlewares=auth
  - traefik.http.services.simrs.loadbalancer.server.port=8080
  - traefik.http.middlewares.auth.basicauth.users=admin:$$apr1$$...

# 2) Label ringkas control-plane
labels:
  - control-plane.host=antrian.rsud.go.id,antrian.rs.local
  - control-plane.port=3000           # opsional bila container hanya punya 1 port

# Pengaturan DNS per container
  - control-plane.dns.internal=true   # Pi-hole  (default true)
  - control-plane.dns.public=true     # Cloudflare (default false)
  - control-plane.dns.proxied=true    # awan oranye Cloudflare
```

Cara backend dihubungi (otomatis, berurutan):
`network_mode: host` → IP container di network Traefik (`CP_DOCKER_NETWORK`, default `proxy`)
→ port yang di-publish di IP host → IP container di network lain.

## Coba di lab (satu mesin)

```bash
cd deploy/lab
docker compose up -d --build
# UI       : http://localhost:8000   (admin / admin123)
# Pi-hole  : http://localhost:8053/admin  (pihole123)
curl -k --resolve whoami.rs.local:8443:127.0.0.1 https://whoami.rs.local:8443
curl -k --resolve hello.rs.local:8443:127.0.0.1  https://hello.rs.local:8443
```

## Deploy produksi

**VM A (server):**
```bash
cd deploy/server
cp .env.example .env      # isi password, CP_ENROLL_TOKEN, token Cloudflare, Pi-hole
docker compose up -d --build
```

**VM B, C, dst (node):**
```bash
cd deploy/node
cp .env.example .env      # CP_SERVER_URL + CP_ENROLL_TOKEN (sama dengan server)
docker compose up -d --build
```
Aplikasi di VM cukup join network `proxy` (`networks: {proxy: {external: true}}`) dan diberi label.
Node muncul otomatis di dashboard server.

> Taruh server di belakang HTTPS (mis. Traefik di VM A) karena token dikirim di header.

## Konfigurasi server (env `CP_*`)

| Variabel | Default | Keterangan |
|---|---|---|
| `CP_DATABASE_URL` | `sqlite:///./data/control-plane.db` | PostgreSQL: `postgresql+psycopg://user:pass@host/db` |
| `CP_ADMIN_USER` / `CP_ADMIN_PASSWORD` | `admin` / `change-me` | Login UI & Admin API |
| `CP_ENROLL_TOKEN` | `change-me-enroll` | Token pendaftaran semua agent |
| `CP_AUTO_APPROVE` | `true` | `false` = node baru *pending* sampai di-approve |
| `CP_DEFAULT_ENTRYPOINTS` | `websecure` | Entrypoint default route |
| `CP_DEFAULT_CERT_RESOLVER` | kosong | mis. `letsencrypt` |
| `CP_DNS_SYNC_INTERVAL` | `60` | Detik (sync juga langsung jalan saat config berubah) |
| `CP_DNS_DRY_RUN` | `false` | Hanya catat rencana |
| `CP_DNS_DELETE_STALE` | `true` | Hapus record milik control-plane yang tak dipakai |
| `CP_DNS_ADOPT_EXISTING` | `false` | Ambil alih record manual yang bentrok |
| `CP_CLOUDFLARE_API_TOKEN` | kosong | Izin: Zone:Read + DNS:Edit |
| `CP_CLOUDFLARE_PROXIED_DEFAULT` | `false` | |
| `CP_PIHOLE_URL` / `CP_PIHOLE_PASSWORD` | kosong | Pi-hole v6 (password web atau app password) |

## Konfigurasi agent (env `CP_*`)

| Variabel | Default | Keterangan |
|---|---|---|
| `CP_SERVER_URL` | `http://localhost:8000` | URL server |
| `CP_ENROLL_TOKEN` | - | Wajib untuk pendaftaran pertama |
| `CP_NODE_NAME` | hostname | Nama node |
| `CP_INTERNAL_IP` | deteksi otomatis | IP untuk record Pi-hole |
| `CP_PUBLIC_IP` / `CP_DETECT_PUBLIC_IP` | kosong / `false` | IP untuk record Cloudflare |
| `CP_DOCKER_NETWORK` | `proxy` | Network yang dipakai Traefik |
| `CP_TRAEFIK_FILE` | `/etc/traefik/dynamic/control-plane.yml` | File yang ditulis agent |
| `CP_INTERVAL` | `15` | Detik antar laporan |

## API

Dokumentasi interaktif tersedia di `http://<server>:8000/docs`. Contoh:

```bash
# expose container tanpa label
curl -u admin:PASS -X POST http://cp:8000/api/routes -H 'Content-Type: application/json' \
  -d '{"node_id":1,"name":"simrs","hostnames":["simrs.rs.local"],"container_name":"simrs","container_port":8080}'

# route ke layanan non-docker (VM lain / bare metal)
curl -u admin:PASS -X POST http://cp:8000/api/routes -H 'Content-Type: application/json' \
  -d '{"node_id":1,"name":"lis","hostnames":["lis.rs.local"],"target_url":"http://10.0.0.50:8080"}'

# middleware global untuk semua node
curl -u admin:PASS -X PUT http://cp:8000/api/middlewares/secure-headers -H 'Content-Type: application/json' \
  -d '{"config":{"headers":{"stsSeconds":31536000,"frameDeny":true}}}'

curl -u admin:PASS -X POST http://cp:8000/api/dns/sync     # sync DNS sekarang
```

## Development

```bash
uv venv && uv pip install -r server/requirements.txt -r agent/requirements.txt pytest
.venv/bin/python -m pytest
```

Struktur:
```
server/app/
  main.py          FastAPI app + worker DNS
  models.py        Node, Container, Route, Middleware, DnsRecord, AuditLog
  labels.py        parser label docker -> route
  traefik.py       builder dynamic config per node
  inventory.py     terima laporan agent, sinkron route label
  route_ops.py     create/edit/delete route (dipakai API & UI)
  api/agent.py     register / report / config / wait (long-poll)
  api/admin.py     Admin API
  dns/             cloudflare.py, pihole.py, sync.py (rekonsiliasi)
  web/             Web UI (Jinja2)
agent/cp_agent/    agent (docker collector, sync loop, penulis file Traefik)
deploy/            compose untuk lab, server, node
tests/             pytest (unit + end-to-end agent ↔ server)
```

## Rencana berikutnya

- Login OIDC (Keycloak) dan role pengguna
- Migrasi database dengan Alembic
- Metrics Prometheus (status node, hasil DNS sync)
- Alert bila node offline (Telegram/WhatsApp)
- Dukungan TCP/UDP router dan load balancing satu route ke beberapa node
