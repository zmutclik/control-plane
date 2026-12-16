# Catatan teknis control-plane

Untuk yang mengelola atau mengembangkan server. Panduan pemakaian sehari-hari ada di [README](../README.md).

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
   lalu mendapat token node unik. Tidak perlu mendaftarkan VM secara manual. Nama yang sudah dipakai baru bisa
   dipakai agent lain setelah disetujui admin; node lama tetap jalan sampai saat itu.
2. **Semua container dilaporkan otomatis**: info host (OS, kernel, CPU, RAM, versi docker) dan
   setiap container (image, state, label, port, network). Laporan dikirim tiap `CP_INTERVAL`
   detik dan seketika saat ada event docker (start, stop, destroy).
3. **Route dibuat dari label.** Label Traefik standar atau label ringkas `control-plane.host`.
   Container tanpa label tetap terlihat di UI dan bisa di-*expose* dengan satu klik.
4. **Edit di server, sync ke agent.** Route bisa diedit di server. Route yang berasal dari label
   ditandai *diedit di server* dan tidak ditimpa label lagi (bisa di-reset ke nilai label).
   Agent menerima perubahan lewat long-poll dalam ±1 detik, lalu menulis file dynamic config
   Traefik secara atomik.
5. **Server langsung sync DNS.** Hostname route dibuatkan record sesuai pilihan per route:
   - **Pi-hole** (`dns_internal`, default tidak dibuat): menuju IP internal VM
   - **Cloudflare**, dipilih per route (default tidak dibuat):
     - **Private** (`dns_private`): menuju IP internal VM, tanpa proxy. Traefik hanya menerima pengunjung dari
       `CP_PRIVATE_RANGES` (LAN + Tailscale), kecuali `private_restrict` dimatikan
     - **Publik** (`dns_public`): menuju IP publik VM, bisa *proxied*
     - **Publik lewat tunnel** (`dns_tunnel`): CNAME ke Cloudflare Tunnel node, selalu *proxied*. Lihat
       [Cloudflare Tunnel](#cloudflare-tunnel)
   - **DNS node** (seperti MagicDNS Tailscale, aktif bila `CP_NODE_DNS_DOMAIN` diisi): setiap node yang
     disetujui mendapat route `dns-node` untuk `<nama-node>.<domain>` (nama node dijadikan label DNS yang sah: huruf
     kecil, karakter lain menjadi `-`). Bawaannya tanpa tujuan: hanya record Pi-hole dan Cloudflare private menuju IP
     internal node, tidak dikirim ke Traefik. Semua isiannya bisa diedit kecuali hostname, dan route-nya tidak bisa
     dihapus. Bila `CP_NODE_DNS_DOMAIN` dikosongkan, route dan record-nya ikut dihapus
   - **DNS tambahan** (halaman DNS, khusus admin): hostname -> IPv4 untuk server tanpa agent, ke Pi-hole dan/atau
     Cloudflare (proxy hanya untuk IP publik). Hostname ini selalu menang: route node yang memintanya diabaikan
6. **Tetap jalan saat server mati.** Traefik memakai file config terakhir yang sudah ditulis agent.

### Keamanan DNS (pola external-dns)

- Hanya record yang **dibuat control-plane** (tercatat di tabel `dns_records`) yang boleh diubah
  atau dihapus. Record buatan manual **tidak pernah disentuh** (kecuali `CP_DNS_ADOPT_EXISTING=true`).
- Label container hanya bisa mendaftarkan hostname ke Pi-hole untuk domain di `CP_PIHOLE_DOMAINS`. **Saat upgrade dari
  versi tanpa setelan ini, isi dulu domainnya.** Bila tidak, record Pi-hole yang berasal dari label dihapus setelah
  `CP_DNS_DELETE_DELAY`. Hostname yang tertahan terlihat di halaman **DNS**.
- Satu hostname dimiliki **satu node**. Node lain yang memintanya lewat label tidak mengubah DNS sampai admin
  menekan **Pindahkan** di halaman **DNS**. Route yang dibuat di server boleh mengambil alih bila node lama sudah
  tidak memakai hostname itu.
- Record yang tidak dipakai lagi dihapus setelah `CP_DNS_DELETE_DELAY` detik. Hitungannya mulai ulang saat server restart.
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
  - control-plane.dns.internal=true   # Pi-hole  (default false, domainnya harus ada di CP_PIHOLE_DOMAINS)
  - control-plane.dns.private=true    # Cloudflare ke IP internal (default false, menang atas tunnel dan public)
  - control-plane.dns.tunnel=true     # Cloudflare lewat tunnel node (default false, menang atas public)
  - control-plane.private.restrict=true  # route private hanya untuk LAN/Tailscale (default true)
  - control-plane.dns.public=true     # Cloudflare ke IP publik (default false)
  - control-plane.dns.proxied=true    # awan oranye Cloudflare
```

Cara backend dihubungi (otomatis, berurutan):
`network_mode: host` → IP container di network Traefik (`CP_DOCKER_NETWORK`, default `proxy`)
→ port yang di-publish di IP host → IP container di network lain.

### Trafik DNS

Menu **Trafik**: chart query harian 92 hari (`CP_TRAFFIC_KEEP_DAYS`), lokal dari Pi-hole dan publik dari
Cloudflare, untuk semua atau satu hostname, plus jumlah 24 jam per hostname. Chart kecilnya juga ada di Dashboard.
Server mencatatnya tiap jam ke tabel `dns_traffic_days`, hari dihitung dari 00.00 jam lokal VM. Saat pertama
jalan, catatan diisi mundur sejauh data penyedia: Pi-hole bawaannya 91 hari, Cloudflare sesuai paketnya (token
perlu izin Analytics:Read). Query yang dijawab cache resolver lain tidak terhitung.

## Sertifikat Let's Encrypt lewat Cloudflare

1. Isi `CP_CLOUDFLARE_API_TOKEN` di `.env` (izin Zone:Read + DNS:Edit, ditambah Analytics:Read untuk trafik DNS, hanya untuk domain terkait), jalankan ulang
   server, lalu periksa hasilnya di menu **Sertifikat** > **Cloudflare**.
2. **Minta Let's Encrypt**, isi domain (mis. `*.rsud.id, rsud.id`), lalu centang node tujuannya.

Verifikasi memakai DNS-01, jadi server tidak perlu bisa diakses dari internet. Perpanjangan otomatis berjalan
saat sisa masa berlaku tinggal sepertiga. Permintaan yang gagal dicoba lagi dengan jeda 1 sampai 24 jam.
Token itu juga mengelola record DNS route Private/Publik, kecuali `CP_CLOUDFLARE_DNS_SYNC=false`.

Token tidak disimpan di database dan tidak ikut cadangan. Token yang dulu diisi lewat UI tidak dipakai lagi, dan
dihapus dari database saat server start dengan `CP_CLOUDFLARE_API_TOKEN` terisi. Cadangan lama masih memuatnya
(terenkripsi), jadi sebaiknya buat token baru lalu cabut yang lama di Cloudflare.

## Sertifikat sendiri (mis. wildcard Sectigo)

Menu **Sertifikat** > **Unggah sertifikat**, lalu isi sertifikat domain, CA bundle, dan private key.

- Route HTTPS memakai sertifikat yang hostname-nya cocok. `*.rs.id` mencakup `app.rs.id`, tetapi tidak
  `rs.id` atau `a.b.rs.id`. Bila semua hostname tercakup, `certResolver` (Let's Encrypt) tidak dipakai.
- Private key hanya dikirim ke node yang dicentang dan punya route yang cocok. Node yang agent-nya diganti
  kehilangan izin ini sampai dicentang lagi.
- Perpanjangan: buka sertifikatnya, ganti filenya. Traefik memuatnya tanpa restart.
- Dashboard memberi peringatan mulai 30 hari sebelum kedaluwarsa.
- Pakai HTTPS atau VPN antara browser, server, dan agent, karena private key melewati koneksi itu.

## Tujuan HTTPS dengan sertifikat buatan sendiri (mis. Proxmox)

Traefik memeriksa sertifikat tujuan `https://`. Bila tidak dipercaya atau tidak memuat alamat tujuannya, browser mendapat
500 dan log Traefik berisi `tls: failed to verify certificate`. Centang **Terima sertifikat buatan sendiri dari tujuan**
di route itu. Di form **Tambah route manual** centang ini sudah aktif; matikan bila sertifikat tujuannya resmi.
Lewat API (`skip_tls_verify`) bawaannya mati, dan label container tidak bisa menyalakannya.

## Daftar akses

Daftar akses (menu **Akses**, tabel `access_lists`) dipasang di route lewat `access_list_id`. Di config Traefik:

- Aturan IP menjadi middleware `cp-access-<id>-ip` (`ipAllowList`). Pengunjung lain mendapat 403.
- Pengguna menjadi `cp-access-<id>-auth` (`basicAuth`, hash `$apr1$` seperti `htpasswd -m`). Tanpa
  *Pass Auth to Upstream*, middleware ini memakai `removeHeader: true`.
- *Satisfy All*: kedua middleware dipasang berurutan di router.
- *Satisfy Any* dengan IP dan pengguna: dua router untuk service yang sama. Router `<route>` memakai
  `(<rule>) && (ClientIP(...) || ...)` tanpa login, router `<route>-cp-auth` memakai rule asli dengan login. Router
  IP menang karena rule-nya lebih panjang; bila route punya prioritas manual, router IP mendapat prioritas + 1.
- `cp-private-only` (route private) tetap paling depan di kedua router.

`ipAllowList` dan `ClientIP` memakai IP pengirim koneksi. Route yang lewat proxy Cloudflare (awan oranye) melihat IP
Cloudflare, bukan IP pengunjung. Daftar akses yang masih dipakai route tidak bisa dihapus, dan **Kembalikan ke nilai
label** melepas daftar akses dari route itu. API: `GET /api/access-lists` (tanpa hash), `access_list_id` di
`POST/PATCH /api/routes` (`null` = terbuka).

## Cloudflare Tunnel

Route bisa dibuka dari internet tanpa IP publik dan tanpa membuka port, satu tunnel per node.

1. Token `CP_CLOUDFLARE_API_TOKEN` perlu izin tambahan **Account > Cloudflare Tunnel > Edit**. Bila token bisa
   membuka lebih dari satu akun, isi juga `CP_CLOUDFLARE_ACCOUNT_ID`.
2. Di halaman node, tab **Tunnel**, klik **Aktifkan tunnel**. Server membuat tunnel `cp-<node>-xxxxxx` (dikelola dari
   Cloudflare, `config_src: cloudflare`) dan menyimpan tokennya terenkripsi seperti private key sertifikat.
3. Agent menerima token di jawaban laporan, lalu menjalankan container `cp-cloudflared`
   (`cloudflare/cloudflared:latest`, ganti lewat `CP_CLOUDFLARED_IMAGE`) di jaringan host. Token lewat environment;
   label `control-plane.tunnel` hanya berisi hash-nya. Container tanpa label itu tidak pernah diubah agent.
4. Route dengan **Publik lewat tunnel** menghasilkan:
   - ingress tunnel `hostname -> http://127.0.0.1:<CP_TUNNEL_PORT>` (dikirim saat sync DNS, hanya bila berubah) dan
     aturan terakhir `http_status:404`,
   - CNAME `hostname -> <tunnel-id>.cfargotunnel.com` (proxied) lewat sync DNS biasa,
   - router Traefik tambahan `<route>-cp-tunnel` di entrypoint `cp-tunnel`, tanpa TLS (sudah di Cloudflare).

Entrypoint `cp-tunnel` hanya mendengar di `127.0.0.1` (port `CP_TUNNEL_PORT`, default `8099`) dan mempercayai
`X-Forwarded-For` dari situ. Aturan IP daftar akses untuk router tunnel menjadi `cp-access-<id>-ip-tunnel` dengan
`ipStrategy.excludedIPs` loopback, jadi yang diperiksa IP asli pengunjung (alamat paling kanan dari Cloudflare).
`ClientIP()` di rule router tidak membaca header, jadi daftar akses *Satisfy Any* lewat tunnel selalu meminta login;
dari LAN, IP yang diizinkan tetap cukup. Node yang dipasang sebelum fitur ini perlu menjalankan ulang perintah
pemasangan supaya Traefik punya entrypoint `cp-tunnel` (agent melaporkannya sebagai `tunnel_port`).

**Matikan tunnel** menghapus token (agent menghapus `cp-cloudflared`), memutus koneksi, lalu menghapus tunnel di
Cloudflare; bila gagal, dicoba lagi tiap sync DNS. Menghapus node ikut menghapus tunnel-nya. Pindah dari Publik ke
tunnel (atau sebaliknya): record lama dihapus dulu sebelum yang baru dibuat, karena Cloudflare menolak CNAME selama
masih ada record A dengan nama sama. Sertifikat gratis Cloudflare hanya mencakup satu tingkat subdomain
(`app.domain.id`, bukan `app.rs.domain.id`).

## Coba di lab (satu mesin)

```bash
cd deploy/lab
docker compose up -d --build
# UI       : http://localhost:8040   (admin / admin123)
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
Database memakai SQLite di volume `cp-data` (`/srv/data/control-plane.db`).

**VM B, C, dst (node):** satu perintah, tanpa menyalin repo. Perintahnya juga ada di menu **Tambah node**.
```bash
curl -fsSL https://control.rs.local/install.sh | sudo sh
```
Skrip memasang Docker bila belum ada, meminta `CP_ENROLL_TOKEN` dan folder pemasangan (default
`/opt/control-plane-node`), lalu menjalankan Traefik dan agent. Jalankan lagi perintah yang sama untuk memperbarui
agent; pengaturan dan folder lama dipertahankan. Untuk memindahkan folder, isi `CP_INSTALL_DIR` dengan folder baru.

Tanpa pertanyaan (mis. untuk Ansible), isi lewat env. `CP_INTERNAL_IP`, `CP_PUBLIC_IP`, dan `CP_DETECT_PUBLIC_IP`
juga diterima:
```bash
curl -fsSL https://control.rs.local/install.sh | sudo CP_ENROLL_TOKEN=... CP_NODE_NAME=vm-b CP_INSTALL_DIR=/srv/cp-node sh
```

Port 80 dan 443 VM harus kosong. Bila salah satunya sudah dipakai program lain, ganti port yang bentrok saja. Pilihannya
disimpan di `.env`, jadi tidak perlu ditulis lagi saat memperbarui. Perintah ini juga bisa dijalankan di node yang sudah ada:
```bash
curl -fsSL https://control.rs.local/install.sh | sudo CP_HTTP_PORT=8080 sh
```
- `CP_HTTP_PORT` diganti: `https://` tetap normal. Yang hilang hanya pengalihan otomatis dari `http://`, karena port 80
  dijawab program lain.
- `CP_HTTPS_PORT` diganti: aplikasi harus dibuka dengan port itu, mis. `https://app.rs.local:8443`, karena DNS tidak
  bisa menyimpan port. Link di UI sudah menyertakan port. Record Cloudflare yang memakai proxy hanya menerima
  [port tertentu](https://developers.cloudflare.com/fundamentals/reference/network-ports/), mis. 8443.

Cara manual dari repo tetap bisa: `cd deploy/node`, salin `.env.example` ke `.env`, lalu `docker compose up -d --build`.

VM tidak menyimpan file config: route, middleware, dan sertifikat diatur di server. Aplikasi cukup diberi label atau dibuatkan route di UI, tanpa perlu ikut network khusus.
Node muncul otomatis di dashboard server.

> Taruh server di belakang HTTPS (mis. Traefik di VM A) karena token dikirim di header.

### Versi Traefik

Server membaca versi Traefik yang jalan di tiap node dari laporan agent, dan tidak menuntut semua node sama. Tag image
di `deploy/node/docker-compose.yml` (mis. `traefik:v3.6.25`) hanya dipakai installer untuk VM baru; tulis versi lengkap.

- Daftar node dan halaman node menampilkan versi yang jalan, dan patch atau versi terbaru bila ada.
- Traefik yang tidak jalan, atau update yang gagal, muncul di Dashboard dan dikabarkan lewat Telegram.
- Sekali sehari server mengecek rilis Traefik di GitHub (`CP_TRAEFIK_RELEASE_CHECK`) dan membandingkannya dengan versi
  tertua yang jalan di node. Patch baru di minor itu muncul di Dashboard dan Telegram beserta node yang belum
  memasangnya, karena biasanya berisi perbaikan keamanan. Versi minor atau major baru hanya dikabarkan sekali lewat
  Telegram dan tampil di halaman node.
- Pesan Telegram untuk rilis baru memuat alasan update, diambil dari catatan rilis GitHub: celah keamanan yang
  diperbaiki (judul dan tingkat bahayanya dari advisory GitHub), perbaikan dan fitur baru, serta link panduan migrasi.
  Untuk versi minor baru, pesan juga mengabarkan bila minor versi tertua sudah lama tidak dapat rilis, beserta celah
  yang sudah diperbaiki di versi lebih baru tetapi tidak di minor itu. Butir untuk fitur yang tidak dipakai node
  (Kubernetes, provider selain file, plugin, observabilitas, dashboard) disembunyikan atau ditaruh di belakang.
  Judul advisory diambil paling banyak 30 per cek karena batas permintaan GitHub; sisanya menyusul pada cek berikutnya.
  Perintah `/traefik` menampilkan penjelasan yang sama kapan saja.

Traefik tidak pernah diperbarui otomatis, karena versi yang rusak akan mematikan semua route sekaligus. Update dilakukan
admin per node, di tab **Pengaturan** halaman node, panel **Traefik**:

1. Pilih versi, lalu **Update Traefik node ini**. Yang ditawarkan: rilis terbaru tiap minor dari GitHub yang tidak
   lebih lama dari versi node, ditambah paling banyak 3 versi lebih lama di major yang sama untuk downgrade. Sebelum
   pindah minor atau major, baca panduan migrasinya (`/traefik` di Telegram menampilkan link-nya).
2. Agent di node itu menarik image `traefik:vX.Y.Z`, lalu membuat ulang container `cp-traefik` dengan setelan yang sama
   (command, volume, network, label compose). Traefik mati beberapa detik selama container diganti.
3. Container baru harus tetap jalan dan port HTTP/HTTPS-nya menjawab selama 5 detik (paling lama ditunggu 45 detik).
   Bila tidak, agent memasang container lama lagi dan melaporkan alasannya beserta log terakhir. Kegagalan itu muncul di
   Dashboard dan Telegram sampai permintaannya dibatalkan atau update berikutnya berhasil.
4. Bila route di node itu baik, perbarui node lain dengan cara yang sama.

Batasan:

- Agent hanya menerima image resmi `traefik:vX.Y.Z`, jadi server tidak bisa menyuruhnya menjalankan image lain.
- Hanya container `cp-traefik` dari installer yang bisa diperbarui. Agent versi lama belum punya fitur ini; jalankan
  ulang installer sekali di VM itu.
- File `docker-compose.yml` di VM tidak ikut diubah. `docker compose up -d` biasa tidak mengganggu, karena label compose
  ikut disalin ke container baru, tetapi `--force-recreate` atau mengubah file itu akan memasang lagi versi yang tertulis
  di sana. Menjalankan ulang installer juga memasang versi di compose repo, jadi setelah itu update lagi dari UI.
- Bila agent mati di tengah update, saat jalan lagi ia menyelesaikan atau membatalkan update itu, dan permintaannya
  tidak diulang.

## Login

Ada dua akun tetap, password-nya diatur lewat env:

| Akun | Hak |
|---|---|
| `admin` | Mengubah semuanya |
| `operator` | Melihat semuanya, mengelola route, dan menjalankan sync DNS |

UI memakai form login. Sesi berlaku 7 hari, dan berakhir bila password akun itu diganti. API menerima HTTP Basic
(`curl -u admin:PASS`) atau sesi dari UI.

Setelah 10 kali gagal, alamat itu diblokir 15 menit untuk akun tersebut. Yang sudah login tidak terganggu, dan login
gagal tercatat di **Riwayat**. Bila server di belakang Traefik, isi `FORWARDED_ALLOW_IPS` di `.env` dengan IP Traefik
(seperti yang terlihat di log server). Tanpa itu semua pengunjung terhitung satu alamat dan ikut terblokir bersama.
Jangan isi `*` bila port 8040 bisa diakses langsung, karena alamat pengunjung jadi bisa dipalsukan.

## Bot Telegram dan cadangan

1. Buat bot lewat [@BotFather](https://t.me/BotFather), lalu isi `CP_TELEGRAM_BOT_TOKEN`.
2. Isi `CP_TELEGRAM_CHAT_ID` dengan ID chat Anda (tanyakan ke [@userinfobot](https://t.me/userinfobot)), lalu restart
   server. Chat lain diabaikan. Bila memakai ID grup, semua anggotanya bisa memberi perintah.
3. Buka chat bot dan tekan **Start**, karena bot tidak bisa mengirim pesan lebih dulu.

| Perintah | Isi |
|---|---|
| `/status` | Ringkasan server, node, DNS, dan sertifikat |
| `/node` | Daftar node dan route yang bermasalah |
| `/backup` | Kirim cadangan database sekarang |
| `/traefik` | Rilis Traefik yang lebih baru dan kenapa perlu update |

Bot juga mengabarkan sendiri semua yang muncul di **Perlu perhatian** pada Dashboard: node offline atau menunggu
persetujuan, route bermasalah, Traefik yang tidak jalan atau versinya berbeda, rilis Traefik baru (lihat **Versi
Traefik**), sertifikat yang gagal, hampir habis, atau belum dikirim ke node, masalah DNS, dan cadangan yang terlambat.
Supaya tidak menjadi spam:

- Tiap hal dikabarkan sekali setelah bertahan sekitar 2 menit, lalu sekali lagi setelah beres selama 2 menit. Node
  yang online sebentar-sebentar tidak memicu pesan bolak-balik.
- Peringatan (⚠️) yang naik menjadi masalah (🔴) dikabarkan sekali lagi. Yang turun kembali tidak.
- Semua kabar pada saat yang sama digabung dalam satu pesan. Yang dihapus atau dinonaktifkan dilupakan tanpa pesan.
- Cadangan terjadwal yang gagal dicoba lagi tiap jam, tetapi gagalnya dikabarkan sekali.

Cadangan juga dikirim tiap 7 hari, yang pertama langsung setelah bot aktif. Hanya untuk SQLite. File dienkripsi dengan
`CP_SECRET_KEY`, jadi **simpan kunci itu di tempat lain**: tanpa kunci itu cadangan tidak bisa dibuka.

Memulihkan lewat web: login sebagai admin, buka menu **Cadangan**, lalu unggah file `.db.gz.enc` asli.
- Semua data diganti isi cadangan tanpa menghentikan server. Config Traefik dan DNS langsung mengikuti.
- `CP_SECRET_KEY` harus sama dengan saat cadangan dibuat. Untuk server baru, isi dulu kunci lama di `.env`.
- Data sebelumnya disimpan sebagai `sebelum-impor-*.db.gz.enc` di folder data (5 terakhir). File itu bisa dipulihkan lagi.
- Saat pindah server, matikan server lama dulu supaya keduanya tidak mengelola DNS yang sama.

Memulihkan manual: buka cadangannya, hentikan server, lalu ganti file database (hapus juga `*.db-wal` dan `*.db-shm` yang lama).
```bash
cd server && CP_SECRET_KEY=... python -m app.backup control-plane-2026-12-13-0700.db.gz.enc pulih.db
```

## Konfigurasi server (env `CP_*`)

| Variabel | Default | Keterangan |
|---|---|---|
| `CP_DATABASE_URL` | `sqlite:///./data/control-plane.db` | PostgreSQL: `postgresql+psycopg://user:pass@host/db` |
| `CP_ADMIN_PASSWORD` | wajib diisi | Password akun `admin` (UI & Admin API). Server menolak start bila kosong atau memakai nilai bawaan/contoh |
| `CP_OPERATOR_PASSWORD` | kosong | Password akun `operator`. Kosong = akun dimatikan |
| `CP_ENROLL_TOKEN` | wajib diisi | Token pendaftaran semua agent. Server menolak start bila kosong atau memakai nilai bawaan/contoh |
| `CP_AUTO_APPROVE` | `true` | `false` = node baru *pending* sampai di-approve. Juga berlaku selama ada node yang dinonaktifkan |
| `CP_SECRET_KEY` | wajib diisi | Mengenkripsi private key sertifikat di database. Server menolak start bila kosong atau nilainya berubah |
| `CP_DEFAULT_ENTRYPOINTS` | `websecure` | Entrypoint default route |
| `CP_DEFAULT_CERT_RESOLVER` | kosong | Hanya bila Traefik Anda punya resolver sendiri. Sertifikat Let's Encrypt dari menu Sertifikat tidak memerlukannya |
| `CP_DNS_SYNC_INTERVAL` | `60` | Detik (sync juga langsung jalan saat config berubah) |
| `CP_DNS_DRY_RUN` | `false` | Hanya catat rencana |
| `CP_DNS_DELETE_STALE` | `true` | Hapus record milik control-plane yang tak dipakai |
| `CP_DNS_DELETE_DELAY` | `600` | Detik menunggu sebelum menghapus, supaya container yang dibuat ulang tidak kehilangan DNS. `0` = langsung |
| `CP_AUDIT_KEEP_DAYS` | `365` | Riwayat yang lebih tua dihapus. `0` = disimpan selamanya |
| `CP_DNS_ADOPT_EXISTING` | `false` | Ambil alih record manual yang bentrok |
| `CP_CLOUDFLARE_API_TOKEN` | kosong | Izin: Zone:Read + DNS:Edit (+ Analytics:Read untuk trafik DNS) |
| `CP_CLOUDFLARE_DNS_SYNC` | `true` | `false` = token hanya untuk sertifikat, record DNS tidak dikelola |
| `CP_CLOUDFLARE_ACCOUNT_ID` | kosong | Akun untuk Cloudflare Tunnel. Kosong = satu-satunya akun yang bisa dibuka token |
| `CP_ACME_DIRECTORY` | Let's Encrypt produksi | Ganti ke URL staging untuk percobaan |
| `CP_ACME_DNS_WAIT` | `20` | Detik menunggu record TXT tersebar |
| `CP_CLOUDFLARE_PROXIED_DEFAULT` | `false` | |
| `CP_PIHOLE_URL` / `CP_PIHOLE_PASSWORD` | kosong | Pi-hole v6 (password web atau app password) |
| `CP_PIHOLE_DOMAINS` | kosong | Domain (beserta subdomainnya) yang boleh didaftarkan ke Pi-hole lewat label, dipisah koma. Kosong = label tidak mendaftarkan apa pun. Route yang dibuat atau diedit di server tidak dibatasi |
| `CP_NODE_DNS_DOMAIN` | kosong | DNS node seperti MagicDNS: tiap node yang disetujui mendapat route `dns-node` untuk `<nama-node>.<domain>` menuju IP internalnya, di Pi-hole dan Cloudflare. Bisa diedit, tidak bisa dihapus. Kosong = mati |
| `CP_TRAFFIC_KEEP_DAYS` | `92` | Lama catatan trafik DNS harian disimpan (hari) |
| `CP_TELEGRAM_BOT_TOKEN` / `CP_TELEGRAM_CHAT_ID` | kosong | Bot Telegram. Beberapa chat dipisah koma |
| `CP_BACKUP_INTERVAL_DAYS` | `7` | Jarak cadangan ke Telegram. `0` = hanya saat diminta |
| `CP_TRAEFIK_RELEASE_CHECK` | `true` | Cek rilis Traefik di GitHub sekali sehari dan kabarkan bila ada versi baru. Tidak memasang apa pun |

## Konfigurasi agent (env `CP_*`)

| Variabel | Default | Keterangan |
|---|---|---|
| `CP_SERVER_URL` | `http://localhost:8040` | URL server |
| `CP_ENROLL_TOKEN` | - | Wajib untuk pendaftaran pertama |
| `CP_NODE_NAME` | hostname | Nama node |
| `CP_INTERNAL_IP` | deteksi otomatis | IP untuk record Pi-hole |
| `CP_PUBLIC_IP` / `CP_DETECT_PUBLIC_IP` | kosong / `false` | IP untuk record Cloudflare |
| `CP_HTTP_PORT` / `CP_HTTPS_PORT` | `80` / `443` | Port Traefik di VM |
| `CP_TUNNEL_PORT` | `8099` | Port entrypoint `cp-tunnel` Traefik, hanya di `127.0.0.1` |
| `CP_CLOUDFLARED_IMAGE` | `cloudflare/cloudflared:latest` | Image untuk `cp-cloudflared` |
| `CP_DOCKER_NETWORK` | `proxy` | Network yang dipakai Traefik |
| `CP_TRAEFIK_FILE` | `/etc/traefik/dynamic/control-plane.yml` | File yang ditulis agent |
| `CP_INTERVAL` | `15` | Detik antar laporan |

## API

Ukuran isi request dibatasi 2 MB (impor cadangan: file 50 MB). Yang lebih besar ditolak dengan kode 413, termasuk laporan
agent. Batasnya ada di `MAX_BODY` (`server/app/main.py`).

Dokumentasi interaktif tersedia di `http://<server>:8040/docs` setelah login ke UI. Contoh:

```bash
# expose container tanpa label
curl -u admin:PASS -X POST http://cp:8040/api/routes -H 'Content-Type: application/json' \
  -d '{"node_id":1,"name":"simrs","hostnames":["simrs.rs.local"],"container_name":"simrs","container_port":8080}'

# route ke layanan non-docker (VM lain / bare metal)
curl -u admin:PASS -X POST http://cp:8040/api/routes -H 'Content-Type: application/json' \
  -d '{"node_id":1,"name":"lis","hostnames":["lis.rs.local"],"target_url":"http://10.0.0.50:8080"}'

# middleware global untuk semua node
curl -u admin:PASS -X PUT http://cp:8040/api/middlewares/secure-headers -H 'Content-Type: application/json' \
  -d '{"config":{"headers":{"stsSeconds":31536000,"frameDeny":true}}}'

curl -u admin:PASS -X POST http://cp:8040/api/dns/sync     # sync DNS sekarang (409 bila sync lain sedang berjalan)
```

## Development

```bash
uv venv --python 3.12 && uv pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

Versi dependensi dikunci di `requirements*.txt`, jangan diedit langsung. Untuk menambah paket, ubah file `.in` lalu
jalankan `./kunci.sh`. Untuk menaikkan versi: `./kunci.sh --upgrade` (atau `-P fastapi` untuk satu paket), lalu
jalankan test.

Struktur:
```
server/app/
  main.py          FastAPI app + worker DNS
  models.py        Node, Container, Route, Middleware, DnsRecord, AuditLog
  auth.py          login admin/operator, cookie sesi, batas percobaan
  labels.py        parser label docker -> route
  certs.py         validasi, pencocokan, dan enkripsi sertifikat sendiri
  cert_ops.py      simpan/hapus sertifikat (dipakai API & UI)
  acme_client.py   klien Let's Encrypt (DNS-01)
  acme_worker.py   permintaan + perpanjangan otomatis
  app_settings.py  pengaturan yang disimpan di database
  backup.py        cadangan SQLite terenkripsi + impor
  telegram.py      bot Telegram (status, node, peringatan, cadangan)
  installer.py     /install.sh + paket agent untuk VM baru
  traefik.py       builder dynamic config per node
  traefik_version.py versi Traefik tiap node, cek rilis GitHub, permintaan update
  inventory.py     terima laporan agent, sinkron route label
  route_ops.py     create/edit/delete route (dipakai API & UI)
  api/agent.py     register / report / config / wait (long-poll)
  api/admin.py     Admin API
  dns/             cloudflare.py, pihole.py, sync.py (rekonsiliasi)
  web/             Web UI (Jinja2 + static/app.css, app.js; tanpa build frontend)
agent/cp_agent/    agent (docker collector, sync loop, penulis file Traefik, update Traefik)
deploy/            compose untuk lab, server, node
tests/             pytest (unit + end-to-end agent ↔ server)
```

## Rencana berikutnya

- Login OIDC (Keycloak)
- Migrasi database dengan Alembic
- Metrics Prometheus (status node, hasil DNS sync)
- Dukungan TCP/UDP router dan load balancing satu route ke beberapa node
