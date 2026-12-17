<img src="server/app/web/static/logo.svg" width="72" alt="">

# control-plane

Satu halaman web untuk mengatur alamat semua aplikasi Anda, di VM mana pun aplikasi itu berjalan.

Anda cukup memilih aplikasi dan menulis alamatnya, misalnya `simrs.rs.local`. control-plane lalu mengatur Traefik
di VM itu, mendaftarkan alamatnya ke DNS, dan memasang sertifikat HTTPS yang cocok.

![Halaman Node: daftar VM beserta statusnya](docs/ui-dashboard.png)

## Istilah

| Istilah | Artinya |
|---|---|
| **Server** | Tempat control-plane berjalan. Semua pengaturan dilakukan di sini |
| **Node** | VM yang menjalankan aplikasi Anda |
| **Agent** | Program kecil di tiap node yang melapor ke server dan menerapkan pengaturannya |
| **Route** | Alamat yang mengarah ke sebuah aplikasi |
| **Pi-hole** | DNS untuk jaringan internal |
| **Cloudflare** | DNS untuk domain di internet |

Bila server mati, aplikasi tetap bisa dibuka. Hanya perubahan pengaturan yang menunggu server hidup lagi.

## Memasang server

Di VM yang sudah punya Docker dan salinan repo ini:

```bash
cd deploy/server
cp .env.example .env
```

Buka `.env`, lalu isi:

| Isian | Keterangan |
|---|---|
| `CP_ADMIN_PASSWORD` | Password akun `admin` |
| `CP_OPERATOR_PASSWORD` | Password akun `operator`. Kosongkan bila tidak dipakai |
| `CP_ENROLL_TOKEN` | Kode untuk mendaftarkan VM baru. Buat dengan `openssl rand -hex 32` |
| `CP_SECRET_KEY` | Kunci pengaman data. Buat dengan perintah yang sama, tetapi nilainya harus berbeda |
| `CP_PIHOLE_URL`, `CP_PIHOLE_PASSWORD` | Alamat dan password Pi-hole. Kosongkan keduanya bila tidak dipakai |
| `CP_PIHOLE_DOMAINS` | Domain yang boleh didaftarkan ke Pi-hole lewat label container, misalnya `rs.local`. Kosong = label tidak mendaftarkan apa pun |
| `CP_NODE_DNS_DOMAIN` | DNS node seperti MagicDNS, misalnya `node.rs.local`: tiap node mendapat route `dns-node` untuk `nama-node.node.rs.local` menuju IP internalnya, di Pi-hole dan Cloudflare. Bisa diedit, tidak bisa dihapus. Kosong = mati |

Server tidak mau jalan bila isian password, token, atau kunci masih memakai nilai contoh atau kosong. Yang boleh kosong hanya password `operator`.

> **Simpan salinan `CP_SECRET_KEY` di tempat lain.** Tanpa kunci itu, cadangan tidak bisa dibuka.

Jalankan:

```bash
docker compose up -d --build
```

Buka `http://<alamat-server>:8040`, klik **Masuk**, lalu login sebagai `admin`. Halaman depannya bisa dibuka tanpa login dan
berisi daftar alamat aplikasi yang DNS-nya diatur di sini.

## Menambah VM

1. Buka halaman **Node**, klik **Tambah node**, lalu salin perintahnya.
2. Jalankan perintah itu di VM baru. Port 80 dan 443 di VM itu harus belum dipakai. Bila sudah dipakai,
   tambahkan `CP_HTTP_PORT=8080` atau `CP_HTTPS_PORT=8443` setelah `sudo`.
3. Masukkan `CP_ENROLL_TOKEN` saat diminta.

VM muncul di halaman **Node** dalam beberapa detik. Klik **Setujui** bila diminta. Untuk memperbarui agent, jalankan
lagi perintah yang sama.

## Memberi alamat ke aplikasi

1. Buka node tempat aplikasi berjalan.
2. Buka tab **Container**, lalu klik **Buat route** pada aplikasinya.
3. Isi alamat dan port aplikasi, lalu klik **Buat route**.

![Halaman satu node: alamat tiap aplikasi dan statusnya](docs/ui-node.png)

DNS tidak dibuat otomatis. Centang **Pi-hole** saat membuat atau mengedit alamat bila ingin didaftarkan ke Pi-hole.
Alamat dari label container perlu label `control-plane.dns.internal=true`, dan hanya didaftarkan bila domainnya ada di
`CP_PIHOLE_DOMAINS`. Bila ingin memakai Cloudflare, pilih salah satu:

- **Private**: memakai domain Anda, tetapi hanya bisa dibuka dari jaringan internal atau Tailscale.
- **Publik**: bisa dibuka dari internet. Isi dulu IP publik di pengaturan node.
- **Publik lewat tunnel**: bisa dibuka dari internet tanpa IP publik dan tanpa membuka port. Lihat di bawah.

Untuk keduanya, isi dulu `CP_CLOUDFLARE_API_TOKEN` di `.env`, lalu jalankan lagi `docker compose up -d`.
Cara membuat tokennya ada di menu **Sertifikat** > **Cloudflare**.

Alamat juga bisa ditulis sebagai label di Docker Compose. Lihat [label yang didukung](docs/teknis.md#label-yang-didukung).

## Publik lewat Cloudflare Tunnel

Untuk VM tanpa IP publik, atau bila port router tidak bisa dibuka:

1. Tambahkan izin **Account > Cloudflare Tunnel > Edit** ke token Cloudflare. Bila token bisa membuka lebih dari
   satu akun, isi juga `CP_CLOUDFLARE_ACCOUNT_ID` di `.env`.
2. Buka node, tab **Tunnel**, lalu klik **Aktifkan tunnel**. Agent menjalankan `cp-cloudflared` di VM itu.
3. Di halaman route, bagian DNS, pilih **Publik lewat tunnel**.

Record DNS dan aturan tunnel dibuat otomatis. Dari LAN, alamat yang sama tetap bisa dibuka langsung lewat Pi-hole.
Aturan IP di daftar akses memakai IP asli pengunjung. Daftar akses **Cukup salah satu** selalu meminta login
untuk pengunjung dari internet. Node yang dipasang sebelum fitur ini perlu menjalankan ulang perintah pemasangan.

## Tentang DNS

![Halaman DNS: alamat yang sudah didaftarkan](docs/ui-dns.png)

- **Catatan DNS yang Anda buat sendiri tidak diubah.** Bila alamatnya sama, control-plane melewatinya.
- **Ada mode simulasi.** Pada pemasangan baru, DNS belum benar-benar diubah. Periksa rencananya di halaman **DNS**.
  Bila sudah sesuai, ubah `CP_DNS_DRY_RUN` menjadi `false` di `.env`, lalu jalankan lagi `docker compose up -d`.
- **Penghapusan ditunda 10 menit.** Jadi, aplikasi yang dimatikan sebentar lalu dinyalakan lagi tidak kehilangan
  alamatnya. Route yang Anda hapus langsung berhenti, tetapi catatan DNS-nya baru hilang setelah jeda itu.

## Sertifikat HTTPS

Buka menu **Sertifikat**, lalu pilih salah satu:

- **Minta Let's Encrypt**: gratis dan diperpanjang otomatis. Isi dulu `CP_CLOUDFLARE_API_TOKEN` di `.env`.
- **Unggah sertifikat**: untuk sertifikat yang Anda beli. Peringatan muncul mulai 30 hari sebelum masa berlakunya habis.

## Membatasi akses

Menu **Akses** berisi daftar akses yang bisa dipilih di halaman route (bagian **Akses**):

- **Aturan IP**: IP atau subnet yang diizinkan, boleh lebih dari satu. Selain itu ditolak (*deny all*).
- **Pengguna**: login yang diminta browser. Password disimpan sebagai hash, bukan teks asli.
- **Cukup salah satu (Satisfy Any)**: pengunjung dari IP yang diizinkan langsung masuk, yang lain bisa masuk dengan
  login. **Harus semua (Satisfy All)**: harus dari IP yang diizinkan dan tetap login.
- **Teruskan login ke aplikasi (Pass Auth to Upstream)**: header `Authorization` ikut dikirim ke aplikasi.

Hanya admin yang bisa mengubah daftar akses. Operator bisa memilihnya di route.

## Akun

| Akun | Bisa apa |
|---|---|
| `admin` | Mengubah semuanya |
| `operator` | Melihat semuanya, mengelola route, dan menjalankan sync DNS |

Setelah 10 kali salah password, login diblokir selama 15 menit. Login yang gagal dan perubahan pengaturan tercatat di
menu **Riwayat** selama 1 tahun.

## Telegram dan cadangan

Bot Telegram mengabarkan semua yang muncul di **Perlu perhatian** pada Dashboard, misalnya VM yang mati, VM baru yang
menunggu persetujuan, DNS yang gagal diperbarui, sertifikat yang gagal atau hampir habis, dan rilis Traefik baru. Tiap hal
dikabarkan sekali, lalu sekali lagi saat sudah beres, jadi tidak perlu sering membuka aplikasinya. Bot juga mengirim
cadangan data secara berkala.

1. Buat bot lewat [@BotFather](https://t.me/BotFather), lalu isi kodenya di `CP_TELEGRAM_BOT_TOKEN`.
2. Tanyakan ID Anda ke [@userinfobot](https://t.me/userinfobot), lalu isi di `CP_TELEGRAM_CHAT_ID`.
3. Jalankan lagi `docker compose up -d`, buka chat bot Anda, lalu tekan **Start**.

Perintah yang tersedia: `/status`, `/node`, `/backup`, dan `/traefik`.

Untuk memulihkan data, login sebagai `admin`, buka menu **Cadangan**, lalu unggah file dari Telegram. Di server baru,
isi dulu `CP_SECRET_KEY` dengan kunci yang lama. Matikan server lama sebelum pindah.

## Sebelum dipakai sungguhan

- [ ] `CP_SECRET_KEY` sudah diisi dan salinannya disimpan di tempat lain
- [ ] Server dibuka lewat HTTPS, dan port 8040 tidak bisa diakses langsung
      ([pengaturannya](docs/teknis.md#login))
- [ ] `CP_AUTO_APPROVE=false`, supaya VM baru harus disetujui admin dulu
- [ ] `CP_BACKUP_INTERVAL_DAYS=1`, supaya cadangan dikirim tiap hari, bukan tiap minggu
- [ ] Memulihkan cadangan sudah pernah dicoba
- [ ] Rencana DNS sudah diperiksa sebelum mode simulasi dimatikan
- [ ] Sudah dicoba beberapa hari di satu VM yang tidak penting

## Bila ada masalah

| Gejala | Coba ini |
|---|---|
| Server tidak mau jalan | Lihat `docker logs control-plane`. Biasanya masih ada isian wajib yang kosong atau memakai nilai contoh, atau `CP_SECRET_KEY` berubah |
| VM baru tidak muncul | Jalankan `docker logs cp-agent` di VM itu |
| Alamat tidak bisa dibuka | Periksa tanda peringatan di halaman route, lalu halaman **DNS** |
| Semua orang ikut terblokir saat login | `FORWARDED_ALLOW_IPS` belum diisi. Lihat [bagian login](docs/teknis.md#login) |

## Dokumen lain

[Catatan teknis](docs/teknis.md) memuat cara kerja, semua pengaturan, API, dan panduan untuk developer.

## Lisensi

[MIT](LICENSE). Bebas dipakai, diubah, dan dibagikan, asalkan keterangan hak ciptanya disertakan. Tanpa jaminan.
