#!/bin/sh
# Memasang atau memperbarui node control-plane (Traefik + agent) dengan Docker.
#
#   curl -fsSL __SERVER_URL__/install.sh | sudo sh
#   curl -fsSL __SERVER_URL__/install.sh | sudo CP_ENROLL_TOKEN=... CP_NODE_NAME=vm-b CP_INSTALL_DIR=/srv/cp-node sh
#   curl -fsSL __SERVER_URL__/install.sh | sudo CP_HTTP_PORT=8080 CP_HTTPS_PORT=8443 sh   # bila 80/443 sudah dipakai
#
# Aman dijalankan ulang: pengaturan lama dipertahankan, agent diperbarui ke versi server.
set -eu
umask 077

SERVER_URL="${CP_SERVER_URL:-__SERVER_URL__}"
DEFAULT_DIR=/opt/control-plane-node
MARKER=.control-plane-node   # menandai folder yang dibuat installer ini
TMP=""

info() { printf '==> %s\n' "$*"; }
die() { printf 'GAGAL: %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

# Nilai terakhir sebuah variabel di .env, tanpa komentar dan tanda kutip
get_env() {
  [ -f "$ENV_FILE" ] || return 0
  sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1 | tr -d '\r' |
    sed -e 's/[[:space:]]\{1,\}#.*$//' -e 's/[[:space:]]*$//' -e "s/^'\(.*\)'\$/\1/" -e 's/^"\(.*\)"$/\1/'
}

# Seperti get_env, tetapi juga membaca .env pemasangan lama yang belum disalin ke folder baru
saved_env() {
  if [ ! -f "$ENV_FILE" ] && [ -n "$old" ]; then (ENV_FILE="$old/.env"; get_env "$1"); else get_env "$1"; fi
}

# check_port <variabel> <port> <contoh pengganti> [isian lain untuk contoh perintah]
check_port() {
  case "$2" in ''|0*|*[!0-9]*|??????*) die "$1 harus berupa angka 1 sampai 65535 (diisi: '$2')" ;; esac
  [ "$2" -le 65535 ] || die "$1 harus berupa angka 1 sampai 65535 (diisi: '$2')"
  has ss || return 0
  # Port yang dipegang Traefik node ini sendiri tidak dihitung bentrok
  pid="$(docker inspect cp-traefik --format '{{.State.Pid}}' 2>/dev/null || true)"
  busy="$(ss -ltnpH "( sport = :$2 )" | grep -v "pid=${pid:-0}," || true)"
  [ -z "$busy" ] || die "port $2 sudah dipakai program lain:
$busy
Hentikan program itu, atau pakai port lain, misalnya:
  curl -fsSL $SERVER_URL/install.sh | sudo ${4:-}$1=$3 sh"
}

set_env() {
  case "$2" in *"'"*|*"
"*) die "$1 tidak boleh berisi tanda kutip tunggal atau baris baru" ;; esac
  { [ ! -f "$ENV_FILE" ] || grep -v "^$1=" "$ENV_FILE" || true; printf "%s='%s'\n" "$1" "$2"; } > "$ENV_FILE.new"
  mv "$ENV_FILE.new" "$ENV_FILE"
}

cleanup() {
  [ -z "$TMP" ] || rm -rf "$TMP"
  stty echo 2>/dev/null </dev/tty || true
}

has_tty() { (: </dev/tty) 2>/dev/null; }

use_dir() {
  DIR="$1"
  while [ "${DIR%/}" != "$DIR" ]; do DIR="${DIR%/}"; done
  case "$DIR" in /*) ;; *) die "folder harus berupa path lengkap, mis. $DEFAULT_DIR (diisi: '$1')" ;; esac
  # Folder agent/ di dalamnya diganti setiap pembaruan, jadi jangan sampai menimpa milik orang lain
  [ ! -e "$DIR/server/app" ] || die "$DIR berisi repo control-plane, pilih folder lain"
  if [ -e "$DIR/agent" ] && [ ! -d "$DIR/agent/cp_agent" ]; then
    die "$DIR/agent sudah ada dan bukan milik control-plane, pilih folder lain"
  fi
  NODE_DIR="$DIR/deploy/node"
  ENV_FILE="$NODE_DIR/.env"
}

ask_dir() {
  answer=""
  if has_tty; then
    printf 'Folder pemasangan [%s]: ' "$DEFAULT_DIR" >/dev/tty
    IFS= read -r answer </dev/tty || true
  fi
  use_dir "${answer:-$DEFAULT_DIR}"
}

ask_token() {
  has_tty || die "CP_ENROLL_TOKEN belum diisi. Jalankan: curl -fsSL $SERVER_URL/install.sh | sudo CP_ENROLL_TOKEN=... sh"
  printf 'CP_ENROLL_TOKEN (lihat .env server, ketikan tidak ditampilkan): ' >/dev/tty
  stty -echo </dev/tty
  IFS= read -r TOKEN </dev/tty || true
  stty echo </dev/tty
  printf '\n' >/dev/tty
}

main() {
  [ "$(uname -s)" = Linux ] || die "hanya mendukung Linux"
  [ "$(id -u)" = 0 ] || die "jalankan sebagai root (pakai sudo)"
  for c in curl tar; do has "$c" || die "perintah '$c' belum terpasang"; done
  trap cleanup EXIT
  trap 'exit 130' INT TERM
  TMP="$(mktemp -d)"

  if ! has docker; then
    info "Docker belum ada, memasang lewat https://get.docker.com"
    curl -fsSL https://get.docker.com -o "$TMP/get-docker.sh"
    (umask 022; sh "$TMP/get-docker.sh")
    ! has systemctl || systemctl enable --now docker
  fi
  docker info >/dev/null 2>&1 || die "Docker tidak berjalan. Coba: systemctl start docker"
  docker compose version >/dev/null 2>&1 || die "plugin 'docker compose' belum terpasang"

  # Pemasangan yang sudah ada: folder compose-nya tercatat di label container
  old="$(docker inspect cp-agent --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' 2>/dev/null || true)"
  old_dir="${old%/deploy/node}"
  TOKEN="${CP_ENROLL_TOKEN:-}"
  if [ -n "${CP_INSTALL_DIR:-}" ]; then
    use_dir "$CP_INSTALL_DIR"
  elif [ -n "$old" ] && [ -f "$old_dir/$MARKER" ]; then
    use_dir "$old_dir"
  elif [ -n "$old" ] || [ -f "$DEFAULT_DIR/deploy/node/.env" ]; then
    use_dir "$DEFAULT_DIR"
  else
    [ -n "$TOKEN" ] || ask_token
    ask_dir
  fi

  # Diperiksa sebelum ada yang diubah di VM
  HTTP_PORT="${CP_HTTP_PORT:-$(saved_env CP_HTTP_PORT)}"
  HTTPS_PORT="${CP_HTTPS_PORT:-$(saved_env CP_HTTPS_PORT)}"
  TUNNEL_PORT="${CP_TUNNEL_PORT:-$(saved_env CP_TUNNEL_PORT)}"
  HTTP_PORT="${HTTP_PORT:-80}"
  HTTPS_PORT="${HTTPS_PORT:-443}"
  TUNNEL_PORT="${TUNNEL_PORT:-8099}"
  check_port CP_HTTP_PORT "$HTTP_PORT" 8080
  check_port CP_HTTPS_PORT "$HTTPS_PORT" 8443 "CP_HTTP_PORT=$HTTP_PORT "
  # Hanya di 127.0.0.1, untuk Cloudflare Tunnel. Bila bentrok, Traefik tidak bisa jalan sama sekali
  check_port CP_TUNNEL_PORT "$TUNNEL_PORT" 8098 "CP_HTTP_PORT=$HTTP_PORT CP_HTTPS_PORT=$HTTPS_PORT "
  [ "$HTTP_PORT" != "$HTTPS_PORT" ] || die "CP_HTTP_PORT dan CP_HTTPS_PORT tidak boleh sama"
  [ "$TUNNEL_PORT" != "$HTTP_PORT" ] && [ "$TUNNEL_PORT" != "$HTTPS_PORT" ] ||
    die "CP_TUNNEL_PORT tidak boleh sama dengan CP_HTTP_PORT atau CP_HTTPS_PORT"

  # Pindah folder, atau dulu dipasang manual dari repo: pakai lagi .env-nya
  (umask 022; mkdir -p "$NODE_DIR")
  if [ ! -f "$ENV_FILE" ] && [ -n "$old" ] && [ -f "$old/.env" ]; then
    info "Memakai pengaturan lama dari $old/.env"
    cp "$old/.env" "$ENV_FILE"
    chmod 600 "$ENV_FILE"
  fi

  [ -n "$TOKEN" ] || TOKEN="$(get_env CP_ENROLL_TOKEN)"
  [ -n "$TOKEN" ] || ask_token
  [ -n "$TOKEN" ] || die "CP_ENROLL_TOKEN kosong"

  info "Mengambil agent dari $SERVER_URL"
  # Token lewat stdin supaya tidak terlihat di daftar proses
  code="$(printf 'Authorization: Bearer %s\n' "$TOKEN" |
    curl -sS -H @- -o "$TMP/node.tar.gz" -w '%{http_code}' "$SERVER_URL/install/node.tar.gz")" ||
    die "server $SERVER_URL tidak bisa dihubungi"
  case "$code" in
    200) ;;
    401) die "CP_ENROLL_TOKEN ditolak server" ;;
    *) die "server menjawab HTTP $code" ;;
  esac
  mkdir "$TMP/node"
  tar -xzf "$TMP/node.tar.gz" -C "$TMP/node" --no-same-owner
  rm -rf "$DIR/agent"
  cp -R "$TMP/node/agent" "$DIR/agent"
  cp "$TMP/node/deploy/node/docker-compose.yml" "$NODE_DIR/docker-compose.yml"
  # Traefik yang sudah diperbarui dari halaman node tidak boleh turun ke versi bawaan compose
  cur="$(docker inspect cp-traefik --format '{{.Config.Image}}' 2>/dev/null || true)"
  if printf '%s' "$cur" | grep -Eqx 'traefik:v[0-9]+\.[0-9]+\.[0-9]+'; then
    sed "s|^    image: traefik:v[0-9.]*\$|    image: $cur|" "$NODE_DIR/docker-compose.yml" > "$TMP/compose.yml"
    cat "$TMP/compose.yml" > "$NODE_DIR/docker-compose.yml"
  fi
  : > "$DIR/$MARKER"

  set_env CP_SERVER_URL "$SERVER_URL"
  set_env CP_ENROLL_TOKEN "$TOKEN"
  set_env CP_HTTP_PORT "$HTTP_PORT"
  set_env CP_HTTPS_PORT "$HTTPS_PORT"
  set_env CP_TUNNEL_PORT "$TUNNEL_PORT"
  [ -z "${CP_NODE_NAME:-}" ] || set_env CP_NODE_NAME "$CP_NODE_NAME"
  [ -z "${CP_INTERNAL_IP:-}" ] || set_env CP_INTERNAL_IP "$CP_INTERNAL_IP"
  [ -z "${CP_PUBLIC_IP:-}" ] || set_env CP_PUBLIC_IP "$CP_PUBLIC_IP"
  [ -z "${CP_DETECT_PUBLIC_IP:-}" ] || set_env CP_DETECT_PUBLIC_IP "$CP_DETECT_PUBLIC_IP"

  info "Menjalankan Traefik dan agent"
  # stdin ditutup: saat dipakai lewat pipa, stdin berisi sisa skrip ini
  # Folder berubah: buat ulang container supaya label foldernya ikut berubah
  recreate=""
  [ -z "$old" ] || [ "$old" = "$NODE_DIR" ] || recreate=--force-recreate
  # Tag yang sama bisa diterbitkan ulang dengan perbaikan, jadi ambil image Traefik terbaru untuk tag itu.
  # Bila registry tidak terjangkau, image yang sudah ada tetap dipakai.
  (cd "$NODE_DIR" && docker compose pull -q traefik </dev/null) ||
    info "Image Traefik tidak bisa diambil, memakai yang sudah ada"
  (cd "$NODE_DIR" && docker compose up -d --build $recreate </dev/null) || die "docker compose gagal"

  info "Menunggu agent mendaftar"
  i=0
  until docker exec cp-agent test -s /var/lib/cp-agent/node-token </dev/null 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 30 ]; then
      docker logs --tail 20 cp-agent >&2 || true
      die "agent belum terdaftar, lihat log di atas"
    fi
    sleep 1
  done

  name="$(get_env CP_NODE_NAME)"
  info "Selesai. Node '${name:-$(hostname)}' terdaftar di $SERVER_URL"
  info "Folder: $NODE_DIR (docker-compose.yml dan .env)   Log: docker logs cp-agent"
  if [ -n "$old" ] && [ "$old_dir" != "$DIR" ] && { [ -f "$old_dir/$MARKER" ] || [ "$old_dir" = "$DEFAULT_DIR" ]; }; then
    info "Folder lama $old_dir tidak dipakai lagi dan boleh dihapus"
  fi
}

# Dipanggil di baris terakhir supaya unduhan yang terputus tidak menjalankan skrip setengah jadi
main
