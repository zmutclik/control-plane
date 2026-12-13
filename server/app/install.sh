#!/bin/sh
# Memasang atau memperbarui node control-plane (Traefik + agent) dengan Docker.
#
#   curl -fsSL __SERVER_URL__/install.sh | sudo sh
#   curl -fsSL __SERVER_URL__/install.sh | sudo CP_ENROLL_TOKEN=... CP_NODE_NAME=vm-b sh
#
# Aman dijalankan ulang: pengaturan lama dipertahankan, agent diperbarui ke versi server.
set -eu
umask 077

SERVER_URL="${CP_SERVER_URL:-__SERVER_URL__}"
DIR="${CP_INSTALL_DIR:-/opt/control-plane-node}"
NODE_DIR="$DIR/deploy/node"
ENV_FILE="$NODE_DIR/.env"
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

ask_token() {
  (: </dev/tty) 2>/dev/null || die "CP_ENROLL_TOKEN belum diisi. Jalankan: curl -fsSL $SERVER_URL/install.sh | sudo CP_ENROLL_TOKEN=... sh"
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

  # Node yang dulu dipasang manual dari repo: pakai lagi .env-nya
  mkdir -p "$NODE_DIR"
  if [ ! -f "$ENV_FILE" ]; then
    old="$(docker inspect cp-agent --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' 2>/dev/null || true)"
    if [ -n "$old" ] && [ -f "$old/.env" ]; then
      info "Memakai pengaturan lama dari $old/.env"
      cp "$old/.env" "$ENV_FILE"
      chmod 600 "$ENV_FILE"
    fi
  fi

  if [ -z "$(docker ps -q --filter name='^/cp-traefik$')" ] && has ss; then
    busy="$(ss -ltnH '( sport = :80 or sport = :443 )')"
    [ -z "$busy" ] || die "port 80 atau 443 sudah dipakai program lain:
$busy"
  fi

  TOKEN="${CP_ENROLL_TOKEN:-$(get_env CP_ENROLL_TOKEN)}"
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

  set_env CP_SERVER_URL "$SERVER_URL"
  set_env CP_ENROLL_TOKEN "$TOKEN"
  [ -z "${CP_NODE_NAME:-}" ] || set_env CP_NODE_NAME "$CP_NODE_NAME"
  [ -z "${CP_INTERNAL_IP:-}" ] || set_env CP_INTERNAL_IP "$CP_INTERNAL_IP"
  [ -z "${CP_PUBLIC_IP:-}" ] || set_env CP_PUBLIC_IP "$CP_PUBLIC_IP"
  [ -z "${CP_DETECT_PUBLIC_IP:-}" ] || set_env CP_DETECT_PUBLIC_IP "$CP_DETECT_PUBLIC_IP"

  info "Menjalankan Traefik dan agent"
  # stdin ditutup: saat dipakai lewat pipa, stdin berisi sisa skrip ini
  (cd "$NODE_DIR" && docker compose up -d --build </dev/null) || die "docker compose gagal"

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
  info "Pengaturan: $ENV_FILE   Log: docker logs cp-agent"
}

# Dipanggil di baris terakhir supaya unduhan yang terputus tidak menjalankan skrip setengah jadi
main
