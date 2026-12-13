#!/bin/sh
# Tulis ulang requirements*.txt dari requirements*.in. Butuh uv.
#   ./kunci.sh                      versi yang ada dipertahankan, hanya menyesuaikan isi .in
#   ./kunci.sh --upgrade            naikkan semuanya
#   ./kunci.sh -P fastapi           naikkan satu paket
set -eu
cd "$(dirname "$0")"
export UV_CUSTOM_COMPILE_COMMAND=./kunci.sh
compile() { uv pip compile -q --universal --python-version 3.12 "$@"; }
# File dev memuat semuanya, jadi server dan agent mengikuti versinya supaya yang diuji sama dengan yang dipasang
compile requirements-dev.in -o requirements-dev.txt "$@"
compile server/requirements.in -c requirements-dev.txt -o server/requirements.txt
compile agent/requirements.in -c requirements-dev.txt -o agent/requirements.txt
