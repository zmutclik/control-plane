#!/usr/bin/env bash
# Server dev di port 8040, dimuat ulang otomatis setiap kode atau template berubah.
# Setelan dibaca dari server/.env, database di server/data/ (keduanya tidak masuk git).
set -euo pipefail
cd "$(dirname "$0")/server"
exec ../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8040 \
  --reload --reload-dir app --reload-include '*.html' --reload-include '*.css' --reload-include '*.js'
