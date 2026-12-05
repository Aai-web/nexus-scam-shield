#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== Nexus Scam Shield — One-Command Demo Mode ==="
cd "$ROOT_DIR/backend"
.venv/bin/alembic upgrade head
.venv/bin/python -m app.seed
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 &
BACKEND_PID=$!
trap 'kill $BACKEND_PID 2>/dev/null || true' EXIT

echo "Backend API: http://127.0.0.1:8000/docs"
echo "Frontend UI: http://localhost:5173"
cd "$ROOT_DIR/frontend"
npm run dev
