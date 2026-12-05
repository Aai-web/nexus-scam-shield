# Nexus Scam Shield

**Multi-agent AI cyber-defence assistant for Dubai & UAE residents.**  
Detects SMS, WhatsApp, link, screenshot, and voice scams plus mobile device-attack lures (`.apk`, AnyDesk/TeamViewer, QR traps, permission abuse) across **7 languages** (English, Hindi, Marathi, Urdu, Arabic, Tagalog, Malayalam) with RTL support, family alerts, and anonymised UAE scam trends.

---

## Repository Structure

```text
nexus-scam-shield/
├── backend/            # FastAPI, SQLAlchemy, Alembic, LLM adapters, 6 agents, pytest suite
├── frontend/           # React + Vite + TypeScript + Tailwind PWA (7 screens, i18n, RTL)
├── eval/               # 328-message UAE multilingual dataset + run_eval.py harness
├── docs/               # ARCHITECTURE.md, LIMITATIONS.md, PITCH.md, EXPLAINED.md
├── docker-compose.yml  # Local Postgres + Backend + Frontend container stack
├── render.yaml         # One-click Render backend + PostgreSQL blueprint
├── demo.ps1            # One-command Windows local demo launcher
├── demo.sh             # One-command macOS/Linux local demo launcher
└── .env.example        # Environment variables template (secrets stay in backend only)
```

---

## Quick Start (Beginner-Friendly Local Run)

### 1. One-Command Demo Mode
From `nexus-scam-shield/`:
- **Windows (PowerShell)**: `./demo.ps1`
- **macOS / Linux**: `bash demo.sh`

This migrates the SQLite database, seeds Dubai demo trends & a demo account, starts FastAPI on `http://127.0.0.1:8000` (OpenAPI docs at `/docs`), and starts the Vite PWA on `http://localhost:5173`.

### 2. Manual Setup

#### Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
python -m app.seed
uvicorn app.main:app --reload --port 8000
```

#### Frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

#### Environment Variables (Optional Live AI)
Copy `.env.example` to `backend/.env`:
- `LLM_PROVIDER=gemini` (or `anthropic`)
- `GEMINI_API_KEY=...` (enables live Gemini 4 Hydrogen text & screenshot vision)
- `GOOGLE_SAFE_BROWSING_API_KEY=...` (optional URL reputation check)
- Without API keys (`LLM_MODE=auto`), text, link, and DeviceGuard checks work using the deterministic UAE hybrid ruleset.

---

## Running Tests & Evaluation

```bash
# Run all 18 backend agent + API integration tests
cd backend
.venv/Scripts/pytest -v tests

# Run held-out evaluation on 165 unseen UAE multilingual test messages
cd ../eval
../backend/.venv/Scripts/python run_eval.py --split test
```

Latest measured held-out `test` split (`eval/report.json`):
- **Accuracy**: `97.58%` (161/165)
- **Precision**: `100.00%`
- **Recall**: `95.40%`
- **F1 Score**: `97.65%`
- **False Positive Rate**: `0.00%` (0 false positives on 78 benign test messages)

---

## Docker Local Run

```bash
cp .env.example .env
docker compose up --build
```
- Frontend: `http://localhost:3000`
- Backend OpenAPI Docs: `http://localhost:8000/docs`

---

## Step-by-Step Deployment

### Backend on Render
1. Push `nexus-scam-shield` to GitHub.
2. In Render, choose **New + -> Blueprint** and select this repository (`render.yaml` is already included).
3. Add secret environment variables in Render Dashboard:
   - `GEMINI_API_KEY` (or `ANTHROPIC_API_KEY`)
   - `CORS_ORIGINS=https://your-app.vercel.app`
4. Deploy — Render builds `backend/Dockerfile`, runs `alembic upgrade head`, and starts Uvicorn connected to Render PostgreSQL.

### Frontend on Vercel
1. In Vercel, choose **Add New -> Project** and set **Root Directory** to `frontend`.
2. Add Environment Variable:
   - `VITE_API_BASE_URL=https://your-render-service.onrender.com`
3. Deploy — `frontend/vercel.json` handles SPA routing and PWA assets automatically.

---

## Roadmap
- **Phase 1 (Complete)**: Multi-agent FastAPI backend, LLM provider abstraction, 328-sample eval harness, React PWA.
- **Phase 2 (Awaiting Approval)**: Android app (`/android`) with SMS receiver, `NotificationListenerService`, local DNS/VPN link filter, and app permission scanner.
- **Phase 3 (Awaiting Approval)**: iOS Message Filter, Share, and Call Directory extensions.
