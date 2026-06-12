# CyberBrain IDS

Smart Threat Detection with Natural Language Explanations — AI-powered Intrusion Detection System with live packet capture, ML anomaly detection, RAG-enriched LLM analysis, and a real-time React SOC dashboard.

## Architecture

1. **Ingestion** — Scapy/PyShark live packet capture with rolling feature windows
2. **Detection** — Hybrid ensemble: Random Forest (NSL-KDD) + XGBoost (CICIDS2017)
3. **Cognitive** — ChromaDB RAG + OpenRouter (`openrouter/free`) threat explanations
4. **Presentation** — React SOC dashboard with light/dark theme toggle

## Prerequisites

- Python 3.11+
- Node.js 20+
- [Npcap](https://npcap.com/) (Windows) for live packet capture
- Administrator privileges for live capture on Windows

## Quick Start

### Option A — One-command scripts

**Terminal 1 (Backend):**
```powershell
cd backend
copy .env.example .env   # set OPENROUTER_API_KEY
.\run.ps1
```

**Terminal 2 (Frontend):**
```powershell
cd frontend
.\run.ps1
```

Open http://localhost:5173

### Option B — Manual setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
python -m app.detection.train
python scripts/index_rag.py
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

```powershell
cd frontend
npm install
npm run dev
```

### Voice Commands (Chrome/Edge)

Click **Voice** in the header or **Speak** in the Voice Assistant panel:

- "Start capture" / "Stop capture"
- "Explain last alert"
- "Show critical alerts" / "Show high severity"
- "Toggle theme" / "Show status"

### Start Monitoring

1. Open the dashboard at http://localhost:5173
2. Click **Start Capture** in the header (or say "start capture")
3. Alerts appear in real time; LLM explanations load asynchronously

### Run Tests

```powershell
cd backend
python scripts/test_pipeline.py    # ML, RAG, LLM, broker
python scripts/test_api.py         # full API (server must be running)
```

## Windows / Npcap Setup

1. Download and install [Npcap](https://npcap.com/) (enable "WinPcap API-compatible Mode")
2. Install Wireshark (optional, needed for PyShark advanced features)
3. Run the backend terminal **as Administrator**
4. List interfaces: `GET http://localhost:8000/api/interfaces`
5. Set `CAPTURE_INTERFACE` in `.env` or pass interface when starting capture

## PCAP Replay Mode

Dedicated replay for **demonstrations**, **testing**, and **forensic analysis**:

- Select or upload PCAP files via the dashboard Replay panel
- Speed profiles: forensic, slow, normal, fast, demo, max
- Pause/resume for forensic step-through
- Loop mode for continuous demos
- Full pipeline: ML detection + RAG + LLM on replayed traffic

```powershell
# API example
curl -X POST http://localhost:8000/api/replay/start -H "Content-Type: application/json" -d "{\"filename\":\"sample.pcap\",\"speed\":\"demo\"}"
```

## Fallback Modes (Live Capture)

If live capture fails (no admin, no Npcap), the system automatically falls back to:

1. PCAP replay (`backend/data/sample.pcap`)
2. Simulated traffic generator (for demo/testing)

## ML Ensemble

Detection uses the architecture formula from the project spec:

`P(anomaly|X) = (1/N) * Σ P_i(anomaly|X)`

- **Random Forest** — trained on NSL-KDD (41 features)
- **XGBoost** — trained on CICIDS2017 (54 flow features)
- Scores are averaged; per-model breakdown shown in the threat detail panel

## RAG Embeddings

The vector store uses lightweight TF-IDF embeddings (via scikit-learn) stored in ChromaDB. This avoids heavy PyTorch/ONNX dependencies on Windows while still enabling semantic retrieval from the project PDF and MITRE ATT&CK snippets.

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/health` | System status |
| GET | `/api/interfaces` | Network interfaces |
| POST | `/api/capture/start` | Start capture |
| POST | `/api/capture/stop` | Stop capture |
| GET | `/api/replay/pcaps` | List PCAP files |
| POST | `/api/replay/upload` | Upload PCAP |
| POST | `/api/replay/start` | Start replay |
| POST | `/api/replay/pause` | Pause replay |
| POST | `/api/replay/resume` | Resume replay |
| GET | `/api/replay/status` | Replay progress |
| GET | `/api/alerts` | Alert history |
| GET | `/api/alerts/{id}` | Alert + LLM report |
| GET | `/api/metrics` | Metrics time series |
| GET | `/api/alerts/{id}/report.pdf` | PDF threat report |
| WS | `/ws/alerts` | Real-time alerts & metrics |

## Project Structure

```
Cyber/
├── backend/          # FastAPI + ML + RAG + capture
├── frontend/         # React SOC dashboard
├── docs/             # Project documentation (RAG source)
└── README.md
```

## Team

- Aatiqa Sadiq — Backend, Networking & ML
- Muhammad Shahzad Ali — Cognitive Intelligence & RAG
- Muhammad Saad Hassan — UI Systems & Orchestration
