# CyberBrain IDS
## Full Architecture, Features & Working Flow Report

**Project Category:** A — AI & LLM-Powered Security Systems  
**Tier:** S — Advanced Level  
**Version:** 1.0  
**Engineering Team:** Aatiqa Sadiq, Muhammad Shahzad Ali, Muhammad Saad Hassan  

---

## 1. Executive Summary

CyberBrain IDS is a next-generation Intrusion Detection System that bridges the gap between traditional signature-based tools (Snort, Suricata) and modern AI-driven security operations. The platform combines **live network packet ingestion**, **hybrid machine learning anomaly detection**, **Retrieval-Augmented Generation (RAG)** enriched with MITRE ATT&CK knowledge, and **Large Language Model (LLM)** natural-language threat explanations — all delivered through a real-time **React SOC dashboard** with voice command support.

Unlike static signature engines that score zero on zero-day attacks until a CVE rule is written, CyberBrain identifies statistical vector mutations through out-of-bounds anomaly mapping and explains root causes in human-readable language.

---

## 2. System Architecture

### 2.1 Four-Layer Decoupled Design

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     PRESENTATION LAYER (React SOC)                      │
│  Alert Feed │ Threat Analysis │ Charts │ Risk Gauge │ Voice Assistant   │
│                    WebSocket + REST API (FastAPI)                       │
└─────────────────────────────────────────────────────────────────────────┘
                                    ▲
                                    │
┌─────────────────────────────────────────────────────────────────────────┐
│                    COGNITIVE LAYER (LLM + RAG)                          │
│  ChromaDB Vector Store │ MITRE ATT&CK │ OpenRouter LLM │ PDF Reports   │
└─────────────────────────────────────────────────────────────────────────┘
                                    ▲
                                    │
┌─────────────────────────────────────────────────────────────────────────┐
│                   DETECTION LAYER (Hybrid ML Ensemble)                  │
│     Random Forest (NSL-KDD)  +  XGBoost (CICIDS2017)  →  Ensemble     │
└─────────────────────────────────────────────────────────────────────────┘
                                    ▲
                                    │
┌─────────────────────────────────────────────────────────────────────────┐
│                    INGESTION LAYER (Packet Capture)                     │
│ Scapy Live │ PCAP Replay Mode │ Simulated │ Feature Windows │
└─────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Technology Stack

| Layer | Technologies |
|-------|-------------|
| Ingestion | Python Scapy, rolling 5-second feature windows |
| Detection | scikit-learn Random Forest, XGBoost, joblib serialization |
| Cognitive | ChromaDB, TF-IDF embeddings, OpenRouter API (`openrouter/free`) |
| Orchestration | SQLite broker, async LLM worker queue, JSON alert schema |
| API | FastAPI, Uvicorn, WebSockets |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS, Recharts |
| Voice | Web Speech API (Chrome/Edge) |
| Reports | ReportLab PDF generation |

### 2.3 Repository Structure

```
Cyber/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI entry + WebSocket
│   │   ├── config.py            # Environment settings
│   │   ├── ingestion/           # Packet capture + feature extraction
│   │   ├── detection/           # RF + XGBoost ensemble
│   │   ├── cognitive/           # RAG, OpenRouter, prompts, LLM worker
│   │   ├── broker/              # SQLite alert/metrics store
│   │   └── api/                 # REST routes + WebSocket manager
│   ├── data/
│   │   ├── models/              # Serialized ML artifacts
│   │   ├── mitre/               # ATT&CK technique snippets
│   │   ├── chroma/              # Vector database
│   │   └── nsl_kdd/             # Training data
│   └── scripts/
│       ├── index_rag.py         # Build RAG index
│       ├── test_pipeline.py     # ML/RAG/LLM smoke tests
│       └── test_api.py          # API integration tests
├── frontend/
│   └── src/
│       ├── components/          # SOC dashboard panels
│       ├── hooks/               # WebSocket, voice commands
│       └── theme/               # Light/dark theme system
└── docs/                        # Documentation + RAG source PDF
```

---

## 3. Complete Working Flow

### 3.1 Startup Sequence

1. **Backend starts** (`uvicorn app.main:app`)
2. Loads hybrid ML ensemble (Random Forest + XGBoost) from `data/models/`
3. Initializes ChromaDB RAG index from project PDF + MITRE ATT&CK
4. Starts async LLM worker thread for threat explanation queue
5. **Frontend starts** (`npm run dev`) and connects WebSocket to `/ws/alerts`

### 3.2 Live Monitoring Flow

```
Packet Arrives (Scapy sniff)
        │
        ▼
Parse IP/TCP headers → PacketRecord
  (src_ip, dst_ip, port, TTL, flags, window, seq_delta)
        │
        ▼
FeatureAggregator (5-second rolling window)
  → packet_rate, syn_ratio, port_diversity, bandwidth, protocol mix
        │
        ▼
Hybrid ML Ensemble Inference
  ├── Random Forest (NSL-KDD features, 41 dims)
  └── XGBoost (CICIDS2017 flow features, 54 dims)
        │
        ▼
P(anomaly|X) = (1/N) × Σ P_i(anomaly|X)    [N = 2 estimators]
        │
        ├── Score < threshold → Save metrics only
        │
        └── Score ≥ threshold → Create alert in SQLite
                    │
                    ├── WebSocket push to React dashboard (immediate)
                    └── Enqueue for LLM worker (async)
                              │
                              ▼
                    RAG query ChromaDB (MITRE + project docs)
                              │
                              ▼
                    Build deterministic markdown prompt
                              │
                              ▼
                    OpenRouter API (openrouter/free)
                              │
                              ▼
                    Save LLM report → WebSocket push to UI
```

### 3.3 Ingestion Modes

| Mode | Purpose | How to Start |
|------|---------|--------------|
| **Live** | Production monitoring | Start Capture (header button) |
| **Replay** | Demo, testing, forensic analysis | PCAP Replay panel or API |
| **Auto-fallback** | Dev without Npcap | Automatic on live capture failure |
| **Simulated** | Quick demo without PCAP | Automatic last-resort fallback |

### 3.4 PCAP Replay Mode (Dedicated)

Replay mode feeds historical PCAP files through the **full IDS pipeline** — identical ML detection, RAG retrieval, and LLM analysis as live traffic.

```
Select/upload PCAP → Configure speed & options → Replay Engine
        │
        ▼
Read packets (Scapy rdpcap) → Preserve forensic timestamps (optional)
        │
        ▼
Inter-packet delay scaled by speed profile → Feature windows → ML → Alerts → LLM
        │
        ▼
Progress bar + pause/resume for forensic step-through
```

**Speed Profiles:**

| Profile | Multiplier | Use Case |
|---------|------------|----------|
| `forensic` | 0.25× | Slow step-through for incident investigation |
| `slow` | 0.5× | Detailed classroom demonstration |
| `normal` | 1.0× | Real-time pacing |
| `fast` | 2.0× | Quick validation |
| `demo` | 5.0× | Presentation demos |
| `max` | No delay | Automated testing |

**Replay Options:**
- **Loop** — Repeat PCAP continuously for sustained demos
- **Forensic timestamps** — Use original packet timestamps for inter-arrival delays
- **Pause/Resume** — Freeze replay for forensic analysis at any point
- **Upload** — Import external PCAP files for incident replay

**Storage:** `backend/data/replay/` (uploads) + `backend/data/sample.pcap` (builtin)

### 3.5 Auto-Fallback Chain (Live Capture)

| Priority | Mode | Trigger |
|----------|------|---------|
| 1 | **Live** | Npcap installed + admin privileges |
| 2 | **PCAP fallback** | Live capture unavailable; replays `sample.pcap` once |
| 3 | **Simulated** | PCAP fails; generates synthetic attack traffic |

### 3.6 Alert Lifecycle

| Stage | Storage | UI Update |
|-------|---------|-----------|
| Detection | `alerts` table (SQLite) | Alert appears in feed via WebSocket |
| Analysis | `llm_reports` table | Threat detail panel updates when ready |
| Export | PDF via ReportLab | Download from threat detail panel |

---

## 4. Feature Catalog

### 4.1 Advanced Threat Detection

| Feature | Status | Description |
|---------|--------|-------------|
| Zero-Day / Polymorphic Detection | ✅ | Statistical out-of-bounds anomaly mapping via ML ensemble; no static signatures required |
| Live Packet Sniffing | ✅ | Scapy-based async capture on configurable network interface |
| PCAP Replay Mode | ✅ | Dedicated replay engine with speed control, pause, loop, upload |
| Forensic Analysis | ✅ | Preserve original timestamps, pause/resume, progress tracking |
| Streaming Feature Extraction | ✅ | IP length, TTL, TCP flags, window size, sequence delta, aggregate window stats |
| Hybrid ML Classification | ✅ | Random Forest (NSL-KDD) + XGBoost (CICIDS2017) ensemble |
| Heuristic Boost | ✅ | SYN flood / SSH brute-force pattern elevation for auth ports (22, 23, 3389) |
| Severity Classification | ✅ | critical / high / medium / low based on ensemble probability |

### 4.2 Cognitive & AI (LLM)

| Feature | Status | Description |
|---------|--------|-------------|
| Natural Language Explanations | ✅ | Human-readable threat reports via OpenRouter `openrouter/free` |
| RAG Knowledge Base | ✅ | ChromaDB with project PDF + 6 MITRE ATT&CK techniques |
| Contextual Mitigation Mapping | ✅ | Retrieved context injected into LLM prompt for actionable defense steps |
| Deterministic Prompt Serialization | ✅ | Fixed markdown sections: Threat Summary, MITRE Mapping, Evidence, Mitigations |
| Async LLM Worker | ✅ | Non-blocking queue; alerts appear instantly, explanations stream when ready |
| Fallback Responses | ✅ | Static template if OpenRouter unavailable |

### 4.3 Presentation & UX

| Feature | Status | Description |
|---------|--------|-------------|
| Real-Time SOC Dashboard | ✅ | React + Tailwind CSS command center |
| Light/Dark Theme Toggle | ✅ | Persisted in localStorage |
| Live Alert Feed | ✅ | WebSocket-driven with severity color coding |
| Threat Detail Panel | ✅ | Ensemble scores, per-model breakdown, LLM report |
| Metrics Charts | ✅ | Packet rate, risk score, bandwidth, protocol distribution (Recharts) |
| Risk Score Gauge | ✅ | Real-time circular gauge from latest window |
| Voice Commands | ✅ | Web Speech API — start/stop capture, filter alerts, explain, theme toggle |
| PDF Report Export | ✅ | Per-alert downloadable compliance/incident report |
| Model Status Panel | ✅ | Shows RF + XGBoost load state and feature counts |

---

## 5. Machine Learning Ensemble

### 5.1 Mathematical Model

The ensemble probability follows the project architecture formula:

```
P(Y = Anomaly | X) = (1/N) × Σᵢ₌₁ᴺ Pᵢ(Y = Anomaly | X)
```

Where N = 2 (Random Forest + XGBoost).

### 5.2 Random Forest — NSL-KDD

- **Dataset:** NSL-KDD (125,973 records, 41 features)
- **Algorithm:** RandomForestClassifier (150 trees, max_depth=25)
- **Labels:** Binary — normal (0) vs anomaly (1)
- **Preprocessing:** Label encoding for categoricals, StandardScaler

### 5.3 XGBoost — CICIDS2017

- **Dataset:** CICIDS2017 flow features (54 numeric features)
- **Algorithm:** XGBClassifier (200 estimators, max_depth=8)
- **Labels:** Binary — BENIGN (0) vs attack (1)
- **Features:** Destination Port, Flow Duration, SYN Flag Count, Flow Bytes/s, etc.

### 5.4 Live Inference Mapping

Live capture windows are mapped to both feature spaces:
- NSL-KDD: protocol, service, flag, byte counts, error rates, host counts
- CICIDS2017: flow duration, packet counts, SYN flags, bandwidth, window sizes

---

## 6. RAG & Cognitive Pipeline

### 6.1 Knowledge Sources

1. **Project Architecture PDF** — chunked and indexed
2. **MITRE ATT&CK Techniques:**
   - T1110 — Brute Force
   - T1046 — Network Service Discovery
   - T1498 — Network Denial of Service
   - T1071 — Application Layer Protocol
   - T1021 — Remote Services
   - T1190 — Exploit Public-Facing Application

### 6.2 Embedding Strategy

- **Method:** TF-IDF (scikit-learn, 512 max features)
- **Storage:** ChromaDB persistent collection `cyberbrain_knowledge`
- **Query:** Top-k retrieval (default k=5) on alert summary text

### 6.3 LLM Output Format

```markdown
### Threat Summary
### MITRE ATT&CK Mapping
### Evidence
### Recommended Mitigations
### Confidence Rationale
```

---

## 7. API Reference

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/health` | System status, model info, capture state |
| GET | `/api/interfaces` | List network interfaces |
| POST | `/api/capture/start` | Start packet capture |
| POST | `/api/capture/stop` | Stop packet capture |
| GET | `/api/alerts` | Paginated alert history |
| GET | `/api/alerts/{id}` | Alert + LLM explanation |
| GET | `/api/metrics` | Time-series metrics for charts |
| GET | `/api/alerts/{id}/report.pdf` | Download PDF threat report |
| GET | `/api/replay/pcaps` | List available PCAP files |
| POST | `/api/replay/upload` | Upload PCAP for replay |
| POST | `/api/replay/start` | Start PCAP replay (speed, loop, timestamps) |
| POST | `/api/replay/pause` | Pause replay (forensic step-through) |
| POST | `/api/replay/resume` | Resume paused replay |
| GET | `/api/replay/status` | Replay progress and state |
| WS | `/ws/alerts` | Real-time alerts, metrics, LLM reports |

### WebSocket Message Types

| Type | Payload | Direction |
|------|---------|-----------|
| `status` | capture state, model loaded, RAG ready | Server → Client |
| `alert` | Full alert object | Server → Client |
| `metrics` | Window metrics (rate, risk, protocols) | Server → Client |
| `llm_report` | alert_id + markdown content | Server → Client |

---

## 8. Data Storage (SQLite Broker)

| Table | Purpose |
|-------|---------|
| `alerts` | Anomaly alerts with features, score, severity |
| `llm_reports` | LLM explanations linked to alert IDs |
| `metrics_windows` | Rolling window metrics for charts |
| `capture_events` | Capture start/stop/error logs |

---

## 9. Strategy vs Traditional Signature Engines

| Capability | Snort/Suricata | CyberBrain IDS |
|------------|----------------|----------------|
| Zero-Day Detection | ❌ Zero until signature written | ✅ Statistical anomaly mapping |
| Polymorphic Attacks | ❌ Signature evasion | ✅ Feature-space deviation detection |
| Alert Explanation | ❌ Opaque rule names | ✅ Natural language with MITRE mapping |
| Mitigation Guidance | ❌ Manual research | ✅ RAG-injected actionable steps |
| Real-Time Dashboard | ⚠️ External SIEM needed | ✅ Built-in React SOC |
| Voice Control | ❌ | ✅ Web Speech API |

**Example comparison:**

- **Traditional:** `ET SCAN Potential SSH Scan`
- **CyberBrain:** *"The host is initiating rapid SYN requests on Port 22, indicating an active brute-force attempt. Maps to MITRE T1110. Recommended: enable account lockout, MFA, rate limiting."*

---

## 10. Test Results

| Test Suite | Coverage | Status |
|------------|----------|--------|
| `test_pipeline.py` | ML ensemble, RAG, OpenRouter, broker | ✅ PASS |
| `test_api.py` | Health, capture, alerts, LLM, metrics, PDF | ✅ PASS |
| Frontend build | TypeScript compilation + Vite production | ✅ PASS |

**Sample ensemble output:**
- SSH SYN flood pattern → Ensemble: 0.88 (critical)
- RF score: 0.40 | XGBoost score: 0.99

---

## 11. Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENROUTER_API_KEY` | — | OpenRouter API key |
| `OPENROUTER_MODEL` | `openrouter/free` | LLM model route |
| `ANOMALY_THRESHOLD` | `0.55` | Ensemble score threshold |
| `WINDOW_SECONDS` | `5` | Feature aggregation window |
| `CAPTURE_INTERFACE` | auto | Network interface name |
| `RAG_TOP_K` | `5` | RAG retrieval count |
| `LLM_MAX_TOKENS` | `1024` | Max LLM response tokens |

---

## 12. Team Responsibilities

| Member | Role | Deliverables |
|--------|------|-------------|
| Aatiqa Sadiq | Backend, Networking & ML Lead | Packet capture, feature extraction, RF/XGBoost training |
| Muhammad Shahzad Ali | Cognitive Intelligence & RAG | ChromaDB, OpenRouter integration, prompt engineering |
| Muhammad Saad Hassan | UI Systems & Orchestration | React SOC dashboard, WebSocket, voice commands, PDF reports |

---

*Document generated for CyberBrain IDS v1.0 — Tier S Advanced Project*
