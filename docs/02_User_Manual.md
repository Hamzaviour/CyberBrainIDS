# CyberBrain IDS — User Manual

**Version 1.0** | Smart Threat Detection with Natural Language Explanations

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [System Requirements](#2-system-requirements)
3. [Installation](#3-installation)
4. [First-Time Setup](#4-first-time-setup)
5. [Starting the System](#5-starting-the-system)
6. [Dashboard Overview](#6-dashboard-overview)
7. [Monitoring Network Traffic](#7-monitoring-network-traffic)
7b. [PCAP Replay Mode](#7b-pcap-replay-mode)
8. [Understanding Alerts](#8-understanding-alerts)
9. [Threat Analysis & LLM Reports](#9-threat-analysis--llm-reports)
10. [Voice Commands](#10-voice-commands)
11. [Exporting Reports](#11-exporting-reports)
12. [Theme & Display Settings](#12-theme--display-settings)
13. [Troubleshooting](#13-troubleshooting)
14. [FAQ](#14-faq)

---

## 1. Introduction

CyberBrain IDS is an AI-powered Intrusion Detection System designed for Security Operations Center (SOC) analysts. It captures live network traffic, detects anomalies using machine learning, and generates plain-English threat explanations enriched with MITRE ATT&CK context and mitigation recommendations.

**Who is this for?**
- Cybersecurity students and researchers
- SOC analysts evaluating AI-driven IDS
- Engineering teams building Tier S security projects

---

## 2. System Requirements

### Minimum Requirements

| Component | Requirement |
|-----------|-------------|
| OS | Windows 10/11 (primary), Linux/macOS supported |
| Python | 3.11 or higher |
| Node.js | 20 or higher |
| RAM | 8 GB (16 GB recommended for ML training) |
| Disk | 2 GB free space |
| Browser | Chrome or Edge (required for voice commands) |

### For Live Packet Capture

| Component | Requirement |
|-----------|-------------|
| Npcap | [Download from npcap.com](https://npcap.com/) |
| Privileges | Run backend as **Administrator** (Windows) |
| Network | Active network interface with traffic |

> **Note:** Without Npcap, the system automatically uses PCAP replay or simulated traffic for demonstration.

---

## 3. Installation

### Step 1: Backend Setup

Open PowerShell and run:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Step 2: Configure Environment

```powershell
copy .env.example .env
```

Edit `.env` and set your OpenRouter API key:

```
OPENROUTER_API_KEY=your_key_here
```

### Step 3: Train ML Models

```powershell
python -m app.detection.train
```

This trains:
- Random Forest on NSL-KDD (~2 minutes)
- XGBoost on CICIDS2017 (~1 minute)

### Step 4: Build RAG Knowledge Base

```powershell
python scripts/index_rag.py
```

### Step 5: Frontend Setup

```powershell
cd ..\frontend
npm install
```

---

## 4. First-Time Setup

### Install Npcap (Windows — for live capture)

1. Download Npcap from https://npcap.com/
2. During installation, check **"Install Npcap in WinPcap API-compatible Mode"**
3. Restart your computer if prompted

### Verify Installation

```powershell
cd backend
python scripts/test_pipeline.py
```

Expected output: `All pipeline tests PASSED`

---

## 5. Starting the System

### Quick Start (Recommended)

**Terminal 1 — Backend:**
```powershell
cd backend
.\run.ps1
```

**Terminal 2 — Frontend:**
```powershell
cd frontend
.\run.ps1
```

### Access the Dashboard

Open your browser to: **http://localhost:5173**

The backend API runs at: **http://localhost:8000**

---

## 6. Dashboard Overview

```
┌──────────────────────────────────────────────────────────────────┐
│  HEADER: Logo │ Capture Status │ ML Status │ Start/Stop │ Theme  │
├──────────────┬───────────────────────────────┬───────────────────┤
│              │                               │                   │
│  ALERT FEED  │     THREAT ANALYSIS PANEL     │   RISK GAUGE      │
│              │                               │                   │
│  (live list  │  Selected alert details,      │  Current risk     │
│   of threats)│  ensemble scores, LLM report  │  score 0-100%     │
│              │                               │                   │
│  VOICE       ├───────────────────────────────┤   ML ENSEMBLE     │
│  ASSISTANT   │     METRICS CHARTS            │   STATUS          │
│              │  Packet rate, bandwidth,      │  RF + XGBoost     │
│              │  protocol distribution        │   indicators      │
├──────────────┴───────────────────────────────┴───────────────────┤
│  FOOTER: WebSocket status │ Alert count │ Version                │
└──────────────────────────────────────────────────────────────────┘
```

### Panel Descriptions

| Panel | Location | Purpose |
|-------|----------|---------|
| **Alert Feed** | Left column | Real-time list of detected threats, color-coded by severity |
| **Threat Analysis** | Center top | Detailed view of selected alert with LLM explanation |
| **Metrics Charts** | Center bottom | Live graphs of packet rate, bandwidth, protocols |
| **Risk Gauge** | Right top | Current network risk score as percentage |
| **ML Ensemble** | Right bottom | Shows Random Forest + XGBoost model status |
| **Voice Assistant** | Left bottom | Voice command interface with help text |
| **Status Bar** | Footer | Connection status and alert count |

---

## 7. Monitoring Network Traffic

### Starting Capture

**Option A — Button:**
1. Click **"Start Capture"** in the header (top right)

**Option B — Voice:**
1. Click the **🎤 Voice** button
2. Say: *"Start capture"*

### What Happens

1. Backend begins sniffing packets on your network interface
2. Packets are grouped into 5-second analysis windows
3. Each window is scored by the ML ensemble
4. Anomalies appear in the Alert Feed within seconds
5. LLM explanations generate asynchronously (5–30 seconds)

### Stopping Capture

- Click **"Stop Capture"** or say *"Stop capture"*

### Capture Modes

| Mode | Indicator | Meaning |
|------|-----------|---------|
| `live` | Green dot + "Capturing (live)" | Real network traffic |
| `pcap_replay` | "Capturing (pcap_replay)" | Replaying sample PCAP file |
| `simulated` | "Capturing (simulated)" | Demo traffic generator |
| `replay` | "Replay: file.pcap 67%" | Dedicated PCAP replay mode |

---

## 7b. PCAP Replay Mode

Replay mode lets you run saved network captures through the full CyberBrain pipeline — ideal for **demonstrations**, **testing**, and **forensic analysis** without needing live network access or admin privileges.

### When to Use Replay

| Scenario | Recommended Settings |
|----------|---------------------|
| **Class presentation** | `demo` speed, builtin `sample.pcap` |
| **Testing after code changes** | `max` speed, loop off |
| **Forensic incident review** | `forensic` speed, forensic timestamps ON, pause as needed |
| **Analyzing your own capture** | Upload PCAP, `normal` or `slow` speed |

### Using the Replay Panel

The **PCAP Replay Mode** panel is in the right column of the dashboard.

1. **Select a PCAP file** from the dropdown (builtin `sample.pcap` or uploaded files)
2. **Choose playback speed** (Forensic, Slow, Normal, Fast, Demo, Max)
3. **Optional:** Enable **Loop replay** for continuous demos
4. **Optional:** Enable **Forensic timestamps** to preserve original packet timing
5. Click **Start Replay**

### During Replay

- **Progress bar** shows packets processed vs total
- Header displays: `Replay: filename.pcap 45%`
- Alerts and LLM reports generate exactly as with live capture
- Click **Pause** to freeze for forensic inspection
- Click **Resume** to continue
- Click **Stop** to end replay

### Uploading PCAP Files

1. Click **Upload PCAP for Analysis**
2. Select a `.pcap` or `.cap` file from your computer
3. File is saved to `backend/data/replay/`
4. Select it from the dropdown and start replay

### Voice Commands for Replay

| Command | Action |
|---------|--------|
| "Start replay" | Begin replay of sample.pcap at demo speed |
| "Pause replay" | Pause/resume current replay |
| "Stop capture" | Stop replay (same as live capture stop) |

### API Usage (Advanced)

```powershell
# List available PCAPs
curl http://localhost:8000/api/replay/pcaps

# Start replay
curl -X POST http://localhost:8000/api/replay/start -H "Content-Type: application/json" -d "{\"filename\":\"sample.pcap\",\"speed\":\"demo\",\"loop\":false,\"preserve_timestamps\":true}"

# Pause for forensic analysis
curl -X POST http://localhost:8000/api/replay/pause

# Check progress
curl http://localhost:8000/api/replay/status
```

---

## 8. Understanding Alerts

### Alert Card Fields

| Field | Example | Meaning |
|-------|---------|---------|
| Severity | `CRITICAL` | Threat level: critical, high, medium, low |
| Timestamp | `14:32:05` | When the anomaly was detected |
| Source → Dest | `192.168.1.50 → 10.0.0.5:22` | Traffic endpoints |
| Score | `87.5%` | Ensemble anomaly probability |

### Severity Levels

| Level | Score Range | Color | Typical Cause |
|-------|-------------|-------|---------------|
| **Critical** | ≥ 85% | Red | SSH brute force, SYN flood on auth ports |
| **High** | 70–84% | Orange | Port scanning, high SYN ratio |
| **Medium** | 55–69% | Yellow | Unusual traffic patterns |
| **Low** | < 55% | Green | Minor deviations (not alerted) |

### Selecting an Alert

Click any alert card in the feed to view its full analysis in the Threat Analysis panel.

---

## 9. Threat Analysis & LLM Reports

### Ensemble Score Breakdown

When you select an alert, you'll see:

- **Ensemble Score** — Combined probability from both models
- **Random Forest** — NSL-KDD based score
- **XGBoost** — CICIDS2017 based score

### LLM Report Sections

The AI-generated report includes:

1. **Threat Summary** — What is happening in plain English
2. **MITRE ATT&CK Mapping** — Technique ID and name (e.g., T1110 Brute Force)
3. **Evidence** — Specific feature values supporting the detection
4. **Recommended Mitigations** — Actionable defense steps
5. **Confidence Rationale** — Why this severity level was assigned

### Waiting for Reports

If you see *"Generating LLM threat explanation..."*, the report is being created. This typically takes 5–30 seconds depending on OpenRouter response time. The report will appear automatically via WebSocket.

---

## 10. Voice Commands

### Requirements

- **Browser:** Chrome or Microsoft Edge
- **Microphone:** Allow microphone access when prompted

### How to Use

1. Click **🎤 Voice** in the header OR **Speak** in the Voice Assistant panel
2. Wait for "Listening..." indicator
3. Speak your command clearly
4. The system executes the command and shows feedback

### Supported Commands

| Say This | Action |
|----------|--------|
| "Start capture" | Begin network monitoring |
| "Stop capture" | Stop network monitoring |
| "Explain last alert" | Open analysis for most recent alert |
| "Show critical alerts" | Filter feed to critical severity only |
| "Show high severity" | Filter feed to high severity only |
| "Show all alerts" | Clear severity filter |
| "Toggle theme" | Switch light/dark mode |
| "Show status" | Display capture and ML status |
| "Select latest" | Select the newest alert |

### Tips

- Speak in a quiet environment
- Use exact phrases from the command list
- If unrecognized, try rephrasing closer to the listed commands

---

## 11. Exporting Reports

### Download PDF Report

1. Select an alert in the feed
2. Wait for the LLM report to generate
3. Click **"Export PDF"** in the Threat Analysis panel
4. A PDF file downloads with the full threat analysis

### PDF Contents

- Alert metadata (ID, timestamp, severity, score)
- Source/destination IPs and ports
- Full LLM-generated threat report
- Suitable for compliance documentation and incident records

---

## 12. Theme & Display Settings

### Light/Dark Mode

- Click **☀️ Light** or **🌙 Dark** in the header
- Or say *"Toggle theme"*
- Your preference is saved automatically

### Dashboard Colors

| Element | Dark Theme | Light Theme |
|---------|------------|-------------|
| Background | Deep navy | Light gray |
| Panels | Dark blue-gray | White |
| Accent | Cyan | Teal |
| Critical | Red | Dark red |
| High | Orange | Amber |

---

## 13. Troubleshooting

### Backend won't start

```
Error: Model not loaded
```
**Fix:** Run `python -m app.detection.train` in the backend folder.

### No alerts appearing

1. Check capture is running (green dot in header)
2. Wait 10–15 seconds for window aggregation
3. If mode is `simulated`, alerts should appear within 30 seconds
4. Lower threshold in `.env`: `ANOMALY_THRESHOLD=0.50`

### LLM reports not generating

1. Verify `OPENROUTER_API_KEY` is set in `backend/.env`
2. Check internet connectivity
3. OpenRouter free tier may rate-limit; wait and retry

### Voice commands not working

1. Use Chrome or Edge (not Firefox)
2. Allow microphone permission in browser settings
3. Check the Voice Assistant panel for "requires Chrome or Edge" message

### WebSocket disconnected

- Footer shows "Reconnecting..."
- Auto-reconnects with exponential backoff
- Refresh the page if stuck

### Live capture fails

```
WARNING: No libpcap provider available
```
**Fix:**
1. Install Npcap
2. Run PowerShell as Administrator
3. Restart backend

---

## 14. FAQ

**Q: Do I need an internet connection?**  
A: Required for LLM explanations (OpenRouter). ML detection and RAG work offline after initial setup.

**Q: Can I use this in production?**  
A: This is a Tier S academic/research project. Production deployment requires additional hardening, scaling, and security review.

**Q: How accurate is the detection?**  
A: RF achieves ~100% on NSL-KDD test split. XGBoost achieves high accuracy on CICIDS2017. Live traffic accuracy depends on feature mapping quality.

**Q: What attacks can it detect?**  
A: Brute force (SSH/RDP), port scanning, SYN floods, DDoS patterns, and statistical anomalies — not signature-specific exploits.

**Q: How do I add more MITRE techniques to RAG?**  
A: Edit `backend/data/mitre/techniques.json` and run `python scripts/index_rag.py`.

**Q: Can I change the LLM model?**  
A: Yes. Set `OPENROUTER_MODEL` in `.env` to any OpenRouter-supported model.

---

## Quick Reference Card

```
START:     backend\run.ps1  →  frontend\run.ps1  →  localhost:5173
CAPTURE:   Click "Start Capture" or say "start capture"
ALERTS:    Click alert card → view LLM analysis
EXPORT:    Click "Export PDF" on selected alert
VOICE:     Click 🎤 → speak command
THEME:     Click ☀️/🌙 or say "toggle theme"
TESTS:     python scripts/test_pipeline.py
HELP:      docs/01_Architecture_and_Features_Report.md
```

---

*CyberBrain IDS User Manual v1.0 — Engineering Team: Aatiqa Sadiq, Muhammad Shahzad Ali, Muhammad Saad Hassan*
