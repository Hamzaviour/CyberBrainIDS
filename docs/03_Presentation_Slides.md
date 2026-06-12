# CyberBrain IDS — Presentation Slides Data

**Use this document to build PowerPoint/Google Slides. Each `---` block = one slide.**

---

## SLIDE 1: Title

**Title:** CyberBrain IDS  
**Subtitle:** Smart Threat Detection with Natural Language Explanations  
**Tagline:** AI & LLM-Powered Security Systems — Tier S Advanced Project  

**Team:**
- Aatiqa Sadiq — Backend, Networking & ML
- Muhammad Shahzad Ali — Cognitive Intelligence & RAG
- Muhammad Saad Hassan — UI Systems & Orchestration

**Institution:** University of Management and Technology 
**Date:** June 2026

**Speaker Notes:**
> Open with the problem: traditional IDS tools like Snort fire opaque alerts. CyberBrain explains attacks in plain English using AI.

---

## SLIDE 2: The Problem

**Title:** Why Traditional IDS Fails

**Bullet Points:**
- Signature-based engines (Snort, Suricata) need known CVE rules
- **Zero-day attacks score 0% detection** until signatures are written
- Polymorphic mutations evade static pattern matching
- Alerts are opaque: *"ET SCAN Potential SSH Scan"* — no context, no mitigation
- SOC analysts waste hours researching what each alert means

**Visual Suggestion:** Side-by-side comparison graphic — red X for zero-day vs question mark for analyst confusion

**Speaker Notes:**
> Emphasize the gap between detection and understanding. Security teams don't just need alerts — they need explanations.

---

## SLIDE 3: Our Solution

**Title:** CyberBrain IDS — The AI-Powered Answer

**Bullet Points:**
- **Detects** anomalies mathematically — no signatures needed
- **Explains** threats in natural language via LLM
- **Maps** attacks to MITRE ATT&CK framework automatically
- **Recommends** mitigations from RAG knowledge base
- **Visualizes** everything in a real-time SOC dashboard

**Key Quote:**
> *"The host is initiating 45 rapid SYN requests on Port 22, indicating an active brute-force attempt. Maps to MITRE T1110."*

**Speaker Notes:**
> This is the value proposition. One sentence replaces 30 minutes of analyst research.

---

## SLIDE 4: System Architecture

**Title:** Four-Layer Decoupled Architecture

**Diagram (describe for slide):**
```
INGESTION → DETECTION → COGNITIVE → PRESENTATION
 Scapy       RF+XGB      RAG+LLM      React SOC
```

| Layer | Technology | Function |
|-------|-----------|----------|
| Ingestion | Scapy | Live packet capture + feature extraction |
| Detection | RF + XGBoost | Hybrid ML anomaly scoring |
| Cognitive | ChromaDB + OpenRouter | RAG context + LLM explanations |
| Presentation | React + WebSocket | Real-time SOC dashboard |

**Speaker Notes:**
> Each layer is decoupled — teams can develop in parallel. This was key to our 5-week delivery plan.

---

## SLIDE 5: Ingestion Layer

**Title:** Layer 1 — Live Packet Ingestion + Replay Mode

**Features:**
- Low-level Scapy socket bindings for raw frame capture
- Extracts: IP length, TTL, TCP flags, window size, sequence delta
- Rolling 5-second feature windows for analysis
- **Dedicated PCAP Replay Mode** for demo, testing, and forensics

**Replay Mode Highlights:**
- 6 speed profiles: forensic (0.25×) → demo (5×) → max
- Pause/resume for forensic step-through
- Upload external PCAP files for incident analysis
- Loop mode for continuous presentations
- Preserves original packet timestamps (forensic option)

**Speaker Notes:**
> Demo tip: use Replay panel with `demo` speed — no admin/Npcap needed. Great for presentations.

---

## SLIDE 6: Detection Layer

**Title:** Layer 2 — Hybrid ML Ensemble

**Formula:**
```
P(Anomaly | X) = (1/N) × Σ Pᵢ(Anomaly | X)
```

**Models:**

| Model | Dataset | Features | Algorithm |
|-------|---------|----------|-----------|
| Random Forest | NSL-KDD | 41 | 150 trees, balanced classes |
| XGBoost | CICIDS2017 | 54 | 200 estimators, flow features |

**Why Ensemble?**
- NSL-KDD captures connection-level attack patterns
- CICIDS2017 captures modern flow-based attack patterns
- Averaging reduces false positives from either model alone

**Speaker Notes:**
> Show the per-model score breakdown in the threat detail panel during demo.

---

## SLIDE 7: Cognitive Layer

**Title:** Layer 3 — RAG + LLM Intelligence

**Pipeline:**
1. Anomaly detected → query ChromaDB vector store
2. Retrieve MITRE ATT&CK + project context (top-5 chunks)
3. Build deterministic markdown prompt
4. Send to OpenRouter (`openrouter/free`)
5. Return structured threat report with mitigations

**Knowledge Base:**
- 6 MITRE ATT&CK techniques (T1110, T1046, T1498, T1071, T1021, T1190)
- Project architecture documentation
- TF-IDF embeddings in ChromaDB

**Speaker Notes:**
> Highlight that mitigations come from RAG context, not hallucinated — they're grounded in indexed security knowledge.

---

## SLIDE 8: Presentation Layer

**Title:** Layer 4 — React SOC Dashboard

**Dashboard Features:**
- ✅ Real-time alert feed (WebSocket)
- ✅ Threat analysis with LLM reports
- ✅ Live metrics charts (packet rate, bandwidth, protocols)
- ✅ Risk score gauge
- ✅ Light/dark theme toggle
- ✅ Voice commands (Web Speech API)
- ✅ PDF report export

**Tech Stack:** React 19, TypeScript, Tailwind CSS, Recharts, FastAPI WebSocket

**Speaker Notes:**
> Live demo slide. Walk through the dashboard panels while capture is running.

---

## SLIDE 9: Live Demo Flow

**Title:** End-to-End Demo Walkthrough

**Recommended: Replay Mode Demo (no admin needed)**

1. **Start** — Open dashboard at localhost:5173
2. **Replay** — PCAP Replay panel → select `sample.pcap` → speed `demo` → Start Replay
3. **Progress** — Watch progress bar in header and replay panel
4. **Detect** — Alert appears in feed (critical, port 22)
5. **Analyze** — Click alert → ensemble scores (RF + XGB) + LLM report
6. **Forensic** — Click Pause → inspect alert → Resume
7. **Export** — Download PDF threat report
8. **Voice** — Say "pause replay" or "explain last alert"

**Alternative: Live Capture** (requires Npcap + admin)

**Speaker Notes:**
> Always demo with Replay mode first — reliable in any environment. Mention live capture as production capability.

---

## SLIDE 10: Voice Commands Demo

**Title:** Hands-Free SOC Operations

**Supported Commands:**

| Voice Command | Action |
|--------------|--------|
| "Start capture" | Begin monitoring |
| "Stop capture" | End monitoring |
| "Explain last alert" | Show latest threat analysis |
| "Show critical alerts" | Filter by severity |
| "Toggle theme" | Switch light/dark mode |

**Technology:** Web Speech API (Chrome/Edge)  
**Use Case:** Analyst multitasking during incident response

**Speaker Notes:**
> Optional live demo — click mic, say "explain last alert". Requires quiet room.

---

## SLIDE 11: Comparison — CyberBrain vs Traditional

**Title:** CyberBrain vs Signature-Based IDS

| Capability | Snort/Suricata | CyberBrain IDS |
|------------|----------------|----------------|
| Zero-Day Detection | ❌ | ✅ Statistical ML |
| Polymorphic Attacks | ❌ | ✅ Feature anomaly |
| Human-Readable Alerts | ❌ | ✅ LLM explanations |
| MITRE ATT&CK Mapping | ❌ Manual | ✅ Automatic |
| Mitigation Guidance | ❌ | ✅ RAG-injected |
| Real-Time Dashboard | ⚠️ External SIEM | ✅ Built-in |
| Voice Control | ❌ | ✅ Web Speech API |
| PDF Reports | ❌ | ✅ One-click export |

**Speaker Notes:**
> This is the "why us" slide. Don't bash traditional tools — position CyberBrain as complementary AI layer.

---

## SLIDE 12: Test Results

**Title:** Validation & Testing

**Automated Test Suites:**

| Test | Components | Result |
|------|-----------|--------|
| Pipeline Test | ML ensemble, RAG, OpenRouter, broker | ✅ PASS |
| API Test | Capture, alerts, LLM, metrics, PDF | ✅ PASS |
| Frontend Build | TypeScript + production bundle | ✅ PASS |

**Sample Detection:**
- Input: SSH SYN flood pattern (port 22, syn_ratio=0.85)
- RF Score: 40% | XGBoost Score: 99%
- **Ensemble: 88% → CRITICAL alert**
- LLM: Mapped to T1110 Brute Force with 5 mitigations

**Speaker Notes:**
> Numbers build credibility. Mention both datasets used for training.

---

## SLIDE 13: Team & Work Breakdown

**Title:** Engineering Allocation

| Member | Role | Key Deliverables |
|--------|------|-----------------|
| **Aatiqa Sadiq** | Backend & ML Lead | Scapy capture, feature pipeline, RF/XGBoost training |
| **Muhammad Shahzad Ali** | Cognitive & RAG Lead | ChromaDB, OpenRouter, prompt engineering, MITRE indexing |
| **Muhammad Saad Hassan** | UI & Orchestration Lead | React dashboard, WebSocket, voice commands, PDF reports |

**Development Timeline:** 5 structured weeks  
Setup → Dev Phase I → Dev Phase II → Integration → Audit & QA

**Speaker Notes:**
> Each member presents their layer if doing a team presentation.

---

## SLIDE 14: Technical Highlights

**Title:** Key Technical Achievements

**Innovation Points:**
1. **Hybrid ensemble** across two benchmark datasets (NSL-KDD + CICIDS2017)
2. **RAG-grounded LLM** — mitigations from indexed knowledge, not hallucinated
3. **Async architecture** — capture never blocked by LLM latency
4. **Graceful degradation** — live → PCAP → simulated fallback chain
5. **Full-stack real-time** — WebSocket from packet to explanation in <60s
6. **Accessibility** — voice commands for hands-free SOC operations

**Lines of Code:** ~4,000+ across backend and frontend  
**API Endpoints:** 9 REST + 1 WebSocket

---

## SLIDE 15: Future Enhancements

**Title:** Roadmap & Future Work

**Planned Improvements:**
- PyShark integration for deeper protocol dissection
- Dedicated CVE corpus in RAG knowledge base
- CICIDS2018 / UNSW-NB15 additional training data
- Multi-interface simultaneous capture
- SIEM integration (Splunk/Elastic export)
- Containerized deployment (Docker Compose)
- Authentication and role-based access control

**Speaker Notes:**
> Shows awareness of production gaps without undermining current achievement.

---

## SLIDE 16: Conclusion

**Title:** CyberBrain IDS — Summary

**What We Built:**
- ✅ 4-layer AI-powered IDS with live packet capture
- ✅ Hybrid ML ensemble (Random Forest + XGBoost)
- ✅ RAG + LLM natural language threat explanations
- ✅ Real-time React SOC dashboard with voice control
- ✅ Automated PDF incident reports

**Impact:**
> *"From opaque alerts to actionable intelligence — in seconds, not hours."*

**Call to Action:**
- GitHub / Demo: [Your repo URL]
- Documentation: `docs/` folder
- Questions?

**Speaker Notes:**
> End with a live alert on screen if possible. Thank the audience.

---

## SLIDE 17: Q&A Backup Slides

### Q: How is this different from ChatGPT for security?

**A:** CyberBrain combines real-time packet capture, trained ML models, and RAG-grounded context. ChatGPT has no live network visibility and may hallucinate mitigations. Our RAG retrieves actual MITRE ATT&CK procedures.

### Q: What about false positives?

**A:** Ensemble averaging reduces single-model false positives. Threshold is configurable (`ANOMALY_THRESHOLD`). Severity tiers help analysts prioritize.

### Q: Can it run without internet?

**A:** ML detection and RAG work offline. LLM explanations require OpenRouter API. Fallback templates generate basic reports offline.

### Q: Is the training data representative?

**A:** NSL-KDD is a classic benchmark; CICIDS2017 adds modern flow features. Live mapping bridges capture stats to both feature spaces. Production would need domain-specific retraining.

### Q: What hardware do you need?

**A:** Standard laptop (8GB RAM). ML inference is lightweight. Training takes ~3 minutes once.

---

## Presentation Tips

| Duration | Recommended Slides |
|----------|-------------------|
| 5 min pitch | 1, 2, 3, 8, 11, 16 |
| 10 min demo | 1, 2, 3, 4, 6, 7, 9, 11, 16 |
| 15 min full | All slides 1–16 |
| 20 min + Q&A | All slides including Q&A backup |

**Demo Checklist Before Presenting:**
- [ ] Backend running (`backend\run.ps1`)
- [ ] Frontend running (`frontend\run.ps1`)
- [ ] Browser open to localhost:5173
- [ ] Microphone works for voice demo
- [ ] OpenRouter API key configured
- [ ] Run capture once before presentation to verify alerts

---

*Presentation data for CyberBrain IDS v1.0 — Ready for PowerPoint/Google Slides import*
