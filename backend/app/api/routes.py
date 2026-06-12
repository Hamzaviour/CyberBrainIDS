import io
from datetime import datetime, timezone

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from app.broker.store import broker
from app.cognitive.openrouter import openrouter_client
from app.cognitive.prompts import build_followup_prompt
from app.cognitive.rag import rag_store
from app.detection.model import detector
from app.ingestion.capture import capture_manager
from app.ingestion.replay import list_replay_pcaps, replay_engine, save_uploaded_pcap

router = APIRouter(prefix="/api")


class CaptureStartRequest(BaseModel):
    interface: str | None = None


class ReplayStartRequest(BaseModel):
    pcap_path: str | None = None
    filename: str | None = None
    speed: str = "normal"
    loop: bool = False
    preserve_timestamps: bool = True


class ThreatQuestionRequest(BaseModel):
    question: str
    history: list[dict] = []


class ThreatQuestionResponse(BaseModel):
    answer: str
    rag_sources: int


@router.get("/health")
def health():
    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model_loaded": detector.is_loaded,
        "models": detector.model_info if detector.is_loaded else {},
        "capture": capture_manager.status,
    }


@router.get("/interfaces")
def list_interfaces():
    return {"interfaces": capture_manager.list_interfaces()}


@router.post("/capture/start")
def start_capture(req: CaptureStartRequest | None = None):
    iface = req.interface if req else None
    return capture_manager.start(interface=iface)


@router.post("/capture/stop")
def stop_capture():
    return capture_manager.stop()


@router.get("/replay/pcaps")
def get_replay_pcaps():
    return {"pcaps": list_replay_pcaps(), "speeds": list(replay_engine.SPEEDS.keys())}


@router.post("/replay/upload")
async def upload_replay_pcap(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided")
    content = await file.read()
    if len(content) < 24:
        raise HTTPException(status_code=400, detail="File too small to be a valid PCAP")
    saved = save_uploaded_pcap(file.filename, content)
    return {"status": "uploaded", **saved}


@router.post("/replay/start")
def start_replay(req: ReplayStartRequest):
    pcaps = {p["filename"]: p["path"] for p in list_replay_pcaps()}
    path = req.pcap_path
    if req.filename and req.filename in pcaps:
        path = pcaps[req.filename]
    if not path:
        path = pcaps.get("sample.pcap") or next(iter(pcaps.values()), None)
    if not path:
        raise HTTPException(status_code=404, detail="No PCAP file available")
    try:
        return capture_manager.start_replay(
            path,
            speed=req.speed,
            loop=req.loop,
            preserve_timestamps=req.preserve_timestamps,
        )
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/replay/pause")
def pause_replay():
    return capture_manager.pause_replay()


@router.post("/replay/resume")
def resume_replay():
    return capture_manager.resume_replay()


@router.get("/replay/status")
def replay_status():
    return replay_engine.status


@router.get("/alerts")
def get_alerts(limit: int = 50, offset: int = 0):
    return {"alerts": broker.get_alerts(limit=limit, offset=offset)}


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: str):
    alert = broker.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.post("/alerts/{alert_id}/ask", response_model=ThreatQuestionResponse)
async def ask_about_alert(alert_id: str, req: ThreatQuestionRequest):
    alert = broker.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    question = req.question.strip()
    if not question:
        raise HTTPException(status_code=400, detail="Question cannot be empty")
    if len(question) > 2000:
        raise HTTPException(status_code=400, detail="Question too long (max 2000 chars)")

    rag_context = rag_store.query_question(question, alert)
    prior_report = (alert.get("llm_report") or {}).get("content")
    prompt = build_followup_prompt(
        alert, rag_context, question, prior_report, req.history
    )
    answer = await openrouter_client.complete(prompt)
    if not (answer and str(answer).strip()):
        answer = (
            "I could not generate an answer right now. "
            "Please try again or rephrase your question."
        )

    rag_sources = rag_context.count("---") + 1 if rag_context else 0
    return ThreatQuestionResponse(answer=answer, rag_sources=rag_sources)


@router.get("/metrics")
def get_metrics(limit: int = 60):
    return {"metrics": broker.get_metrics(limit=limit)}


@router.get("/alerts/{alert_id}/report.pdf")
def get_alert_report_pdf(alert_id: str):
    alert = broker.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("CyberBrain IDS — Threat Report", styles["Title"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph(f"<b>Alert ID:</b> {alert['id']}", styles["Normal"]))
    story.append(Paragraph(f"<b>Timestamp:</b> {alert['timestamp']}", styles["Normal"]))
    story.append(Paragraph(f"<b>Severity:</b> {alert['severity']}", styles["Normal"]))
    story.append(Paragraph(f"<b>Score:</b> {alert['score']:.2f}", styles["Normal"]))
    story.append(Paragraph(
        f"<b>Source:</b> {alert['src_ip']} → <b>Dest:</b> {alert['dst_ip']}:{alert['dst_port']}",
        styles["Normal"],
    ))
    story.append(Spacer(1, 12))

    report = alert.get("llm_report", {}).get("content", "No LLM report available yet.")
    for line in report.split("\n"):
        safe = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        if safe.startswith("###"):
            story.append(Paragraph(f"<b>{safe.lstrip('# ')}</b>", styles["Heading3"]))
        elif safe.startswith("##"):
            story.append(Paragraph(f"<b>{safe.lstrip('# ')}</b>", styles["Heading2"]))
        elif safe.strip():
            story.append(Paragraph(safe, styles["Normal"]))
        story.append(Spacer(1, 6))

    doc.build(story)
    buffer.seek(0)
    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="alert_{alert_id}.pdf"'},
    )
