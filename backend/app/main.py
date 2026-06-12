import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.api.ws import ws_manager
from app.broker.store import broker
from app.cognitive.rag import rag_store
from app.cognitive.worker import llm_worker
from app.config import settings
from app.detection.model import detector
from app.ingestion.capture import capture_manager
from app.ingestion.replay import replay_engine


def _on_alert(alert: dict):
    ws_manager.broadcast_sync({"type": "alert", "data": alert})
    llm_worker.enqueue(alert)


def _on_metrics(metrics: dict):
    ws_manager.broadcast_sync({"type": "metrics", "data": metrics})


def _on_report(report: dict):
    ws_manager.broadcast_sync({"type": "llm_report", "data": report})


@asynccontextmanager
async def lifespan(app: FastAPI):
    loop = asyncio.get_event_loop()
    ws_manager.set_loop(loop)

    model_ok = detector.load()
    rag_ok = rag_store.initialize()
    llm_worker.set_callback(_on_report)
    llm_worker.start()
    capture_manager.set_callbacks(on_alert=_on_alert, on_metrics=_on_metrics)

    broker.log_capture_event(
        "startup",
        f"CyberBrain IDS started. Model={model_ok}, RAG={rag_ok}",
    )
    yield
    capture_manager.stop()
    replay_engine.stop()
    llm_worker.stop()


app = FastAPI(title="CyberBrain IDS", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "status",
                "data": {
                    "capture": capture_manager.status,
                    "model_loaded": detector.is_loaded,
                    "rag_ready": rag_store.is_ready,
                },
            }
        )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
