import asyncio
import queue
import threading
from typing import Any

from app.broker.store import broker
from app.cognitive.openrouter import openrouter_client
from app.cognitive.prompts import build_threat_prompt
from app.cognitive.rag import rag_store


class LLMWorker:
    def __init__(self):
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._running = False
        self._on_report: Any = None

    def set_callback(self, on_report):
        self._on_report = on_report

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)

    def enqueue(self, alert: dict[str, Any]):
        self._queue.put(alert)

    def _worker_loop(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        while self._running:
            try:
                alert = self._queue.get(timeout=1)
            except queue.Empty:
                continue
            try:
                rag_context = rag_store.query(alert)
                prompt = build_threat_prompt(alert, rag_context)
                report = loop.run_until_complete(openrouter_client.complete(prompt))
                if not (report and str(report).strip()):
                    report = (
                        "### Analysis Unavailable\n"
                        "OpenRouter returned an empty response. "
                        "The alert was still recorded with full feature data."
                    )
                broker.save_llm_report(alert["id"], report, rag_context)
                if self._on_report:
                    self._on_report({"alert_id": alert["id"], "content": report})
            except Exception as e:
                fallback = (
                    f"### Analysis Error\n"
                    f"Failed to generate report automatically.\n\n"
                    f"**Error:** {e}\n\n"
                    f"**Alert:** {alert.get('src_ip')} → "
                    f"{alert.get('dst_ip')}:{alert.get('dst_port')} "
                    f"(score {alert.get('score', 0):.2f})"
                )
                broker.save_llm_report(alert["id"], fallback, "")
                if self._on_report:
                    self._on_report({"alert_id": alert["id"], "content": fallback})
            finally:
                self._queue.task_done()


llm_worker = LLMWorker()
