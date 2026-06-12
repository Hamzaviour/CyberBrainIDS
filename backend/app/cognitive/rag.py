from pathlib import Path
from typing import Any

import chromadb

from app.cognitive.embeddings import TfidfEmbeddingFunction
from app.config import settings


class RAGStore:
    COLLECTION_NAME = "cyberbrain_knowledge"

    def __init__(self):
        self._client: chromadb.ClientAPI | None = None
        self._collection = None
        self._ready = False

    def initialize(self) -> bool:
        chroma_path = Path(settings.chroma_path)
        chroma_path.mkdir(parents=True, exist_ok=True)
        try:
            self._client = chromadb.PersistentClient(path=str(chroma_path))
            embed_fn = TfidfEmbeddingFunction()
            self._collection = self._client.get_or_create_collection(
                name=self.COLLECTION_NAME,
                embedding_function=embed_fn,
            )
            self._ready = self._collection.count() > 0
            return self._ready
        except Exception:
            self._ready = False
            return False

    @property
    def is_ready(self) -> bool:
        return self._ready

    def _retrieve(self, query_text: str, top_k: int | None = None) -> str:
        if not self._ready or not self._collection:
            return self._static_context()

        k = top_k or settings.rag_top_k
        try:
            results = self._collection.query(query_texts=[query_text], n_results=k)
            docs = results.get("documents", [[]])[0]
            metas = results.get("metadatas", [[]])[0]
            chunks = []
            for doc, meta in zip(docs, metas):
                source = meta.get("source", "unknown") if meta else "unknown"
                chunks.append(f"[{source}]\n{doc}")
            return "\n\n---\n\n".join(chunks) if chunks else self._static_context()
        except Exception:
            return self._static_context()

    def query(self, alert: dict[str, Any], top_k: int | None = None) -> str:
        features = alert.get("features", {})
        query_text = (
            f"Network anomaly from {alert.get('src_ip')} to {alert.get('dst_ip')} "
            f"port {alert.get('dst_port')} syn_ratio {features.get('syn_ratio', 0)} "
            f"packet_rate {features.get('packet_rate', 0)} "
            f"severity {alert.get('severity')}"
        )
        return self._retrieve(query_text, top_k)

    def query_question(
        self, question: str, alert: dict[str, Any], top_k: int | None = None
    ) -> str:
        features = alert.get("features", {})
        query_text = (
            f"{question} "
            f"network threat {alert.get('src_ip')} {alert.get('dst_ip')} "
            f"port {alert.get('dst_port')} {alert.get('severity')} "
            f"syn_ratio {features.get('syn_ratio', 0)} "
            f"MITRE attack mitigation"
        )
        return self._retrieve(query_text, top_k)

    @staticmethod
    def _static_context() -> str:
        return """[MITRE T1110] Brute Force: Adversaries may use brute force techniques to gain access to accounts.
Mitigation: Account lockout policies, multi-factor authentication, rate limiting on authentication endpoints.

[MITRE T1046] Network Service Discovery: Adversaries may attempt to get a listing of services on remote hosts.
Mitigation: Network segmentation, IDS monitoring, block scanning patterns at firewall.

[MITRE T1498] Network Denial of Service: Adversaries may perform DoS attacks to exhaust resources.
Mitigation: Rate limiting, DDoS protection services, traffic filtering."""


rag_store = RAGStore()
