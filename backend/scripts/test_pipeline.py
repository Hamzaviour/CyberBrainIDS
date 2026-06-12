"""End-to-end pipeline smoke test. Run: python scripts/test_pipeline.py"""

import asyncio
import sys
import time
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.broker.store import BrokerStore
from app.cognitive.openrouter import openrouter_client
from app.cognitive.prompts import build_threat_prompt
from app.cognitive.rag import rag_store
from app.detection.model import AnomalyDetector


def test_models():
    print("=== Test 1: Hybrid ML Ensemble ===")
    det = AnomalyDetector()
    assert det.load(), "Failed to load models"
    info = det.model_info
    assert info["random_forest"], "RF not loaded"
    assert info["xgboost"], "XGBoost not loaded"
    print(f"  RF features: {info['nsl_features']}, XGB features: {info['cicids_features']}")

    window = {
        "duration": 5.0,
        "packet_count": 120,
        "packet_rate": 24.0,
        "bandwidth_bps": 12000,
        "syn_ratio": 0.85,
        "syn_count": 102,
        "port_diversity": 3,
        "unique_dst_ips": 2,
        "dominant_protocol": "tcp",
        "dominant_service": "ssh",
        "dominant_flag": "S",
        "src_bytes": 8000,
        "dst_bytes": 4000,
        "dst_port": 22,
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.5",
        "avg_ttl": 64,
        "avg_ip_len": 60,
        "tcp_count": 120,
        "udp_count": 0,
        "icmp_count": 0,
    }
    score, is_anomaly, severity, scores = det.predict(window)
    print(f"  Ensemble score: {score:.3f} | Anomaly: {is_anomaly} | Severity: {severity}")
    print(f"  Model scores: {scores}")
    assert is_anomaly, "Expected anomaly for SSH SYN flood pattern"
    print("  PASS\n")


def test_rag():
    print("=== Test 2: RAG Retrieval ===")
    ready = rag_store.initialize()
    assert ready, "RAG index not ready"
    alert = {
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.5",
        "dst_port": 22,
        "severity": "critical",
        "features": {"syn_ratio": 0.9, "packet_rate": 45},
    }
    context = rag_store.query(alert)
    assert len(context) > 50, "RAG returned empty context"
    assert "MITRE" in context or "T1110" in context or "Brute" in context
    print(f"  Retrieved {len(context)} chars of context")
    print("  PASS\n")


async def test_openrouter():
    print("=== Test 3: OpenRouter LLM ===")
    alert = {
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.5",
        "dst_port": 22,
        "score": 0.88,
        "severity": "critical",
        "features": {"syn_ratio": 0.9, "packet_rate": 45, "port_diversity": 1, "dominant_protocol": "tcp"},
    }
    context = rag_store.query(alert)
    prompt = build_threat_prompt(alert, context)
    report = await openrouter_client.complete(prompt)
    assert "Threat Summary" in report or "MITRE" in report or "Brute" in report
    print(f"  Report length: {len(report)} chars")
    print("  PASS\n")


def test_broker():
    print("=== Test 4: Broker Store ===")
    store = BrokerStore(str(BACKEND_DIR / "data" / "test_pipeline.db"))
    alert = store.create_alert({
        "src_ip": "1.2.3.4",
        "dst_ip": "5.6.7.8",
        "dst_port": 22,
        "features": {"syn_ratio": 0.9},
        "score": 0.9,
        "severity": "critical",
    })
    fetched = store.get_alert(alert["id"])
    assert fetched is not None
    store.save_llm_report(alert["id"], "### Threat Summary\nTest report", "test context")
    with_report = store.get_alert(alert["id"])
    assert with_report["llm_report"]["content"]
    Path(BACKEND_DIR / "data" / "test_pipeline.db").unlink(missing_ok=True)
    print("  PASS\n")


def main():
    test_models()
    test_rag()
    asyncio.run(test_openrouter())
    test_broker()
    print("All pipeline tests PASSED")


if __name__ == "__main__":
    main()
