"""API integration tests. Requires server on localhost:8000."""

import json
import sys
import time
import urllib.request

BASE = "http://127.0.0.1:8000"


def req(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(
        f"{BASE}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(r, timeout=30) as resp:
        return json.loads(resp.read().decode())


def test_health():
    print("=== API Test: Health ===")
    h = req("GET", "/api/health")
    assert h["status"] == "ok"
    assert h["model_loaded"] is True
    assert h["models"]["xgboost"] is True
    assert h["models"]["random_forest"] is True
    print(f"  Models: RF+XGB | Datasets: {h['models']['datasets']}")
    print("  PASS")


def test_capture_and_alerts():
    print("=== API Test: Capture + Alerts ===")
    try:
        req("POST", "/api/capture/stop")
    except Exception:
        pass
    time.sleep(1)
    start = req("POST", "/api/capture/start", {})
    assert start["running"] is True
    print(f"  Capture started (mode will be live/pcap/simulated)")

    alerts = []
    for _ in range(30):
        time.sleep(2)
        data = req("GET", "/api/alerts?limit=5")
        alerts = data["alerts"]
        health = req("GET", "/api/health")
        pkts = health["capture"]["packets_captured"]
        mode = health["capture"]["mode"]
        print(f"  ... {pkts} packets, mode={mode}, alerts={len(alerts)}")
        if alerts:
            break

    assert len(alerts) > 0, "No alerts generated within 60s"
    alert = alerts[0]
    print(f"  Alert: {alert['severity']} score={alert['score']:.2f} {alert['src_ip']}->{alert['dst_ip']}:{alert['dst_port']}")

    # Wait for LLM report
    for _ in range(15):
        full = req("GET", f"/api/alerts/{alert['id']}")
        if full.get("llm_report"):
            print(f"  LLM report received ({len(full['llm_report']['content'])} chars)")
            break
        time.sleep(3)
    else:
        print("  WARN: LLM report not ready yet (may still be processing)")

    req("POST", "/api/capture/stop")
    print("  PASS")


def test_replay_mode():
    print("=== API Test: PCAP Replay Mode ===")
    try:
        req("POST", "/api/capture/stop")
    except Exception:
        pass
    time.sleep(1)

    pcaps = req("GET", "/api/replay/pcaps")
    assert len(pcaps["pcaps"]) > 0, "No PCAP files available"
    print(f"  Available PCAPs: {[p['filename'] for p in pcaps['pcaps']]}")

    start = req("POST", "/api/replay/start", {
        "filename": "sample.pcap",
        "speed": "max",
        "loop": False,
        "preserve_timestamps": True,
    })
    assert start.get("status") == "replay_started"
    rep = start.get("replay") or {}
    print(f"  Replay started: {rep.get('pcap_file', 'sample.pcap')} speed={rep.get('speed')}")

    alerts = []
    for _ in range(15):
        time.sleep(1)
        status = req("GET", "/api/replay/status")
        data = req("GET", "/api/alerts?limit=3")
        alerts = data["alerts"]
        print(f"  ... progress={status.get('progress_pct', 0)}% alerts={len(alerts)}")
        if status.get("progress_pct", 0) >= 99 or not status.get("running"):
            break

    if req("GET", "/api/replay/status").get("running"):
        pause = req("POST", "/api/replay/pause")
        assert pause.get("status") == "paused"
        resume = req("POST", "/api/replay/resume")
        assert resume.get("status") == "resumed"
        print("  Pause/resume OK")
    else:
        print("  Replay completed before pause test (OK for max speed)")

    req("POST", "/api/capture/stop")
    print("  PASS")


def test_metrics_and_pdf():
    print("=== API Test: Metrics + PDF ===")
    metrics = req("GET", "/api/metrics?limit=10")
    assert "metrics" in metrics
    print(f"  Metrics points: {len(metrics['metrics'])}")

    alerts = req("GET", "/api/alerts?limit=1")["alerts"]
    if alerts:
        aid = alerts[0]["id"]
        pdf_req = urllib.request.Request(f"{BASE}/api/alerts/{aid}/report.pdf")
        with urllib.request.urlopen(pdf_req, timeout=15) as resp:
            content = resp.read()
            assert len(content) > 500
            print(f"  PDF size: {len(content)} bytes")
    print("  PASS")


def main():
    time.sleep(3)
    test_health()
    test_capture_and_alerts()
    test_replay_mode()
    test_metrics_and_pdf()
    print("\nAll API tests PASSED")


if __name__ == "__main__":
    main()
