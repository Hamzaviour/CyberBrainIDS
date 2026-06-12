import threading
import time
from pathlib import Path
from typing import Any, Callable

from app.broker.store import broker
from app.config import settings
from app.detection.model import detector
from app.ingestion.features import FeatureAggregator
from app.ingestion.replay import replay_engine


class CaptureManager:
    def __init__(self):
        self._running = False
        self._thread: threading.Thread | None = None
        self._interface = settings.capture_interface
        self._aggregator = FeatureAggregator(window_seconds=settings.window_seconds)
        self._on_alert: Callable[[dict], None] | None = None
        self._on_metrics: Callable[[dict], None] | None = None
        self._packets_captured = 0
        self._mode = "idle"
        self._last_alert_key = ""
        self._last_alert_time = 0.0
        self._last_alert_score = 0.0

    @property
    def status(self) -> dict[str, Any]:
        if replay_engine.status["running"]:
            rep = replay_engine.status
            return {
                "running": True,
                "mode": "replay",
                "interface": "pcap",
                "packets_captured": rep["packets_processed"],
                "model_loaded": detector.is_loaded,
                "replay": rep,
            }
        return {
            "running": self._running,
            "mode": self._mode,
            "interface": self._interface or "auto",
            "packets_captured": self._packets_captured,
            "model_loaded": detector.is_loaded,
            "replay": None,
        }

    def set_callbacks(
        self,
        on_alert: Callable[[dict], None] | None = None,
        on_metrics: Callable[[dict], None] | None = None,
    ):
        self._on_alert = on_alert
        self._on_metrics = on_metrics
        replay_engine.set_packet_handler(self._on_replay_packet)

    def _on_replay_packet(self, record):
        self._packets_captured += 1
        self._process_record(record)

    def list_interfaces(self) -> list[dict[str, str]]:
        try:
            from scapy.all import get_if_list, get_if_addr

            interfaces = []
            for iface in get_if_list():
                addr = get_if_addr(iface)
                interfaces.append({"name": iface, "address": addr or "N/A"})
            return interfaces
        except Exception as e:
            broker.log_capture_event("error", f"Interface list failed: {e}")
            return []

    def start(self, interface: str | None = None) -> dict[str, Any]:
        if replay_engine.status["running"]:
            replay_engine.stop()
        if self._running:
            return {"status": "already_running", **self.status}
        if interface:
            self._interface = interface
        self._running = True
        self._packets_captured = 0
        self._aggregator = FeatureAggregator(window_seconds=settings.window_seconds)
        self._thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._thread.start()
        broker.log_capture_event("start", f"Capture started on {self._interface or 'default'}")
        return {"status": "started", **self.status}

    def start_replay(
        self,
        pcap_path: str,
        speed: str = "normal",
        loop: bool = False,
        preserve_timestamps: bool = True,
    ) -> dict[str, Any]:
        if self._running:
            self.stop()
        self._mode = "replay"
        self._packets_captured = 0
        self._aggregator = FeatureAggregator(window_seconds=settings.window_seconds)
        replay_engine.start(pcap_path, speed, loop, preserve_timestamps)
        return {"status": "replay_started", **self.status}

    def pause_replay(self) -> dict[str, Any]:
        return replay_engine.pause()

    def resume_replay(self) -> dict[str, Any]:
        return replay_engine.resume()

    def stop(self) -> dict[str, Any]:
        if replay_engine.status["running"]:
            replay_engine.stop()
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)
            self._thread = None
        self._mode = "idle"
        broker.log_capture_event("stop", "Capture/replay stopped")
        return {"status": "stopped", **self.status}

    def _capture_loop(self):
        try:
            self._live_capture()
        except Exception as e:
            broker.log_capture_event("error", f"Live capture failed: {e}. Trying PCAP fallback.")
            try:
                self._pcap_fallback()
            except Exception as e2:
                broker.log_capture_event("error", f"PCAP fallback failed: {e2}")
            if self._running:
                broker.log_capture_event("info", "Switching to simulated traffic generator.")
                self._simulate_traffic()

    def _live_capture(self):
        from scapy.all import conf, sniff

        if not conf.use_pcap:
            raise RuntimeError("Npcap/WinPcap not available")

        self._mode = "live"
        iface = self._interface or None

        def _handler(pkt):
            if not self._running:
                return
            record = FeatureAggregator.parse_scapy_packet(pkt)
            if record:
                self._packets_captured += 1
                self._process_record(record)

        sniff(
            iface=iface,
            prn=_handler,
            store=False,
            timeout=5,
            stop_filter=lambda _: not self._running,
        )
        if self._running:
            raise RuntimeError("Live capture ended unexpectedly")

    def _pcap_fallback(self):
        from scapy.all import rdpcap

        pcap_path = Path(settings.model_path).parent / "sample.pcap"
        if not pcap_path.exists():
            self._generate_sample_pcap(pcap_path)

        self._mode = "pcap_replay"
        packets = rdpcap(str(pcap_path))
        for pkt in packets:
            if not self._running:
                return
            record = FeatureAggregator.parse_scapy_packet(pkt)
            if record:
                self._packets_captured += 1
                self._process_record(record)
            time.sleep(0.02)

    def _simulate_traffic(self):
        import random

        from app.ingestion.features import PacketRecord

        self._mode = "simulated"
        broker.log_capture_event("info", "Running simulated traffic generator")
        while self._running:
            is_anomalous = random.random() < 0.15
            record = PacketRecord(
                timestamp=time.time(),
                src_ip=f"192.168.1.{random.randint(2, 254)}",
                dst_ip=f"10.0.0.{random.randint(1, 50)}",
                src_port=random.randint(1024, 65535),
                dst_port=22 if is_anomalous else random.choice([80, 443, 53]),
                protocol="tcp",
                ip_len=random.randint(40, 1500),
                ttl=random.randint(32, 128),
                tcp_flags="S" if is_anomalous else "SA",
                window_size=random.randint(1024, 65535),
                seq_delta=random.randint(0, 65535),
                byte_count=random.randint(40, 1500),
            )
            self._packets_captured += 1
            self._process_record(record)
            time.sleep(0.1)

    def _generate_sample_pcap(self, path: Path):
        from scapy.all import IP, TCP, Ether, wrpcap

        packets = []
        base_time = time.time()
        for i in range(80):
            pkt = (
                Ether()
                / IP(src=f"192.168.1.{i % 10 + 1}", dst="10.0.0.5")
                / TCP(
                    sport=40000 + i,
                    dport=22 if i % 6 == 0 else 80,
                    flags="S" if i % 6 == 0 else "SA",
                )
            )
            pkt.time = base_time + i * 0.05
            packets.append(pkt)
        path.parent.mkdir(parents=True, exist_ok=True)
        wrpcap(str(path), packets)

    def _process_record(self, record):
        window = self._aggregator.process_packet(record)
        if not window:
            return

        window["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if self._mode == "replay" or replay_engine.status["running"]:
            window["capture_mode"] = "replay"
            window["pcap_file"] = replay_engine.status.get("pcap_file", "")

        risk_score = 0.0
        is_anomaly = False
        severity = "low"
        model_scores = {}

        if detector.is_loaded:
            risk_score, is_anomaly, severity, model_scores = detector.predict(window)
            window["model_scores"] = model_scores
        else:
            risk_score = window.get("syn_ratio", 0)
            is_anomaly = risk_score > settings.anomaly_threshold
            severity = "high" if is_anomaly else "low"

        metrics = {**window, "risk_score": risk_score}
        saved = broker.save_metrics(metrics)
        if self._on_metrics:
            self._on_metrics(saved)

        if is_anomaly:
            alert_key = f"{window.get('src_ip')}:{window.get('dst_ip')}:{window.get('dst_port')}"
            now = time.time()
            # Suppress duplicate alerts for same flow within 30s unless score jumps
            if (
                alert_key == self._last_alert_key
                and (now - self._last_alert_time) < 30
                and risk_score < self._last_alert_score + 0.08
            ):
                return
            self._last_alert_key = alert_key
            self._last_alert_time = now
            self._last_alert_score = risk_score

            alert = broker.create_alert({
                "src_ip": window.get("src_ip", ""),
                "dst_ip": window.get("dst_ip", ""),
                "dst_port": window.get("dst_port", 0),
                "features": window,
                "score": risk_score,
                "severity": severity,
                "is_anomaly": True,
            })
            if self._on_alert:
                self._on_alert(alert)


capture_manager = CaptureManager()
