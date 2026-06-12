"""PCAP replay engine for demo, testing, and forensic analysis."""

import threading
import time
from pathlib import Path
from typing import Any, Callable

from app.broker.store import broker
from app.config import settings
from app.ingestion.features import FeatureAggregator


class ReplayEngine:
    """Replays PCAP files through the detection pipeline with speed and pause control."""

    SPEEDS = {
        "forensic": 0.25,
        "slow": 0.5,
        "normal": 1.0,
        "fast": 2.0,
        "demo": 5.0,
        "max": 0.0,
    }

    def __init__(self):
        self._running = False
        self._paused = False
        self._pause_event = threading.Event()
        self._pause_event.set()
        self._thread: threading.Thread | None = None
        self._on_packet: Callable | None = None
        self._pcap_path: str = ""
        self._speed_key = "normal"
        self._speed_multiplier = 1.0
        self._loop = False
        self._preserve_timestamps = True
        self._packets_total = 0
        self._packets_processed = 0
        self._replay_pass = 0
        self._started_at: float | None = None

    @property
    def status(self) -> dict[str, Any]:
        progress = (
            self._packets_processed / self._packets_total
            if self._packets_total > 0
            else 0.0
        )
        return {
            "running": self._running,
            "paused": self._paused,
            "mode": "replay",
            "pcap_file": Path(self._pcap_path).name if self._pcap_path else "",
            "pcap_path": self._pcap_path,
            "speed": self._speed_key,
            "speed_multiplier": self._speed_multiplier,
            "loop": self._loop,
            "preserve_timestamps": self._preserve_timestamps,
            "packets_total": self._packets_total,
            "packets_processed": self._packets_processed,
            "progress_pct": round(progress * 100, 1),
            "replay_pass": self._replay_pass,
            "elapsed_seconds": round(time.time() - self._started_at, 1) if self._started_at else 0,
        }

    def set_packet_handler(self, handler: Callable):
        self._on_packet = handler

    def start(
        self,
        pcap_path: str,
        speed: str = "normal",
        loop: bool = False,
        preserve_timestamps: bool = True,
    ) -> dict[str, Any]:
        if self._running:
            return {"status": "already_running", **self.status}

        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError(f"PCAP not found: {pcap_path}")

        self._pcap_path = str(path.resolve())
        self._speed_key = speed if speed in self.SPEEDS else "normal"
        self._speed_multiplier = self.SPEEDS[self._speed_key]
        self._loop = loop
        self._preserve_timestamps = preserve_timestamps
        self._packets_processed = 0
        self._replay_pass = 0
        self._paused = False
        self._pause_event.set()
        self._running = True
        self._started_at = time.time()

        self._thread = threading.Thread(target=self._replay_loop, daemon=True)
        self._thread.start()
        broker.log_capture_event(
            "replay_start",
            f"Replay started: {path.name} speed={self._speed_key} loop={loop}",
        )
        return {"status": "started", **self.status}

    def stop(self) -> dict[str, Any]:
        self._running = False
        self._paused = False
        self._pause_event.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        broker.log_capture_event("replay_stop", f"Replay stopped: {Path(self._pcap_path).name}")
        return {"status": "stopped", **self.status}

    def pause(self) -> dict[str, Any]:
        if not self._running:
            return {"status": "not_running", **self.status}
        self._paused = True
        self._pause_event.clear()
        broker.log_capture_event("replay_pause", "Replay paused")
        return {"status": "paused", **self.status}

    def resume(self) -> dict[str, Any]:
        if not self._running:
            return {"status": "not_running", **self.status}
        self._paused = False
        self._pause_event.set()
        broker.log_capture_event("replay_resume", "Replay resumed")
        return {"status": "resumed", **self.status}

    def _replay_loop(self):
        from scapy.all import rdpcap

        try:
            packets = rdpcap(self._pcap_path)
            self._packets_total = len(packets)
        except Exception as e:
            broker.log_capture_event("error", f"Failed to read PCAP: {e}")
            self._running = False
            return

        while self._running:
            self._replay_pass += 1
            prev_ts: float | None = None

            for i, pkt in enumerate(packets):
                if not self._running:
                    break

                self._pause_event.wait()
                if not self._running:
                    break

                record = FeatureAggregator.parse_scapy_packet(
                    pkt, use_packet_time=self._preserve_timestamps
                )
                if record and self._on_packet:
                    self._on_packet(record)
                self._packets_processed = i + 1

                delay = self._compute_delay(pkt, prev_ts)
                prev_ts = float(pkt.time) if hasattr(pkt, "time") else None
                if delay > 0:
                    time.sleep(delay)

            if not self._loop or not self._running:
                break
            self._packets_processed = 0
            broker.log_capture_event("replay_loop", f"Replay loop pass {self._replay_pass + 1}")

        self._running = False
        broker.log_capture_event(
            "replay_complete",
            f"Replay finished: {self._packets_total} packets, {self._replay_pass} pass(es)",
        )

    def _compute_delay(self, pkt, prev_ts: float | None) -> float:
        if self._speed_multiplier == 0.0:
            return 0.0

        if self._preserve_timestamps and prev_ts is not None and hasattr(pkt, "time"):
            gap = max(float(pkt.time) - prev_ts, 0.0)
            return gap / self._speed_multiplier

        return 0.02 / self._speed_multiplier


replay_engine = ReplayEngine()


def list_replay_pcaps() -> list[dict[str, Any]]:
    replay_dir = Path(settings.replay_path)
    replay_dir.mkdir(parents=True, exist_ok=True)

    sample = Path(settings.model_path).parent / "sample.pcap"
    if not sample.exists():
        _ensure_sample_pcap(sample)

    pcaps = []
    seen = set()
    for directory in (replay_dir, sample.parent):
        for p in sorted(directory.glob("*.pcap")):
            if p.name in seen:
                continue
            seen.add(p.name)
            pcaps.append({
                "filename": p.name,
                "path": str(p.resolve()),
                "size_bytes": p.stat().st_size,
                "source": "uploads" if directory == replay_dir else "builtin",
            })
    return pcaps


def _ensure_sample_pcap(path: Path):
    import time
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


def save_uploaded_pcap(filename: str, content: bytes) -> dict[str, Any]:
    replay_dir = Path(settings.replay_path)
    replay_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(filename).name
    if not safe_name.lower().endswith(".pcap"):
        safe_name += ".pcap"
    dest = replay_dir / safe_name
    dest.write_bytes(content)
    return {
        "filename": safe_name,
        "path": str(dest.resolve()),
        "size_bytes": len(content),
    }
