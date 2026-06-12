import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    ip_len: int
    ttl: int
    tcp_flags: str
    window_size: int
    seq_delta: int
    byte_count: int


@dataclass
class FeatureWindow:
    window_start: float
    window_end: float
    packets: list[PacketRecord] = field(default_factory=list)

    def add(self, pkt: PacketRecord) -> None:
        self.packets.append(pkt)

    def is_ready(self, window_seconds: float) -> bool:
        return (time.time() - self.window_start) >= window_seconds

    def to_dict(self) -> dict[str, Any]:
        if not self.packets:
            return {}

        syn_count = sum(1 for p in self.packets if "S" in p.tcp_flags and "A" not in p.tcp_flags)
        total = len(self.packets)
        duration = max(self.window_end - self.window_start, 0.001)

        proto_counts = Counter(p.protocol for p in self.packets)
        port_counts = Counter(p.dst_port for p in self.packets)
        dst_ips = {p.dst_ip for p in self.packets}

        dominant_proto = proto_counts.most_common(1)[0][0] if proto_counts else "tcp"
        dominant_port = port_counts.most_common(1)[0][0] if port_counts else 0
        dominant_flag = Counter(p.tcp_flags for p in self.packets).most_common(1)[0][0]

        service_map = {22: "ssh", 80: "http", 443: "https", 53: "domain", 21: "ftp"}
        dominant_service = service_map.get(dominant_port, "other")

        src_bytes = sum(p.byte_count for p in self.packets)
        dst_bytes = src_bytes

        return {
            "duration": duration,
            "packet_count": total,
            "packet_rate": total / duration,
            "bandwidth_bps": (src_bytes * 8) / duration,
            "syn_ratio": syn_count / total if total else 0,
            "syn_count": syn_count,
            "port_diversity": len(port_counts),
            "unique_dst_ips": len(dst_ips),
            "dominant_protocol": dominant_proto,
            "dominant_service": dominant_service,
            "dominant_flag": dominant_flag or "SF",
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes,
            "tcp_count": proto_counts.get("tcp", 0),
            "udp_count": proto_counts.get("udp", 0),
            "icmp_count": proto_counts.get("icmp", 0),
            "other_count": sum(
                v for k, v in proto_counts.items() if k not in ("tcp", "udp", "icmp")
            ),
            "src_ip": self.packets[-1].src_ip if self.packets else "",
            "dst_ip": self.packets[-1].dst_ip if self.packets else "",
            "dst_port": self.packets[-1].dst_port if self.packets else 0,
            "avg_ttl": sum(p.ttl for p in self.packets) / total,
            "avg_ip_len": sum(p.ip_len for p in self.packets) / total,
        }


class FeatureAggregator:
    def __init__(self, window_seconds: float = 5.0):
        self.window_seconds = window_seconds
        self._current = FeatureWindow(window_start=time.time(), window_end=time.time())
        self._last_seq: dict[str, int] = defaultdict(int)

    def process_packet(self, pkt: PacketRecord) -> dict[str, Any] | None:
        self._current.add(pkt)
        self._current.window_end = time.time()

        if self._current.is_ready(self.window_seconds):
            result = self._current.to_dict()
            self._current = FeatureWindow(window_start=time.time(), window_end=time.time())
            return result
        return None

    @staticmethod
    def parse_scapy_packet(packet, use_packet_time: bool = False) -> PacketRecord | None:
        try:
            from scapy.all import IP, TCP, UDP, ICMP

            if not packet.haslayer(IP):
                return None

            pkt_time = float(packet.time) if use_packet_time and hasattr(packet, "time") else time.time()

            ip = packet[IP]
            protocol = "other"
            src_port = 0
            dst_port = 0
            flags = ""
            window = 0
            seq_delta = 0

            if packet.haslayer(TCP):
                tcp = packet[TCP]
                protocol = "tcp"
                src_port = int(tcp.sport)
                dst_port = int(tcp.dport)
                flags = tcp.sprintf("%TCP.flags%")
                window = int(tcp.window)
                seq_delta = int(tcp.seq) % 65535
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                protocol = "udp"
                src_port = int(udp.sport)
                dst_port = int(udp.dport)
            elif packet.haslayer(ICMP):
                protocol = "icmp"

            return PacketRecord(
                timestamp=pkt_time,
                src_ip=str(ip.src),
                dst_ip=str(ip.dst),
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                ip_len=int(ip.len) if ip.len else len(packet),
                ttl=int(ip.ttl),
                tcp_flags=flags,
                window_size=window,
                seq_delta=seq_delta,
                byte_count=len(packet),
            )
        except Exception:
            return None
