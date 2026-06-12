"""CICIDS2017 dataset loading and preprocessing for XGBoost training."""

import random
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

CICIDS_FEATURE_COLS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Fwd PSH Flags",
    "Fwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

CICIDS_URLS = [
    "https://raw.githubusercontent.com/Amnad/Cyber-Threat-Detection/master/Dataset/CICIDS2017-Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "https://raw.githubusercontent.com/0x4139/Anomaly-Detection-in-Cyber-Security-Datasets/master/cicids2017/clean/Friday-WorkingHours-Morning.pcap_ISCX.csv",
]

# Features mappable from live capture windows at inference time
CICIDS_INFERENCE_MAP = {
    "Destination Port": "dst_port",
    "Flow Duration": "duration",
    "Total Fwd Packets": "packet_count",
    "Total Backward Packets": "packet_count",
    "Total Length of Fwd Packets": "src_bytes",
    "Total Length of Bwd Packets": "dst_bytes",
    "Flow Bytes/s": "bandwidth_bps",
    "Flow Packets/s": "packet_rate",
    "SYN Flag Count": "syn_count",
    "Average Packet Size": "avg_ip_len",
    "Packet Length Mean": "avg_ip_len",
    "Max Packet Length": "avg_ip_len",
    "Min Packet Length": "avg_ip_len",
}


def download_cicids(data_dir: Path, max_rows: int = 80000) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    csv_path = data_dir / "cicids2017_sample.csv"

    if csv_path.exists() and csv_path.stat().st_size > 5000:
        return csv_path

    for url in CICIDS_URLS:
        try:
            print(f"Downloading CICIDS2017 sample from {url}...")
            tmp = data_dir / "cicids_raw.csv"
            urllib.request.urlretrieve(url, tmp)
            if tmp.stat().st_size > 5000:
                df = pd.read_csv(tmp, nrows=max_rows, low_memory=False)
                df.to_csv(csv_path, index=False)
                tmp.unlink(missing_ok=True)
                print(f"Saved {len(df)} CICIDS2017 rows")
                return csv_path
        except Exception as e:
            print(f"CICIDS download failed: {e}")

    print("Generating synthetic CICIDS2017-like data...")
    _generate_synthetic_cicids(csv_path, n_samples=20000)
    return csv_path


def _generate_synthetic_cicids(path: Path, n_samples: int = 20000):
    rng = random.Random(42)
    rows = []
    for _ in range(n_samples):
        is_attack = rng.random() < 0.42
        dst_port = rng.choice([22, 80, 443, 53, 3389]) if is_attack else rng.choice([80, 443, 53])
        pkt_count = rng.randint(50, 500) if is_attack else rng.randint(5, 100)
        duration = rng.uniform(0.5, 30.0)
        syn_count = rng.randint(20, pkt_count) if is_attack else rng.randint(0, 3)
        bytes_total = pkt_count * rng.randint(40, 1500)

        row = {
            "Destination Port": dst_port,
            "Flow Duration": duration * 1e6,
            "Total Fwd Packets": pkt_count,
            "Total Backward Packets": rng.randint(0, pkt_count // 2),
            "Total Length of Fwd Packets": bytes_total,
            "Total Length of Bwd Packets": bytes_total // 2,
            "Fwd Packet Length Max": rng.randint(500, 1500),
            "Fwd Packet Length Min": rng.randint(20, 100),
            "Fwd Packet Length Mean": rng.uniform(100, 800),
            "Flow Bytes/s": bytes_total / max(duration, 0.01),
            "Flow Packets/s": pkt_count / max(duration, 0.01),
            "Flow IAT Mean": duration / max(pkt_count, 1) * 1e6,
            "Flow IAT Std": rng.uniform(0, 1000),
            "Fwd IAT Total": duration * 1e6,
            "Fwd IAT Mean": rng.uniform(100, 5000),
            "Fwd IAT Std": rng.uniform(0, 2000),
            "Bwd IAT Total": rng.uniform(0, duration * 1e6),
            "Bwd IAT Mean": rng.uniform(0, 5000),
            "Bwd IAT Std": rng.uniform(0, 2000),
            "Fwd PSH Flags": rng.randint(0, 5),
            "Fwd URG Flags": 0,
            "Fwd Header Length": rng.randint(20, 60),
            "Bwd Header Length": rng.randint(20, 60),
            "Min Packet Length": rng.randint(20, 100),
            "Max Packet Length": rng.randint(500, 1500),
            "Packet Length Mean": rng.uniform(100, 800),
            "Packet Length Std": rng.uniform(10, 200),
            "Packet Length Variance": rng.uniform(100, 40000),
            "FIN Flag Count": rng.randint(0, 10),
            "SYN Flag Count": syn_count,
            "RST Flag Count": rng.randint(0, 5) if is_attack else 0,
            "PSH Flag Count": rng.randint(0, 10),
            "ACK Flag Count": rng.randint(0, pkt_count),
            "URG Flag Count": 0,
            "Down/Up Ratio": rng.uniform(0, 2),
            "Average Packet Size": bytes_total / max(pkt_count, 1),
            "Avg Fwd Segment Size": rng.uniform(100, 800),
            "Avg Bwd Segment Size": rng.uniform(50, 400),
            "Subflow Fwd Packets": pkt_count,
            "Subflow Fwd Bytes": bytes_total,
            "Subflow Bwd Packets": rng.randint(0, pkt_count // 2),
            "Subflow Bwd Bytes": bytes_total // 2,
            "Init_Win_bytes_forward": rng.randint(1024, 65535),
            "Init_Win_bytes_backward": rng.randint(1024, 65535),
            "act_data_pkt_fwd": rng.randint(0, pkt_count),
            "min_seg_size_forward": rng.randint(0, 40),
            "Active Mean": rng.uniform(0, 100000),
            "Active Std": rng.uniform(0, 50000),
            "Active Max": rng.uniform(0, 200000),
            "Active Min": rng.uniform(0, 10000),
            "Idle Mean": rng.uniform(0, 100000),
            "Idle Std": rng.uniform(0, 50000),
            "Idle Max": rng.uniform(0, 200000),
            "Idle Min": rng.uniform(0, 10000),
            "Label": "BENIGN" if not is_attack else rng.choice(["DDoS", "PortScan", "Bot", "Infiltration"]),
        }
        rows.append(row)

    pd.DataFrame(rows).to_csv(path, index=False)


def load_cicids(csv_path: Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = df.columns.str.strip()
    label_col = "Label" if "Label" in df.columns else df.columns[-1]
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=[label_col])
    return df


def preprocess_cicids(df: pd.DataFrame):
    df = df.copy()
    label_col = "Label" if "Label" in df.columns else df.columns[-1]
    df["binary_label"] = df[label_col].apply(
        lambda x: 0 if str(x).strip().upper() == "BENIGN" else 1
    )

    available = [c for c in CICIDS_FEATURE_COLS if c in df.columns]
    if len(available) < 10:
        available = [
            c for c in df.columns
            if c not in (label_col, "binary_label") and df[c].dtype in ("int64", "float64")
        ][:50]

    for col in available:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    X = df[available].values.astype(np.float64)
    y = df["binary_label"].values
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    return X_scaled, y, available, scaler
