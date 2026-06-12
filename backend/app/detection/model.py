import json
from pathlib import Path

import joblib
import numpy as np

from app.config import settings
from app.detection.cicids import CICIDS_INFERENCE_MAP


class AnomalyDetector:
    """Hybrid ensemble: Random Forest (NSL-KDD) + XGBoost (CICIDS2017)."""

    def __init__(self):
        self.rf_model = None
        self.xgb_model = None
        self.scaler = None
        self.cicids_scaler = None
        self.encoders = None
        self.feature_cols: list[str] = []
        self.cicids_feature_cols: list[str] = []
        self._loaded = False

    def load(self) -> bool:
        model_dir = Path(settings.model_path)
        rf_path = model_dir / "random_forest.pkl"
        if not rf_path.exists():
            return False

        self.rf_model = joblib.load(rf_path)
        self.scaler = joblib.load(model_dir / "scaler.pkl")
        self.encoders = joblib.load(model_dir / "encoders.pkl")

        xgb_path = model_dir / "xgboost.pkl"
        if xgb_path.exists():
            self.xgb_model = joblib.load(xgb_path)
            self.cicids_scaler = joblib.load(model_dir / "cicids_scaler.pkl")

        manifest = json.loads((model_dir / "manifest.json").read_text())
        self.feature_cols = manifest["feature_cols"]
        self.cicids_feature_cols = manifest.get("cicids_feature_cols", [])
        self._loaded = True
        return True

    @property
    def is_loaded(self) -> bool:
        return self._loaded

    @property
    def model_info(self) -> dict:
        return {
            "ensemble": self._loaded,
            "random_forest": self.rf_model is not None,
            "xgboost": self.xgb_model is not None,
            "datasets": ["NSL-KDD", "CICIDS2017"] if self.xgb_model else ["NSL-KDD"],
            "nsl_features": len(self.feature_cols),
            "cicids_features": len(self.cicids_feature_cols),
        }

    def _window_to_nsl_features(self, window: dict) -> np.ndarray:
        defaults = {
            "duration": window.get("duration", 5.0),
            "protocol_type": window.get("dominant_protocol", "tcp"),
            "service": window.get("dominant_service", "http"),
            "flag": window.get("dominant_flag", "SF"),
            "src_bytes": window.get("src_bytes", 0),
            "dst_bytes": window.get("dst_bytes", 0),
            "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0,
            "num_failed_logins": window.get("syn_count", 0),
            "logged_in": 0, "num_compromised": 0, "root_shell": 0,
            "su_attempted": 0, "num_root": 0, "num_file_creations": 0,
            "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
            "is_host_login": 0, "is_guest_login": 0,
            "count": window.get("packet_count", 0),
            "srv_count": window.get("packet_count", 0),
            "serror_rate": window.get("syn_ratio", 0),
            "srv_serror_rate": window.get("syn_ratio", 0),
            "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
            "same_srv_rate": 0.5,
            "diff_srv_rate": window.get("port_diversity", 0) / max(window.get("packet_count", 1), 1),
            "srv_diff_host_rate": 0.0,
            "dst_host_count": window.get("unique_dst_ips", 1),
            "dst_host_srv_count": window.get("packet_count", 0),
            "dst_host_same_srv_rate": 0.5, "dst_host_diff_srv_rate": 0.0,
            "dst_host_same_src_port_rate": 0.0, "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": window.get("syn_ratio", 0),
            "dst_host_srv_serror_rate": window.get("syn_ratio", 0),
            "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.0,
        }
        row = []
        for col in self.feature_cols:
            val = defaults.get(col, 0)
            if col in self.encoders:
                le = self.encoders[col]
                sval = str(val)
                val = le.transform([sval])[0] if sval in le.classes_ else 0
            row.append(float(val))
        return np.array(row, dtype=np.float64).reshape(1, -1)

    def _window_to_cicids_features(self, window: dict) -> np.ndarray | None:
        if not self.cicids_feature_cols or not self.cicids_scaler:
            return None

        duration_us = window.get("duration", 5.0) * 1_000_000
        pkt_count = window.get("packet_count", 0)
        src_bytes = window.get("src_bytes", 0)
        defaults = {
            "Destination Port": window.get("dst_port", 0),
            "Flow Duration": duration_us,
            "Total Fwd Packets": pkt_count,
            "Total Backward Packets": max(pkt_count // 2, 0),
            "Total Length of Fwd Packets": src_bytes,
            "Total Length of Bwd Packets": window.get("dst_bytes", 0),
            "Flow Bytes/s": window.get("bandwidth_bps", 0),
            "Flow Packets/s": window.get("packet_rate", 0),
            "SYN Flag Count": window.get("syn_count", 0),
            "ACK Flag Count": max(pkt_count - window.get("syn_count", 0), 0),
            "Average Packet Size": window.get("avg_ip_len", 64),
            "Packet Length Mean": window.get("avg_ip_len", 64),
            "Max Packet Length": window.get("avg_ip_len", 64) * 1.5,
            "Min Packet Length": max(window.get("avg_ip_len", 64) * 0.5, 20),
            "Fwd Packet Length Mean": window.get("avg_ip_len", 64),
            "Fwd Packet Length Max": window.get("avg_ip_len", 64) * 1.5,
            "Fwd Packet Length Min": 20,
            "Flow IAT Mean": duration_us / max(pkt_count, 1),
            "Subflow Fwd Packets": pkt_count,
            "Subflow Fwd Bytes": src_bytes,
            "Subflow Bwd Packets": max(pkt_count // 2, 0),
            "Subflow Bwd Bytes": window.get("dst_bytes", 0),
            "Init_Win_bytes_forward": window.get("window_size", 8192),
            "Init_Win_bytes_backward": 8192,
        }

        row = []
        for col in self.cicids_feature_cols:
            if col in defaults:
                row.append(float(defaults[col]))
            elif col in CICIDS_INFERENCE_MAP:
                row.append(float(window.get(CICIDS_INFERENCE_MAP[col], 0)))
            else:
                row.append(0.0)

        return np.array(row, dtype=np.float64).reshape(1, -1)

    def _ensemble_score(self, window: dict) -> tuple[float, dict]:
        scores: dict[str, float] = {}

        X_nsl = self._window_to_nsl_features(window)
        X_nsl_scaled = self.scaler.transform(X_nsl)
        rf_proba = self.rf_model.predict_proba(X_nsl_scaled)[0]
        rf_idx = list(self.rf_model.classes_).index(1)
        scores["random_forest"] = float(rf_proba[rf_idx])

        if self.xgb_model and self.cicids_scaler:
            X_cic = self._window_to_cicids_features(window)
            if X_cic is not None:
                X_cic_scaled = self.cicids_scaler.transform(X_cic)
                xgb_proba = self.xgb_model.predict_proba(X_cic_scaled)[0]
                xgb_idx = list(self.xgb_model.classes_).index(1)
                scores["xgboost"] = float(xgb_proba[xgb_idx])

        # P(Y=Anomaly|X) = (1/N) * sum(P_i) per project architecture
        final = sum(scores.values()) / len(scores) if scores else 0.0
        return final, scores

    def predict(self, window: dict) -> tuple[float, bool, str, dict]:
        if not self._loaded:
            raise RuntimeError("Model not loaded")

        score, model_scores = self._ensemble_score(window)

        syn_ratio = window.get("syn_ratio", 0)
        syn_count = window.get("syn_count", 0)
        dst_port = int(window.get("dst_port", 0) or 0)
        packet_rate = window.get("packet_rate", 0)
        dominant_service = str(window.get("dominant_service", ""))
        dominant_flag = str(window.get("dominant_flag", ""))

        # Heuristic boosts for auth-port attacks (important for replay/PCAP windows)
        if dst_port in (22, 23, 3389) and syn_ratio > 0.7:
            score = max(score, 0.90)
        elif dst_port in (22, 23, 3389) and (syn_ratio > 0.2 or syn_count >= 3):
            score = max(score, 0.82)
        elif dominant_service == "ssh" and "S" in dominant_flag and syn_count >= 1:
            score = max(score, 0.80)
        elif syn_ratio > 0.5 and packet_rate > 10:
            score = max(score, 0.78)
        elif syn_ratio > 0.35 and dst_port in (22, 23, 3389, 21, 445):
            score = max(score, 0.72)

        is_anomaly = score >= settings.anomaly_threshold
        if score >= 0.85:
            severity = "critical"
        elif score >= 0.7:
            severity = "high"
        elif score >= settings.anomaly_threshold:
            severity = "medium"
        else:
            severity = "low"

        return score, is_anomaly, severity, model_scores


detector = AnomalyDetector()
