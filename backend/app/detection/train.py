"""
Train hybrid ensemble: Random Forest (NSL-KDD) + XGBoost (CICIDS2017).
Run: python -m app.detection.train
"""

import json
import urllib.request
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

from app.config import settings
from app.detection.cicids import download_cicids, load_cicids, preprocess_cicids

NSL_KDD_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty",
]

TRAIN_URLS = [
    "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTrain%2B.txt",
    "https://raw.githubusercontent.com/HoaNP/NSL-KDD-DataSet/master/KDDTrain%2B.txt",
]


def download_nsl_kdd(data_dir: Path) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    train_path = data_dir / "KDDTrain+.txt"
    if train_path.exists() and train_path.stat().st_size > 1000:
        return train_path

    for url in TRAIN_URLS:
        try:
            print(f"Downloading NSL-KDD from {url}...")
            urllib.request.urlretrieve(url, train_path)
            if train_path.stat().st_size > 1000:
                return train_path
        except Exception as e:
            print(f"Download failed: {e}")

    print("Generating synthetic NSL-KDD data...")
    _generate_synthetic_nsl(train_path)
    return train_path


def _generate_synthetic_nsl(path: Path, n_samples: int = 10000):
    import random
    rng = random.Random(42)
    protocols = ["tcp", "udp", "icmp"]
    services = ["http", "smtp", "ftp", "ssh", "domain", "other"]
    flags = ["SF", "S0", "REJ", "RSTO", "SH"]
    rows = []
    for _ in range(n_samples):
        is_attack = rng.random() < 0.45
        row = [
            rng.uniform(0, 1000), rng.choice(protocols), rng.choice(services),
            rng.choice(flags), rng.randint(0, 500000), rng.randint(0, 500000),
            0, rng.randint(0, 3), 0, rng.randint(0, 10) if is_attack else 0,
            rng.randint(0, 5) if is_attack else 0, rng.randint(0, 1), 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, rng.randint(1, 500), rng.randint(1, 500),
            rng.uniform(0, 1) if is_attack else rng.uniform(0, 0.2),
            rng.uniform(0, 1) if is_attack else rng.uniform(0, 0.2),
            rng.uniform(0, 0.5), rng.uniform(0, 0.5), rng.uniform(0, 1),
            rng.uniform(0, 0.5), rng.uniform(0, 0.3), rng.randint(1, 255),
            rng.randint(1, 255), rng.uniform(0, 1), rng.uniform(0, 0.5),
            rng.uniform(0, 0.3), rng.uniform(0, 0.3),
            rng.uniform(0, 1) if is_attack else rng.uniform(0, 0.2),
            rng.uniform(0, 1) if is_attack else rng.uniform(0, 0.2),
            rng.uniform(0, 0.5), rng.uniform(0, 0.5),
            "normal" if not is_attack else rng.choice(["neptune", "satan", "ipsweep"]),
            0,
        ]
        rows.append(",".join(str(v) for v in row))
    path.write_text("\n".join(rows), encoding="utf-8")


def preprocess_nsl(df: pd.DataFrame):
    df = df.copy()
    df["binary_label"] = df["label"].apply(lambda x: 0 if str(x).strip() == "normal" else 1)
    cat_cols = ["protocol_type", "service", "flag"]
    encoders: dict[str, LabelEncoder] = {}
    for col in cat_cols:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col].astype(str))
        encoders[col] = le
    feature_cols = [c for c in df.columns if c not in ("label", "binary_label")]
    X = df[feature_cols].values.astype(np.float64)
    y = df["binary_label"].values
    scaler = StandardScaler()
    return scaler.fit_transform(X), y, feature_cols, scaler, encoders


def train_nsl_kdd(model_dir: Path) -> dict:
    print("\n=== Training Random Forest on NSL-KDD ===")
    data_dir = model_dir.parent / "nsl_kdd"
    train_path = download_nsl_kdd(data_dir)
    df = pd.read_csv(train_path, header=None, names=NSL_KDD_COLUMNS)
    df = df.drop(columns=["difficulty"], errors="ignore").dropna()
    X, y, feature_cols, scaler, encoders = preprocess_nsl(df)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    clf = RandomForestClassifier(
        n_estimators=150, max_depth=25, min_samples_split=4,
        class_weight="balanced", random_state=42, n_jobs=-1,
    )
    clf.fit(X_train, y_train)
    print(classification_report(y_test, clf.predict(X_test), target_names=["normal", "anomaly"]))

    joblib.dump(clf, model_dir / "random_forest.pkl")
    joblib.dump(scaler, model_dir / "scaler.pkl")
    joblib.dump(encoders, model_dir / "encoders.pkl")
    return {"feature_cols": feature_cols, "cat_cols": list(encoders.keys())}


def train_cicids2017(model_dir: Path) -> dict:
    print("\n=== Training XGBoost on CICIDS2017 ===")
    data_dir = model_dir.parent / "cicids2017"
    csv_path = download_cicids(data_dir)
    df = load_cicids(csv_path)
    X, y, feature_cols, scaler = preprocess_cicids(df)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    xgb = XGBClassifier(
        n_estimators=200, max_depth=8, learning_rate=0.1,
        subsample=0.8, colsample_bytree=0.8,
        scale_pos_weight=len(y_train[y_train == 0]) / max(len(y_train[y_train == 1]), 1),
        random_state=42, n_jobs=-1, eval_metric="logloss",
    )
    xgb.fit(X_train, y_train)
    print(classification_report(y_test, xgb.predict(X_test), target_names=["benign", "attack"]))

    joblib.dump(xgb, model_dir / "xgboost.pkl")
    joblib.dump(scaler, model_dir / "cicids_scaler.pkl")
    return {"cicids_feature_cols": feature_cols}


def train_model():
    model_dir = Path(settings.model_path)
    model_dir.mkdir(parents=True, exist_ok=True)

    nsl_manifest = train_nsl_kdd(model_dir)
    cicids_manifest = train_cicids2017(model_dir)

    manifest = {
        **nsl_manifest,
        **cicids_manifest,
        "ensemble": ["random_forest", "xgboost"],
        "datasets": ["NSL-KDD", "CICIDS2017"],
        "n_features_nsl": len(nsl_manifest["feature_cols"]),
        "n_features_cicids": len(cicids_manifest["cicids_feature_cols"]),
    }
    (model_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"\nHybrid ensemble saved to {model_dir}")
    print(f"  - Random Forest (NSL-KDD): {manifest['n_features_nsl']} features")
    print(f"  - XGBoost (CICIDS2017): {manifest['n_features_cicids']} features")


if __name__ == "__main__":
    train_model()
