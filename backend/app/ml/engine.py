"""ML layer: behavioural features per (server, source IP) window + IsolationForest anomaly scoring.

Unsupervised only: a high score means "unusual versus what this deployment has seen", NOT a confirmed attack.
Optional supervised RandomForest is trained only when analysts have reviewed enough events (see train_supervised).
"""

import logging
import threading
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support
from sklearn.model_selection import cross_val_predict
from sklearn.preprocessing import StandardScaler

from ..core.config import get_settings
from . import legacy_engine

log = logging.getLogger("sentinelx.ml")
FEATURES = ["req_count", "fail_count", "err4xx", "err5xx", "distinct_paths", "distinct_ports", "bytes_total", "distinct_users"]
MIN_TRAIN = 200


def _x(rows: list[dict]) -> np.ndarray:
    return np.log1p(np.array([[float(r.get(f, 0) or 0) for f in FEATURES] for r in rows]).clip(min=0))


class AnomalyModel:
    def __init__(self, version: str, scaler: StandardScaler, forest: IsolationForest):
        self.version, self.scaler, self.forest = version, scaler, forest

    def score(self, feats: dict) -> tuple[float, bool]:
        x = self.scaler.transform(_x([feats]))
        df = float(self.forest.decision_function(x)[0])
        return round(1 / (1 + np.exp(10 * df)), 4), bool(self.forest.predict(x)[0] == -1)


_lock = threading.Lock()
_current: AnomalyModel | None = None


def current() -> AnomalyModel | None:
    return _current


def train(rows: list[dict], contamination: float = 0.03) -> tuple[AnomalyModel, dict, dict]:
    if len(rows) < MIN_TRAIN:
        raise ValueError(f"Need at least {MIN_TRAIN} feature windows to train (have {len(rows)})")
    X = _x(rows)
    scaler = StandardScaler().fit(X)
    Xs = scaler.transform(X)
    forest = IsolationForest(n_estimators=150, contamination=contamination, random_state=42, n_jobs=1).fit(Xs)
    df = forest.decision_function(Xs)
    rng = np.random.default_rng(0)
    sample = Xs[rng.choice(len(Xs), min(len(Xs), 1500), replace=False)]
    base = forest.decision_function(sample)
    imp = {}
    for i, f in enumerate(FEATURES):  # permutation importance: mean score shift when a feature is shuffled
        p = sample.copy()
        p[:, i] = rng.permutation(p[:, i])
        imp[f] = round(float(np.abs(forest.decision_function(p) - base).mean()), 5)
    tot = sum(imp.values()) or 1.0
    imp = {k: round(v / tot, 4) for k, v in imp.items()}
    version = pd.Timestamp.now("UTC").strftime("%Y%m%d%H%M%S")
    metrics = {
        "n_samples": len(rows),
        "contamination": contamination,
        "anomaly_rate": round(float((forest.predict(Xs) == -1).mean()), 4),
        "score_p50": round(float(np.percentile(df, 50)), 4),
        "score_p95": round(float(np.percentile(df, 95)), 4),
        "note": "Unsupervised model: no ground-truth accuracy available from production data.",
    }
    return AnomalyModel(version, scaler, forest), metrics, imp


def save(model: AnomalyModel) -> str:
    d = Path(get_settings().models_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"iforest_{model.version}.joblib"
    joblib.dump({"version": model.version, "scaler": model.scaler, "forest": model.forest}, p)
    return str(p)


def activate(model: AnomalyModel) -> None:
    global _current
    with _lock:
        _current = model


def load(path: str) -> AnomalyModel:
    # SECURITY: joblib is pickle-based. Only load files written by this application from models_dir.
    p = Path(path).resolve()
    if Path(get_settings().models_dir).resolve() not in p.parents:
        raise ValueError("Model path outside models_dir")
    o = joblib.load(p)
    return AnomalyModel(o["version"], o["scaler"], o["forest"])


def train_supervised(rows: list[dict], labels: list[int]) -> dict:
    """Optional RandomForest on analyst-reviewed windows (1=confirmed, 0=false positive). Reports cross-validated metrics."""
    if len(rows) < 30 or len(set(labels)) < 2:
        raise ValueError("Need >=30 reviewed events with both classes")
    X, y = _x(rows), np.array(labels)
    rf = RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced")
    pred = cross_val_predict(rf, X, y, cv=min(5, int(np.bincount(y).min())))
    p, r, f, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    rf.fit(X, y)
    return {
        "precision": round(float(p), 3),
        "recall": round(float(r), 3),
        "f1": round(float(f), 3),
        "importance": dict(zip(FEATURES, map(float, rf.feature_importances_.round(4)), strict=True)),
    }


def benchmark_labeled_csv(path: str) -> dict:
    """Evaluate the batch (legacy) Isolation Forest + rules engine on a labelled CSV. Synthetic data => optimistic."""
    df = pd.read_csv(path)
    res = legacy_engine.detect_threats(df)
    y = df.loc[res.index, "label"].astype(int)
    p, r, f, _ = precision_recall_fscore_support(y, res["is_threat"].astype(int), average="binary", zero_division=0)
    return {
        "dataset": Path(path).name,
        "rows": len(res),
        "precision": round(float(p), 3),
        "recall": round(float(r), 3),
        "f1": round(float(f), 3),
        "note": "Synthetic labelled data; real-world performance will differ.",
    }
