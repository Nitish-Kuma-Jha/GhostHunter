from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from cryptography.fernet import Fernet

REQUIRED_COLUMNS = [
    "timestamp", "src_ip", "dst_ip", "protocol", "bytes",
    "duration", "failed_login_count", "connection_count"
]
NUMERIC_FEATURES = ["bytes", "duration", "failed_login_count", "connection_count"]

def generate_demo_logs(n=2500, seed=42):
    """Create synthetic network/security events for reproducible demonstrations."""
    rng = np.random.default_rng(seed)
    protocols = rng.choice(["TCP", "UDP", "ICMP"], n, p=[0.70, 0.25, 0.05])
    df = pd.DataFrame({
        "timestamp": pd.date_range("2026-01-01", periods=n, freq="s").astype(str),
        "src_ip": [f"10.0.{x}.{y}" for x, y in zip(rng.integers(0, 20, n), rng.integers(1, 255, n))],
        "dst_ip": [f"192.168.{x}.{y}" for x, y in zip(rng.integers(0, 10, n), rng.integers(1, 255, n))],
        "protocol": protocols,
        "bytes": rng.lognormal(7.0, 0.8, n).astype(int),
        "duration": rng.gamma(2.0, 1.5, n).round(3),
        "failed_login_count": rng.poisson(0.15, n),
        "connection_count": rng.poisson(4, n)
    })
    # Inject synthetic attack-like patterns, clearly marked for optional evaluation.
    attack_n = max(20, int(n * 0.04))
    idx = rng.choice(n, attack_n, replace=False)
    half = attack_n // 2
    df.loc[idx[:half], "failed_login_count"] = rng.integers(8, 30, half)
    df.loc[idx[:half], "connection_count"] = rng.integers(20, 80, half)
    df.loc[idx[half:], "bytes"] = rng.integers(1_000_000, 5_000_000, attack_n-half)
    df.loc[idx[half:], "duration"] = rng.uniform(0.01, 0.1, attack_n-half)
    df["label"] = 0
    df.loc[idx, "label"] = 1
    return df

def validate_logs(df):
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError("Missing required columns: " + ", ".join(missing))
    clean = df.copy()
    for col in NUMERIC_FEATURES:
        clean[col] = pd.to_numeric(clean[col], errors="coerce")
    clean[NUMERIC_FEATURES] = clean[NUMERIC_FEATURES].replace([np.inf, -np.inf], np.nan)
    clean = clean.dropna(subset=NUMERIC_FEATURES).copy()
    if clean.empty:
        raise ValueError("No valid rows remain after numeric validation.")
    for col in NUMERIC_FEATURES:
        clean[col] = clean[col].clip(lower=0)
    clean["protocol"] = clean["protocol"].astype(str).str.upper().str.slice(0, 16)
    clean["src_ip"] = clean["src_ip"].astype(str).str.slice(0, 64)
    clean["dst_ip"] = clean["dst_ip"].astype(str).str.slice(0, 64)
    return clean

def detect_threats(df, contamination=0.05, random_state=42):
    clean = validate_logs(df)
    # Log transform limits skew from heavy-tailed byte and connection distributions.
    X = np.log1p(clean[NUMERIC_FEATURES].astype(float))
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    model = IsolationForest(
        n_estimators=150, contamination=float(contamination),
        random_state=random_state, n_jobs=-1
    )
    pred = model.fit_predict(X_scaled)
    scores = -model.decision_function(X_scaled)
    clean["ml_anomaly"] = pred == -1
    clean["anomaly_score"] = scores

    reasons = []
    for row, anomaly in zip(clean.itertuples(index=False), clean["ml_anomaly"]):
        why = []
        if row.failed_login_count >= 8:
            why.append("Possible brute-force login")
        if row.connection_count >= 30:
            why.append("Possible connection/port scan")
        if row.bytes >= 1_000_000 and row.duration <= 0.2:
            why.append("High-volume short-duration transfer")
        if anomaly:
            why.append("ML behavioral anomaly")
        reasons.append("; ".join(why) if why else "No rule triggered")
    clean["detection_reason"] = reasons
    clean["is_threat"] = clean["ml_anomaly"] | clean["detection_reason"].ne("No rule triggered")

    # Transparent prioritization score: rule signals + percentile-scaled anomaly score.
    score_pct = clean["anomaly_score"].rank(pct=True)
    rule_score = (
        (clean["failed_login_count"] >= 8).astype(int) * 35 +
        (clean["connection_count"] >= 30).astype(int) * 30 +
        ((clean["bytes"] >= 1_000_000) & (clean["duration"] <= 0.2)).astype(int) * 25
    )
    clean["risk_score"] = np.minimum(100, (score_pct * 35 + rule_score)).round(1)
    clean["risk_level"] = pd.cut(
        clean["risk_score"], bins=[-0.01, 34, 64, 100],
        labels=["Low", "Medium", "High"]
    ).astype(str)
    return clean

def summarize_results(result):
    total = len(result)
    threats = int(result["is_threat"].sum())
    return {
        "total": total,
        "threats": threats,
        "high_risk": int((result["risk_level"] == "High").sum()),
        "threat_rate": threats / total if total else 0.0
    }

def encrypt_file(input_path, output_path, key_path):
    """Encrypt a file with Fernet; create a new key only if one does not exist."""
    key_path = Path(key_path)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        key = key_path.read_bytes()
    else:
        key = Fernet.generate_key()
        key_path.write_bytes(key)
    cipher = Fernet(key)
    encrypted = cipher.encrypt(Path(input_path).read_bytes())
    Path(output_path).write_bytes(encrypted)
    return key

def decrypt_file(input_path, output_path, key_path):
    key = Path(key_path).read_bytes()
    plaintext = Fernet(key).decrypt(Path(input_path).read_bytes())
    Path(output_path).write_bytes(plaintext)
    return Path(output_path)
