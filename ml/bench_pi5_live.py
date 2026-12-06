"""Standalone edge benchmark for WIDPS (x86_64 / Raspberry Pi 5 ARM64 live telemetry & inference timing).

Run from repository root:
    ml/.venv/bin/python ml/bench_pi5_live.py
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import inference as inf  # noqa: E402

os.environ.setdefault("MPLCONFIGDIR", "/tmp/widps_mpl")
OUT_DIR = Path("ml/output_mgmt")


def stats_summary(samples_ms: list[float]) -> dict:
    arr = np.asarray(samples_ms, dtype=np.float64)
    return {
        "mean_ms": round(float(arr.mean()), 4),
        "median_ms": round(float(np.median(arr)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
        "runs": len(samples_ms),
    }


def make_synthetic_window(n_frames: int = 80) -> list[dict]:
    """Generate a realistic 1s 802.11 management window matching main.rs IPC schema."""
    frames = []
    t = 1_700_000_000.0
    rng = np.random.default_rng(42)
    for i in range(n_frames):
        sub = int(rng.choice([8, 4, 5, 11, 12], p=[0.65, 0.15, 0.10, 0.05, 0.05]))
        t += float(rng.uniform(0.002, 0.025))
        frames.append({
            "fc_type": 0,
            "fc_subtype": sub,
            "bssid": "60:BD:2C:C7:0A:D9",
            "dst": "FF:FF:FF:FF:FF:FF" if sub in (8, 4, 12) else "AA:BB:CC:11:22:33",
            "src": "60:BD:2C:C7:0A:D9",
            "rssi": int(rng.integers(-75, -35)),
            "frame_length": int(rng.integers(26, 260)),
            "duration": int(rng.choice([0, 60, 250, 314])),
            "protected": 0,
            "retry": int(rng.random() < 0.08),
            "reason_code": 7 if sub in (10, 12) else 0,
            "seq_num": (i * 1) % 4096,
            "inter_frame_time": 0.012,
            "timestamp": t,
        })
    return frames


def live_process_telemetry() -> dict:
    """Read live widps systemd/process RSS, CPU%, and SoC temperature."""
    out = {}
    try:
        ps = subprocess.run(
            ["ps", "-eo", "pid,comm,%cpu,rss,etimes,args"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if ps.returncode == 0:
            lines = [
                ln for ln in ps.stdout.splitlines()
                if ln.strip().startswith("PID") or "widps" in ln or "inference.py" in ln
            ]
            out["ps_widps"] = "\n".join(lines)
    except Exception as e:
        out["ps_error"] = str(e)

    thermal = Path("/sys/class/thermal/thermal_zone0/temp")
    if thermal.exists():
        try:
            out["soc_temp_c"] = round(int(thermal.read_text().strip()) / 1000.0, 1)
        except Exception:
            pass
    return out


def main():
    test_csv = OUT_DIR / "features_test.csv"
    if not test_csv.exists():
        raise SystemExit(f"Missing {test_csv}. Run ml/extract_mgmt_features.py first.")

    df = pd.read_csv(test_csv)
    meta_cols = {"label", "label_name", "file", "folder"}
    feats = [c for c in df.columns if c not in meta_cols]
    X = df[feats].to_numpy(dtype=np.float64)

    clf = inf.WIDPSClassifier()
    clf.model.set_params(n_jobs=1)

    window_frames = make_synthetic_window(80)

    # Warm-up
    for _ in range(15):
        clf.predict_window(window_frames)

    # 1. Feature extraction + TF-IDF transform timing (80 mgmt frames / 1s window)
    fe_times = []
    for _ in range(200):
        t0 = time.perf_counter()
        tokens = [clf.frame_to_token(f) for f in window_frames]
        doc = " ".join(tokens)
        tf = clf.tfidf.transform([doc]).toarray()
        st = clf.extract_window_stats(window_frames).reshape(1, -1)
        _ = np.hstack([st, tf])
        fe_times.append((time.perf_counter() - t0) * 1000.0)

    # 2. End-to-end Python predict_window latency (tokenization + TF-IDF + stats + RF + IF)
    e2e_times = []
    for _ in range(150):
        t0 = time.perf_counter()
        clf.predict_window(window_frames)
        e2e_times.append((time.perf_counter() - t0) * 1000.0)

    # 3. Model-only scikit-learn RF predict_proba (n_jobs=1)
    rng = np.random.default_rng(42)
    idx = rng.integers(0, len(X), size=200)
    sk_ms = []
    for _ in range(10):
        clf.model.predict_proba(X[idx[:1]])
    for i in idx:
        row = X[i : i + 1]
        t0 = time.perf_counter()
        clf.model.predict_proba(row)
        sk_ms.append((time.perf_counter() - t0) * 1000.0)

    # 4. Isolation Forest scoring latency
    if_ms = None
    if clf.isolation_forest is not None:
        if_times = []
        for _ in range(10):
            clf.isolation_forest.predict(X[idx[0]])
        for i in idx:
            row = X[i]
            t0 = time.perf_counter()
            clf.isolation_forest.predict(row)
            if_times.append((time.perf_counter() - t0) * 1000.0)
        if_ms = stats_summary(if_times)

    # 5. ONNX Runtime 1-thread latency (if onnxruntime + skl2onnx installed)
    onnx_stats = {}
    try:
        import onnxruntime as ort
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType
        from sklearn.ensemble import RandomForestClassifier

        tr_df = pd.read_csv(OUT_DIR / "features_train.csv")
        X_tr = tr_df[feats].to_numpy(dtype=np.float64)
        y_tr = tr_df["label"].to_numpy()
        compact_rf = RandomForestClassifier(
            n_estimators=30, max_depth=10, min_samples_leaf=5, min_samples_split=2,
            class_weight="balanced", n_jobs=1, random_state=42,
        ).fit(X_tr, y_tr)

        for tag, model in [("rf_150_full", clf.model), ("rf_30_compact", compact_rf)]:
            onx = convert_sklearn(
                model,
                initial_types=[("input", FloatTensorType([None, len(feats)]))],
                options={id(model): {"zipmap": False}},
            )
            blob = onx.SerializeToString()
            so = ort.SessionOptions()
            so.intra_op_num_threads = 1
            sess = ort.InferenceSession(blob, so, providers=["CPUExecutionProvider"])
            inp = sess.get_inputs()[0].name
            X32 = X.astype(np.float32)
            for _ in range(15):
                sess.run(None, {inp: X32[0:1]})
            times = []
            for i in idx:
                row32 = X32[i : i + 1]
                t0 = time.perf_counter()
                sess.run(None, {inp: row32})
                times.append((time.perf_counter() - t0) * 1000.0)
            onnx_stats[tag] = {"onnx_size_kb": round(len(blob) / 1024.0, 1), **stats_summary(times)}
    except Exception as e:
        onnx_stats["note"] = f"ONNX runtime/converter skipped: {e!r}"

    fe_stat = stats_summary(fe_times)
    e2e_stat = stats_summary(e2e_times)
    report = {
        "host": {
            "machine": platform.machine(),
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
        "feature_extraction_plus_tfidf_80frames": fe_stat,
        "end_to_end_python_predict_window_80frames": e2e_stat,
        "end_to_end_windows_per_sec": round(1000.0 / e2e_stat["mean_ms"], 1),
        "sklearn_rf150_n_jobs_1_model_only": stats_summary(sk_ms),
        "isolation_forest_model_only": if_ms,
        "onnx_1_thread_model_only": onnx_stats,
        "live_telemetry": live_process_telemetry(),
    }

    payload = json.dumps(report, indent=2)
    print(payload)

    out_path = OUT_DIR / f"bench_{platform.machine()}.json"
    try:
        out_path.write_text(payload)
        print(f"\nSaved benchmark report -> {out_path}")
    except PermissionError:
        fallback = Path("/tmp") / f"bench_{platform.machine()}.json"
        fallback.write_text(payload)
        print(f"\nSaved benchmark report -> {fallback}")


if __name__ == "__main__":
    main()
