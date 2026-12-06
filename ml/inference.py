import argparse
import json
import threading
import time
import os
import sys
import numpy as np
import pandas as pd
from pathlib import Path
from collections import deque, Counter
import joblib

_ML_DIR = Path(__file__).resolve().parent


def _resolve_output_dir() -> Path:
    env_dir = os.environ.get("WIDPS_MODEL_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    mgmt_dir = _ML_DIR / "output_mgmt"
    if (mgmt_dir / "model_rf.joblib").exists():
        return mgmt_dir
    return _ML_DIR / "output"


OUTPUT_DIR = _resolve_output_dir()
MODEL_PATH = OUTPUT_DIR / "model_rf.joblib"
TFIDF_PATH = OUTPUT_DIR / "tfidf_vectorizer.joblib"
LABEL_ENCODER_PATH = OUTPUT_DIR / "label_encoder.joblib"
FEATURE_NAMES_PATH = OUTPUT_DIR / "feature_names.txt"

WINDOW_SIZE_SEC = 1.0
ALERT_THRESHOLD = 0.70
MIN_ML_FRAMES = max(1, int(os.environ.get("WIDPS_MIN_ML_FRAMES", "8")))
META_COLS = {"label", "label_name", "file", "folder"}

BACKEND_ALERTS_FILE = "widps_alerts.jsonl"
BACKEND_NETWORKS_FILE = "widps_networks.json"


class WIDPSClassifier:

    def __init__(self, enable_shap: bool = True):
        self._enable_shap = enable_shap
        self._model_lock = threading.Lock()
        self.frame_buffer = deque(maxlen=5000)
        self.window_start_time = None
        self._buffer_lock = threading.Lock()
        self._last_ingest_mono: float | None = None
        self._load_artifacts()

    def _load_artifacts(self) -> None:
        out_dir = _resolve_output_dir()
        sys.stderr.write(f"[Model] Loading trained artifacts from {out_dir}...\n")
        from model_integrity import verify_dir
        verify_dir(out_dir)
        model = joblib.load(out_dir / "model_rf.joblib")
        tfidf = joblib.load(out_dir / "tfidf_vectorizer.joblib")
        label_encoder = joblib.load(out_dir / "label_encoder.joblib")
        feature_names = (out_dir / "feature_names.txt").read_text().strip().split("\n")
        classes = label_encoder.classes_
        sys.stderr.write(f"[Model] Loaded RF with {model.n_estimators} trees\n")
        sys.stderr.write(f"[Model] Classes: {classes.tolist()}\n")
        sys.stderr.write(f"[Model] Features: {len(feature_names)} "
              f"(20 statistical + {len(feature_names) - 20} TF-IDF)\n")

        shap_exp = None
        if self._enable_shap:
            try:
                from shap_explainer import ShapExplainer
                shap_exp = ShapExplainer(
                    model=model,
                    label_encoder=label_encoder,
                    feature_names=feature_names,
                    model_dir=out_dir,
                )
                sys.stderr.write("[Model] SHAP explainer loaded successfully\n")
            except ImportError:
                sys.stderr.write("[Model] SHAP not available (install: pip install shap)\n")
            except Exception as e:
                sys.stderr.write(f"[Model] SHAP init failed: {e}\n")

        if_det = None
        try:
            from isolation_forest import IsolationForestDetector
            if_det = IsolationForestDetector(model_dir=out_dir)
            sys.stderr.write("[Model] Isolation Forest loaded (zero-day detection active)\n")
        except FileNotFoundError:
            sys.stderr.write("[Model] Isolation Forest not trained yet (run: python ml/isolation_forest.py --train)\n")
        except Exception as e:
            sys.stderr.write(f"[Model] Isolation Forest init failed: {e}\n")

        with self._model_lock:
            self.model_dir = out_dir
            self.model = model
            self.tfidf = tfidf
            self.label_encoder = label_encoder
            self.feature_names = feature_names
            self.classes = classes
            self.shap_explainer = shap_exp
            self.isolation_forest = if_det

    def reload(self) -> None:
        self._load_artifacts()
        sys.stderr.write(f"[Model] Hot-reloaded artifacts from {self.model_dir}\n")
        sys.stderr.flush()

    def frame_to_token(self, frame: dict) -> str:
        fc_type = frame.get("fc_type", 0)
        fc_subtype = frame.get("fc_subtype", 0)
        is_broadcast = 1 if frame.get("dst", "").lower() == "ff:ff:ff:ff:ff:ff" else 0
        has_reason = 1 if frame.get("reason_code", 0) > 0 else 0
        protected = frame.get("protected", 0)
        retry = frame.get("retry", 0)

        duration = frame.get("duration", 0)
        if duration == 0:
            dur_bin = "0"
        elif duration < 100:
            dur_bin = "L"
        elif duration < 500:
            dur_bin = "M"
        else:
            dur_bin = "H"

        return f"T{fc_type}S{fc_subtype}_B{is_broadcast}_R{has_reason}_P{protected}_RT{retry}_D{dur_bin}"

    def extract_window_stats(self, frames: list) -> np.ndarray:
        n = len(frames)
        if n == 0:
            return np.zeros(20)

        rssi_vals = [f.get("rssi", -90) for f in frames]
        ift_vals = [f.get("inter_frame_time", 0.0) for f in frames]
        flen_vals = [f.get("frame_length", 0) for f in frames]
        subtypes = [f.get("fc_subtype", 0) for f in frames]
        durations = [f.get("duration", 0) for f in frames]
        seq_nums = [f.get("seq_num", 0) for f in frames]

        rssi_arr = np.array(rssi_vals, dtype=np.float64)
        ift_arr = np.array(ift_vals, dtype=np.float64)
        flen_arr = np.array(flen_vals, dtype=np.float64)

        src_macs = set(f.get("src", "") for f in frames if f.get("src"))
        dst_macs = set(f.get("dst", "") for f in frames if f.get("dst"))
        bcast_count = sum(1 for f in frames if f.get("dst", "").lower() == "ff:ff:ff:ff:ff:ff")

        subtype_counter = Counter(subtypes)
        deauth_ratio = (subtype_counter.get(12, 0) + subtype_counter.get(10, 0)) / n
        beacon_ratio = subtype_counter.get(8, 0) / n
        probe_req_ratio = subtype_counter.get(4, 0) / n
        probe_resp_ratio = subtype_counter.get(5, 0) / n

        seq_diffs = np.diff(seq_nums) if len(seq_nums) > 1 else np.array([0])
        seq_backwards = int(np.sum(seq_diffs < 0))
        seq_large_jumps = int(np.sum(seq_diffs > 500))

        protected_count = sum(f.get("protected", 0) for f in frames)

        features = [
            n,
            float(np.mean(rssi_arr)),
            float(np.std(rssi_arr)),
            float(np.mean(ift_arr)),
            float(np.min(ift_arr)) if len(ift_arr) > 0 else 0.0,
            float(np.std(ift_arr)),
            float(np.mean(flen_arr)),
            float(np.std(flen_arr)),
            len(set(subtypes)),
            deauth_ratio,
            beacon_ratio,
            probe_req_ratio,
            probe_resp_ratio,
            bcast_count / n,
            len(src_macs),
            len(dst_macs),
            protected_count / n,
            seq_backwards / max(len(seq_diffs), 1),
            seq_large_jumps / max(len(seq_diffs), 1),
            float(np.mean(durations)),
        ]

        return np.array(features, dtype=np.float64)

    def predict_window(self, frames: list) -> dict:
        if not frames:
            return {"label": "Normal", "confidence": 1.0, "threat_score": 0, "frame_count": 0}
        # Sparse windows (< MIN_ML_FRAMES) caused by 300ms channel hopping skew inter-frame stats.
        if len(frames) < MIN_ML_FRAMES:
            return {
                "label": "Normal",
                "confidence": 1.0,
                "threat_score": 0,
                "frame_count": len(frames),
                "probabilities": {"Normal": 1.0},
                "skipped_sparse": True,
            }

        t0 = time.perf_counter()

        with self._model_lock:
            model = self.model
            tfidf = self.tfidf
            label_encoder = self.label_encoder
            shap_explainer = self.shap_explainer
            isolation_forest = self.isolation_forest
            model_dir = self.model_dir

        tokens = [self.frame_to_token(f) for f in frames]
        sentence = " ".join(tokens)

        tfidf_vec = tfidf.transform([sentence]).toarray()
        stat_vec = self.extract_window_stats(frames).reshape(1, -1)
        combined = np.nan_to_num(np.hstack([stat_vec, tfidf_vec]), nan=0.0, posinf=0.0, neginf=0.0)

        probabilities = model.predict_proba(combined)[0]

        inference_ms = (time.perf_counter() - t0) * 1000

        pred_idx = int(np.argmax(probabilities))
        cls_code = model.classes_[pred_idx]
        label = str(label_encoder.inverse_transform([cls_code])[0])
        confidence = float(probabilities[pred_idx])

        prob_map = {}
        for i, c in enumerate(model.classes_):
            cls_name = str(label_encoder.inverse_transform([c])[0])
            prob_map[cls_name] = round(float(probabilities[i]), 4)

        severity_weights = {
            "Normal": 0,
            "Auth_Flood": 60,
            "Deauth_Flood": 85,
            "Evil_Twin": 90,
            "Krack": 95,
            "Kr00k": 80,
        }
        base_score = severity_weights.get(label, 50)
        threat_score = int(base_score * confidence)

        result = {
            "label": label,
            "confidence": round(confidence, 4),
            "probabilities": prob_map,
            "threat_score": threat_score,
            "inference_ms": round(inference_ms, 3),
            "frame_count": len(frames),
            "window_duration_sec": WINDOW_SIZE_SEC,
        }

        # Add SHAP explanation for non-Normal predictions
        if shap_explainer and label != "Normal" and confidence >= 0.5:
            try:
                explanation = shap_explainer.explain(combined, top_k=8)
                result["shap_explanation"] = {
                    "top_features": explanation["top_features"],
                    "base_value": explanation["base_value"],
                    "explain_ms": explanation["explain_ms"],
                    "model_dir": str(model_dir),
                }
            except Exception as e:
                sys.stderr.write(f"[SHAP-warn] Explanation failed: {e}\n")

        # Isolation Forest zero-day check (telemetry only unless WIDPS_ENABLE_ZERO_DAY=1)
        if isolation_forest:
            try:
                if_result = isolation_forest.predict(combined)
                result["isolation_forest"] = {
                    "is_anomaly": if_result["is_anomaly"],
                    "confidence": if_result["confidence"],
                    "anomaly_score": if_result["anomaly_score"],
                }
                if (
                    os.environ.get("WIDPS_ENABLE_ZERO_DAY") == "1"
                    and label == "Normal"
                    and if_result["is_anomaly"]
                    and if_result["confidence"] > 0.6
                ):
                    result["label"] = "Zero_Day_Anomaly"
                    result["threat_score"] = int(70 * if_result["confidence"])
                    result["zero_day"] = True
            except Exception as e:
                sys.stderr.write(f"[IF-warn] Isolation Forest failed: {e}\n")

        # Attach 120-element feature vector on flagged predictions so admins can queue "Normal" feedback for false positives
        if result["label"] != "Normal" and combined.shape[1] == 120:
            result["features"] = [round(float(x), 6) for x in combined[0]]

        return result

    def _score_window_frames(self, window_frames: list[dict], fallback_ts: float) -> list[dict]:
        if not window_frames:
            return []

        by_bssid: dict[str, list[dict]] = {}
        for f in window_frames:
            key = (f.get("bssid") or f.get("src") or "unknown").upper()
            by_bssid.setdefault(key, []).append(f)

        results = []
        for bssid, group in by_bssid.items():
            # Recompute per-BSSID inter-frame deltas so other APs don't skew timing features
            prev_t = None
            cleaned = []
            for item in group:
                ts = float(item.get("timestamp", fallback_ts))
                copy = dict(item)
                copy["inter_frame_time"] = max(0.0, ts - prev_t) if prev_t is not None else 0.0
                prev_t = ts
                cleaned.append(copy)
            pred = self.predict_window(cleaned)
            pred["bssid"] = bssid
            results.append(pred)
        return results

    def flush_window(self, reset_to: float | None = None) -> list[dict]:
        with self._buffer_lock:
            if not self.frame_buffer:
                self.window_start_time = reset_to
                return []
            window_frames = list(self.frame_buffer)
            fallback_ts = float(window_frames[-1].get("timestamp", time.time()))
            self.frame_buffer.clear()
            self.window_start_time = reset_to
            self._last_ingest_mono = None
        return self._score_window_frames(window_frames, fallback_ts)

    def flush_if_idle(self, idle_sec: float = 1.05) -> list[dict]:
        with self._buffer_lock:
            if not self.frame_buffer or self._last_ingest_mono is None:
                return []
            if (time.monotonic() - self._last_ingest_mono) < idle_sec:
                return []
            window_frames = list(self.frame_buffer)
            fallback_ts = float(window_frames[-1].get("timestamp", time.time()))
            self.frame_buffer.clear()
            self.window_start_time = None
            self._last_ingest_mono = None
        return self._score_window_frames(window_frames, fallback_ts)

    def process_frame_grouped(self, frame: dict) -> list[dict]:
        """Buffers frames per-BSSID over 1s windows without mixing frames across quiet gaps."""
        now = float(frame.get("timestamp", time.time()))
        window_frames: list[dict] = []
        with self._buffer_lock:
            if self.window_start_time is None:
                self.window_start_time = now
            elif now < self.window_start_time:
                # Clock/replay loop jumped backwards: flush old buffer first.
                window_frames = list(self.frame_buffer)
                self.frame_buffer.clear()
                self.window_start_time = now
            elif self.frame_buffer and (now - self.window_start_time >= WINDOW_SIZE_SEC):
                # Completed 1s window: flush it cleanly BEFORE starting the next window with `frame`.
                window_frames = list(self.frame_buffer)
                self.frame_buffer.clear()
                self.window_start_time = now

            self.frame_buffer.append(frame)
            self._last_ingest_mono = time.monotonic()

        return self._score_window_frames(window_frames, now)

    def process_frame(self, frame: dict) -> dict | None:
        results = self.process_frame_grouped(frame)
        if not results:
            return None
        # Return highest-threat prediction in this window (or busiest Normal window)
        attacks = [r for r in results if r["label"] != "Normal"]
        if attacks:
            return max(attacks, key=lambda r: (r["threat_score"], r["confidence"]))
        return max(results, key=lambda r: r["frame_count"])


def evaluate_json():
    """Evaluate model on test set and output confusion matrix as JSON."""
    import sklearn.metrics

    classifier = WIDPSClassifier(enable_shap=False)

    test_path = OUTPUT_DIR / "features_test.csv"
    if not test_path.exists():
        json.dump({"error": "Test set not found", "path": str(test_path)}, sys.stdout)
        return

    test_df = pd.read_csv(test_path)
    feature_cols = [c for c in test_df.columns if c not in META_COLS]

    X_test = test_df[feature_cols].values
    y_true = test_df["label_name"].values if "label_name" in test_df.columns else test_df["label"].values

    y_pred_encoded = classifier.model.predict(X_test)
    y_pred = classifier.label_encoder.inverse_transform(y_pred_encoded)

    # If y_true is numeric, decode it too
    if np.issubdtype(np.array(y_true).dtype, np.integer):
        y_true = classifier.label_encoder.inverse_transform(y_true)

    labels = sorted(list(set(list(y_true) + list(y_pred))))
    cm = sklearn.metrics.confusion_matrix(y_true, y_pred, labels=labels)
    accuracy = float(sklearn.metrics.accuracy_score(y_true, y_pred))

    result = {
        "matrix": cm.tolist(),
        "labels": labels,
        "accuracy": round(accuracy, 6),
        "total_samples": int(len(y_true)),
    }

    json.dump(result, sys.stdout)


def simulate_inference():
    print("\n" + "=" * 70)
    print("SIMULATION MODE - Replaying test data as live frames")
    print("=" * 70 + "\n")

    classifier = WIDPSClassifier()

    test_df = pd.read_csv(OUTPUT_DIR / "features_test.csv")

    print(f"[Sim] Replaying {len(test_df)} pre-extracted windows...\n")
    print(f"{'#':>4} {'True Label':>15} {'Predicted':>15} {'Conf':>6} {'Score':>6} {'Time':>8} {'Status'}")
    print("-" * 80)

    correct = 0
    total = 0
    alerts_fired = 0

    feature_cols = [c for c in test_df.columns if c not in META_COLS]

    for idx, row in test_df.iterrows():
        features = row[feature_cols].values.reshape(1, -1)

        t0 = time.perf_counter()
        pred = classifier.model.predict(features)[0]
        proba = classifier.model.predict_proba(features)[0]
        inference_ms = (time.perf_counter() - t0) * 1000

        pred_label = classifier.label_encoder.inverse_transform([pred])[0]
        true_label = row["label_name"]
        confidence = float(proba[pred])

        severity_weights = {
            "Normal": 0, "Auth_Flood": 60,
            "Deauth_Flood": 85, "Evil_Twin": 90,
            "Krack": 95, "Kr00k": 80,
        }
        threat_score = int(severity_weights.get(pred_label, 50) * confidence)

        is_correct = pred_label == true_label
        correct += int(is_correct)
        total += 1

        is_alert = pred_label != "Normal" and confidence >= ALERT_THRESHOLD
        is_error = not is_correct

        if is_alert or is_error:
            status = "OK" if is_correct else "WRONG"
            if is_alert:
                alerts_fired += 1
                status = f"ALERT {'OK' if is_correct else 'WRONG'}"
            print(f"{total:>4} {true_label:>15} {pred_label:>15} {confidence:>5.1%} "
                  f"{threat_score:>5} {inference_ms:>6.2f}ms  {status}")

    print("-" * 80)
    print(f"\n[Results]")
    print(f"  Total windows:   {total}")
    print(f"  Correct:         {correct} ({correct/total*100:.1f}%)")
    print(f"  Errors:          {total - correct}")
    print(f"  Alerts fired:    {alerts_fired}")


def live_inference():
    print("\n" + "=" * 70)
    print("LIVE MODE - Monitoring Rust backend output")
    print("=" * 70 + "\n")

    classifier = WIDPSClassifier()

    alerts_path = Path(BACKEND_ALERTS_FILE)
    networks_path = Path(BACKEND_NETWORKS_FILE)

    if not alerts_path.exists() and not networks_path.exists():
        print(f"[Live] Neither {alerts_path} nor {networks_path} found.")
        print("[Live] Start the Rust backend first: sudo ./target/release/widps")
        print("[Live] Falling back to simulation mode...\n")
        simulate_inference()
        return

    print(f"[Live] Watching: {alerts_path}")
    print(f"[Live] Window size: {WINDOW_SIZE_SEC}s")
    print(f"[Live] Alert threshold: {ALERT_THRESHOLD:.0%}")
    print(f"[Live] Press Ctrl+C to stop\n")

    last_pos = 0
    window_frames = []
    window_start = time.time()

    try:
        while True:
            if alerts_path.exists():
                with open(alerts_path, "r") as f:
                    f.seek(last_pos)
                    new_lines = f.readlines()
                    last_pos = f.tell()

                for line in new_lines:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        alert = json.loads(line)
                        frame = alert_to_frame_dict(alert)
                        window_frames.append(frame)
                    except json.JSONDecodeError:
                        continue

            if networks_path.exists():
                try:
                    with open(networks_path, "r") as f:
                        networks = json.loads(f.read())
                    for net in networks[:5]:
                        frame = network_to_frame_dict(net)
                        window_frames.append(frame)
                except (json.JSONDecodeError, FileNotFoundError):
                    pass

            now = time.time()
            if now - window_start >= WINDOW_SIZE_SEC and window_frames:
                result = classifier.predict_window(window_frames)

                if result["label"] != "Normal" and result["confidence"] >= ALERT_THRESHOLD:
                    print(f"[{time.strftime('%H:%M:%S')}] ALERT {result['label']:15s} "
                          f"conf={result['confidence']:.1%} "
                          f"score={result['threat_score']} "
                          f"frames={result['frame_count']} "
                          f"({result['inference_ms']:.1f}ms)")
                else:
                    sys.stdout.write(".")
                    sys.stdout.flush()

                window_frames = []
                window_start = now

            time.sleep(0.1)

    except KeyboardInterrupt:
        print("\n\n[Live] Stopped.")


def alert_to_frame_dict(alert: dict) -> dict:
    title = alert.get("title", "").lower()

    if "deauth" in title:
        fc_type, fc_subtype = 0, 12
    elif "disassoc" in title:
        fc_type, fc_subtype = 0, 10
    elif "rogue" in title or "evil twin" in title:
        fc_type, fc_subtype = 0, 8
    elif "karma" in title:
        fc_type, fc_subtype = 0, 5
    elif "probe" in title:
        fc_type, fc_subtype = 0, 4
    elif "sequence" in title or "spoof" in title:
        fc_type, fc_subtype = 0, 8
    else:
        fc_type, fc_subtype = 0, 0

    return {
        "fc_type": fc_type,
        "fc_subtype": fc_subtype,
        "dst": "ff:ff:ff:ff:ff:ff",
        "src": "00:00:00:00:00:00",
        "rssi": -60,
        "frame_length": 86,
        "duration": 0,
        "protected": 0,
        "retry": 0,
        "reason_code": 7 if fc_subtype in (10, 12) else 0,
        "seq_num": 0,
        "inter_frame_time": 0.001,
        "timestamp": time.time(),
    }


def network_to_frame_dict(network: dict) -> dict:
    return {
        "fc_type": 0,
        "fc_subtype": 8,
        "dst": "ff:ff:ff:ff:ff:ff",
        "src": network.get("bssid", "00:00:00:00:00:00"),
        "rssi": network.get("rssi", -70),
        "frame_length": 342,
        "duration": 0,
        "protected": 0,
        "retry": 0,
        "reason_code": 0,
        "seq_num": 0,
        "inter_frame_time": 0.1,
        "timestamp": time.time(),
    }


def export_onnx():
    print("\n" + "=" * 70)
    print("ONNX EXPORT - For Rust Backend Integration")
    print("=" * 70 + "\n")

    try:
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType
    except ImportError:
        print("[ERROR] skl2onnx not installed. Install: pip install skl2onnx")
        print("\n  Alternative Rust integration options:")
        print("  1. tract crate (ONNX runtime for Rust)")
        print("  2. smartcore crate (native Rust ML)")
        print("  3. linfa crate (Rust ML framework)")
        print("  4. Python subprocess pipe (simplest for MVP)")
        return

    model = joblib.load(MODEL_PATH)
    n_features = len(FEATURE_NAMES_PATH.read_text().strip().split("\n"))

    initial_type = [("float_input", FloatTensorType([None, n_features]))]
    onnx_model = convert_sklearn(model, initial_types=initial_type)

    onnx_path = OUTPUT_DIR / "widps_model.onnx"
    with open(onnx_path, "wb") as f:
        f.write(onnx_model.SerializeToString())

    print(f"[Saved] {onnx_path}")
    print(f"[Info]  Input shape: (batch, {n_features})")
    print(f"[Info]  Output: class label + probabilities")


def _emit_results(results: list[dict], out_lock: threading.Lock) -> None:
    if not results:
        return
    # Emit all non-Normal windows plus at most one Normal heartbeat so Rust sees active BSSIDs.
    emitted = [r for r in results if r["label"] != "Normal"]
    if not emitted:
        emitted = [max(results, key=lambda r: r["frame_count"])]
    with out_lock:
        for result in emitted:
            sys.stdout.write(json.dumps(result) + "\n")
        sys.stdout.flush()


def stdin_mode():
    classifier = WIDPSClassifier()
    out_lock = threading.Lock()
    stop_event = threading.Event()

    def idle_flusher():
        while not stop_event.wait(0.25):
            _emit_results(classifier.flush_if_idle(1.05), out_lock)

    threading.Thread(target=idle_flusher, name="widps-ml-flusher", daemon=True).start()
    sys.stderr.write("[stdin] Ready. Send frame JSON per line.\n")
    sys.stderr.flush()

    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue

            try:
                frame = json.loads(line)
            except json.JSONDecodeError:
                continue

            if isinstance(frame, dict) and frame.get("__cmd") == "reload":
                _emit_results(classifier.flush_window(), out_lock)
                try:
                    classifier.reload()
                except Exception as e:
                    sys.stderr.write(f"[Model-error] Hot-reload failed: {e}\n")
                    sys.stderr.flush()
                continue

            _emit_results(classifier.process_frame_grouped(frame), out_lock)
    finally:
        stop_event.set()
        _emit_results(classifier.flush_window(), out_lock)


def benchmark():
    print("\n" + "=" * 70)
    print("BENCHMARK MODE")
    print("=" * 70 + "\n")

    classifier = WIDPSClassifier()

    n_windows = 100
    print(f"[Bench] Generating {n_windows} synthetic windows...")

    windows = []
    for _ in range(n_windows):
        n_frames = np.random.randint(50, 200)
        frames = []
        for i in range(n_frames):
            frames.append({
                "fc_type": np.random.choice([0, 1, 2]),
                "fc_subtype": np.random.choice([0, 4, 5, 8, 10, 12]),
                "dst": np.random.choice(["ff:ff:ff:ff:ff:ff", "aa:bb:cc:dd:ee:ff"]),
                "src": f"{np.random.randint(0,255):02x}:00:00:00:00:00",
                "rssi": np.random.randint(-90, -30),
                "frame_length": np.random.randint(50, 500),
                "duration": np.random.randint(0, 1000),
                "protected": np.random.choice([0, 1]),
                "retry": np.random.choice([0, 1]),
                "reason_code": np.random.choice([0, 0, 0, 7]),
                "seq_num": np.random.randint(0, 4096),
                "inter_frame_time": np.random.exponential(0.001),
                "timestamp": time.time() + i * 0.001,
            })
        windows.append(frames)

    print(f"[Bench] Running inference on {n_windows} windows...")
    t0 = time.perf_counter()

    for window in windows:
        classifier.predict_window(window)

    total_time = time.perf_counter() - t0
    avg_ms = (total_time / n_windows) * 1000

    print(f"\n[Results]")
    print(f"  Total time:      {total_time:.2f}s")
    print(f"  Avg per window:  {avg_ms:.2f} ms")
    print(f"  Throughput:      {n_windows / total_time:.0f} windows/sec")
    print(f"  Frame rate:      {sum(len(w) for w in windows) / total_time:.0f} frames/sec")


def main():
    parser = argparse.ArgumentParser(description="WIDPS ML Inference Engine")
    parser.add_argument("--simulate", action="store_true", help="Simulate inference on test data")
    parser.add_argument("--live", action="store_true", help="Live inference from backend output files")
    parser.add_argument("--stdin", action="store_true", help="Read frames from stdin (Rust pipe integration)")
    parser.add_argument("--export-onnx", action="store_true", help="Export model to ONNX format")
    parser.add_argument("--benchmark", action="store_true", help="Benchmark inference throughput")
    parser.add_argument("--evaluate-json", action="store_true", help="Evaluate on test set and output JSON confusion matrix")

    args = parser.parse_args()

    if not MODEL_PATH.exists():
        print(f"[ERROR] Model not found at {MODEL_PATH}")
        print("        Run first: python ml/legacy/train_model.py")
        sys.exit(1)

    if args.stdin:
        stdin_mode()
    elif args.export_onnx:
        export_onnx()
    elif args.benchmark:
        benchmark()
    elif args.evaluate_json:
        evaluate_json()
    elif args.live:
        live_inference()
    else:
        simulate_inference()


if __name__ == "__main__":
    main()
