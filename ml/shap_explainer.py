"""WIDPS SHAP Explainability Module"""

import json
import os
import re
import sys
import time
import numpy as np
import joblib
from pathlib import Path

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False
    print("[WARN] shap not installed. Run: pip install shap", file=sys.stderr)


_ML_DIR = Path(__file__).resolve().parent


def _resolve_model_dir() -> Path:
    env_dir = os.environ.get("WIDPS_MODEL_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    mgmt_dir = _ML_DIR / "output_mgmt"
    if (mgmt_dir / "model_rf.joblib").exists():
        return mgmt_dir
    return _ML_DIR / "output"


OUTPUT_DIR = _resolve_model_dir()
MODEL_PATH = OUTPUT_DIR / "model_rf.joblib"
TFIDF_PATH = OUTPUT_DIR / "tfidf_vectorizer.joblib"
LABEL_ENCODER_PATH = OUTPUT_DIR / "label_encoder.joblib"
FEATURE_NAMES_PATH = OUTPUT_DIR / "feature_names.txt"


SUBTYPE_NAMES = {
    0: "assoc request", 1: "assoc response", 2: "reassoc request", 3: "reassoc response",
    4: "probe request", 5: "probe response", 8: "beacon", 9: "ATIM", 10: "disassociation",
    11: "authentication", 12: "deauthentication", 13: "action",
}
DURATION_NAMES = {"0": "zero duration", "l": "duration <100us", "m": "duration 100-499us", "h": "duration >=500us"}
_TOKEN = re.compile(r"^t(\d+)s(\d+)_b(\d)_r(\d)_p(\d)_rt(\d)_d([0lmh])$")


def describe_token(tok: str) -> str:
    """Plain-language reading of one frame token such as t0s12_b1_r1_p0_rt0_d0."""
    m = _TOKEN.match(tok.strip().lower())
    if not m:
        return tok
    ftype, sub, bcast, reason, prot, retry, dur = m.groups()
    kind = SUBTYPE_NAMES.get(int(sub), f"subtype {sub}") if ftype == "0" else f"type {ftype} subtype {sub}"
    parts = [kind, "broadcast" if bcast == "1" else "unicast"]
    if reason == "1":
        parts.append("with reason code")
    if prot == "1":
        parts.append("protected")
    if retry == "1":
        parts.append("retry")
    parts.append(DURATION_NAMES[dur])
    return ", ".join(parts)


def describe_feature(name: str) -> str:
    """Readable name for a model feature; TF-IDF n-grams become 'A -> B'."""
    if not name.startswith("tfidf_"):
        return name.replace("_", " ")
    toks = name[len("tfidf_"):].split(" ")
    words = {1: "frame", 2: "frame pair", 3: "frame sequence"}.get(len(toks), "frames")
    return f"{words}: " + " -> ".join(describe_token(t) for t in toks)


def _extract_class_shap(shap_values, class_idx: int, n_classes: int) -> np.ndarray:
    """Normalizes TreeExplainer output across shap versions (list vs 3D/2D ndarray)."""
    if isinstance(shap_values, list):
        return np.asarray(shap_values[class_idx][0], dtype=np.float64)
    arr = np.asarray(shap_values, dtype=np.float64)
    if arr.ndim == 3 and arr.shape[2] == n_classes:
        return arr[0, :, class_idx]
    if arr.ndim == 3:
        return arr[class_idx, 0, :]
    if arr.ndim == 2:
        return arr[0]
    return arr.reshape(-1)


class ShapExplainer:
    """Wraps SHAP TreeExplainer for the WIDPS Random Forest model."""

    def __init__(self, model=None, label_encoder=None, feature_names=None, model_dir: Path | None = None):
        if not SHAP_AVAILABLE:
            raise ImportError("shap package required: pip install shap")

        out_dir = Path(model_dir) if model_dir is not None else OUTPUT_DIR
        if model is None or label_encoder is None or feature_names is None:
            from model_integrity import verify_dir
            verify_dir(out_dir)

        self.model = model if model is not None else joblib.load(out_dir / "model_rf.joblib")
        self.label_encoder = label_encoder if label_encoder is not None else joblib.load(out_dir / "label_encoder.joblib")
        self.feature_names = feature_names if feature_names is not None else (out_dir / "feature_names.txt").read_text().strip().split("\n")
        self.classes = self.label_encoder.classes_

        # TreeExplainer is fast for Random Forest (exact SHAP values)
        sys.stderr.write(f"[SHAP] Initializing TreeExplainer from {out_dir}...\n")
        self.explainer = shap.TreeExplainer(self.model)
        sys.stderr.write(f"[SHAP] Ready. Features: {len(self.feature_names)}, Classes: {self.classes.tolist()}\n")

    def explain(self, features: np.ndarray, top_k: int = 10) -> dict:
        """Compute SHAP values for a single prediction relative to the predicted class."""
        if features.ndim == 1:
            features = features.reshape(1, -1)

        t0 = time.perf_counter()

        probabilities = self.model.predict_proba(features)[0]
        pred_idx = int(np.argmax(probabilities))
        label = str(self.label_encoder.inverse_transform([self.model.classes_[pred_idx]])[0])
        confidence = float(probabilities[pred_idx])

        shap_values = self.explainer.shap_values(features, check_additivity=False)
        explain_ms = (time.perf_counter() - t0) * 1000
        n_classes = len(self.model.classes_)

        class_shap = _extract_class_shap(shap_values, pred_idx, n_classes)
        abs_shap = np.abs(class_shap)
        top_indices = np.argsort(abs_shap)[::-1][:top_k]

        top_features = []
        total_abs = float(abs_shap.sum())
        for idx in top_indices:
            idx_i = int(idx)
            feature_name = self.feature_names[idx_i] if idx_i < len(self.feature_names) else f"feature_{idx_i}"
            shap_val = float(class_shap[idx_i])
            feature_val = float(features[0, idx_i])
            contribution_pct = float(abs_shap[idx_i] / total_abs * 100) if total_abs > 0 else 0.0

            top_features.append({
                "feature": feature_name,
                "readable": describe_feature(feature_name),
                "shap_value": round(shap_val, 6),
                "feature_value": round(feature_val, 4),
                "contribution_pct": round(contribution_pct, 1),
                "direction": "supports" if shap_val > 0 else "opposes",
            })

        class_explanations = {}
        for i, cls_code in enumerate(self.model.classes_):
            cls = str(self.label_encoder.inverse_transform([cls_code])[0])
            cls_shap = _extract_class_shap(shap_values, i, n_classes)
            class_explanations[cls] = {
                "probability": round(float(probabilities[i]), 4),
                "top_3_features": [
                    {
                        "feature": self.feature_names[int(idx)] if int(idx) < len(self.feature_names) else f"feature_{int(idx)}",
                        "shap_value": round(float(cls_shap[int(idx)]), 6),
                    }
                    for idx in np.argsort(np.abs(cls_shap))[::-1][:3]
                ],
            }

        expected = self.explainer.expected_value
        if np.ndim(expected):
            base_value = float(np.asarray(expected).reshape(-1)[pred_idx])
        else:
            base_value = float(expected)

        return {
            "label": label,
            "confidence": round(confidence, 4),
            "explain_ms": round(explain_ms, 2),
            "top_features": top_features,
            "class_explanations": class_explanations,
            "base_value": round(base_value, 6),
            "total_features": len(self.feature_names),
        }

    def explain_batch(self, features_batch: np.ndarray, top_k: int = 10) -> list:
        """Explain multiple predictions at once."""
        results = []
        for i in range(features_batch.shape[0]):
            results.append(self.explain(features_batch[i:i+1], top_k))
        return results


def test_on_dataset():
    """Run SHAP explanations on test dataset samples."""
    import pandas as pd

    print("\n" + "=" * 70)
    print("WIDPS SHAP Explainability — Test Mode")
    print("=" * 70 + "\n")

    explainer = ShapExplainer()

    test_path = OUTPUT_DIR / "features_test.csv"
    if not test_path.exists():
        print(f"[ERROR] Test data not found: {test_path}")
        return

    test_df = pd.read_csv(test_path)
    meta = {"label", "label_name", "file", "folder"}
    feature_cols = [c for c in test_df.columns if c not in meta]

    print(f"[Test] Loaded {len(test_df)} test samples")
    print("[Test] Explaining 5 samples per class...\n")

    for class_name in explainer.classes:
        class_samples = test_df[test_df["label_name"] == class_name]
        if class_samples.empty:
            continue

        sample = class_samples.sample(min(5, len(class_samples)), random_state=42)
        print(f"\n{'─' * 70}")
        print(f"  Class: {class_name} ({len(class_samples)} total test samples)")
        print(f"{'─' * 70}")

        for idx, (_, row) in enumerate(sample.iterrows()):
            features = row[feature_cols].values.astype(np.float64).reshape(1, -1)
            result = explainer.explain(features, top_k=5)

            print(f"\n  Sample {idx+1}: Predicted={result['label']} "
                  f"(conf={result['confidence']:.1%}, {result['explain_ms']:.1f}ms)")
            print(f"  {'Feature':<35} {'SHAP':>10} {'Value':>10} {'Contrib':>8} {'Dir':>8}")
            print(f"  {'─' * 73}")

            for feat in result["top_features"]:
                print(f"  {feat['feature']:<35} {feat['shap_value']:>10.4f} "
                      f"{feat['feature_value']:>10.2f} {feat['contribution_pct']:>6.1f}% "
                      f"{'+' if feat['direction'] in ('supports', 'attack') else '-':>6}")


def stdin_mode():
    """Read feature vectors from stdin, output SHAP explanations as JSON."""
    explainer = ShapExplainer()
    sys.stderr.write("[SHAP-stdin] Ready. Send feature arrays as JSON per line.\n")

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            features = np.array(data["features"], dtype=np.float64)
            result = explainer.explain(features, top_k=data.get("top_k", 10))
            sys.stdout.write(json.dumps(result) + "\n")
            sys.stdout.flush()
        except Exception as e:
            sys.stderr.write(f"[SHAP-error] {e}\n")
            sys.stdout.write(json.dumps({"error": str(e)}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="WIDPS SHAP Explainability")
    parser.add_argument("--test", action="store_true", help="Test SHAP on dataset samples")
    parser.add_argument("--stdin", action="store_true", help="Read feature vectors from stdin")
    args = parser.parse_args()
    if args.stdin:
        stdin_mode()
    else:
        test_on_dataset()
