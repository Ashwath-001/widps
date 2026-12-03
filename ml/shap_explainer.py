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

OUTPUT_DIR = Path(os.environ.get("WIDPS_MODEL_DIR", "ml/output"))
MODEL_PATH = OUTPUT_DIR / "model_rf.joblib"
TFIDF_PATH = OUTPUT_DIR / "tfidf_vectorizer.joblib"
LABEL_ENCODER_PATH = OUTPUT_DIR / "label_encoder.joblib"
FEATURE_NAMES_PATH = OUTPUT_DIR / "feature_names.txt"


SUBTYPE_NAMES = {0: "assoc request", 1: "assoc response", 2: "reassoc request", 3: "reassoc response",
                 4: "probe request", 5: "probe response", 8: "beacon", 9: "ATIM", 10: "disassociation",
                 11: "authentication", 12: "deauthentication", 13: "action"}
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
    """Readable name for a model feature; TF-IDF n-grams become 'A, then B'."""
    if not name.startswith("tfidf_"):
        return name.replace("_", " ")
    toks = name[len("tfidf_"):].split(" ")
    words = {1: "frame", 2: "frame pair", 3: "frame sequence"}.get(len(toks), "frames")
    return f"{words}: " + " -> ".join(describe_token(t) for t in toks)


def _class_matrix(shap_values, class_idx: int, n_classes: int):
    """SHAP values for one class and one sample, for both the list and the 3-D array output of shap."""
    if isinstance(shap_values, list):
        return np.asarray(shap_values[class_idx])[0]
    arr = np.asarray(shap_values)
    if arr.ndim == 3 and arr.shape[2] == n_classes:
        return arr[0, :, class_idx]
    if arr.ndim == 3:
        return arr[class_idx, 0, :]
    return arr[0]


class ShapExplainer:
    """Wraps SHAP TreeExplainer for the WIDPS Random Forest model."""

    def __init__(self, model=None, label_encoder=None, feature_names=None):
        if not SHAP_AVAILABLE:
            raise ImportError("shap package required: pip install shap")

        # Reuse the classifier's objects when given, so the model is loaded once.
        self.model = model if model is not None else joblib.load(MODEL_PATH)
        self.label_encoder = label_encoder if label_encoder is not None else joblib.load(LABEL_ENCODER_PATH)
        self.feature_names = feature_names if feature_names is not None else FEATURE_NAMES_PATH.read_text().strip().split("\n")
        self.classes = self.label_encoder.classes_

        sys.stderr.write("[SHAP] Initializing TreeExplainer...\n")
        self.explainer = shap.TreeExplainer(self.model)
        sys.stderr.write(f"[SHAP] Ready. Features: {len(self.feature_names)}, Classes: {self.classes.tolist()}\n")

    def explain(self, features: np.ndarray, top_k: int = 10) -> dict:
        """SHAP attributions for one window, relative to the predicted class."""
        if features.ndim == 1:
            features = features.reshape(1, -1)

        t0 = time.perf_counter()
        probabilities = self.model.predict_proba(features)[0]
        pred_idx = int(np.argmax(probabilities))
        label = self.label_encoder.inverse_transform([self.model.classes_[pred_idx]])[0]
        confidence = float(probabilities[pred_idx])
        shap_values = self.explainer.shap_values(features, check_additivity=False)
        explain_ms = (time.perf_counter() - t0) * 1000
        n_classes = len(self.model.classes_)

        class_shap = _class_matrix(shap_values, pred_idx, n_classes)
        abs_shap = np.abs(class_shap)
        total = float(abs_shap.sum())
        top_features = []
        for idx in np.argsort(abs_shap)[::-1][:top_k]:
            name = self.feature_names[idx] if idx < len(self.feature_names) else f"feature_{idx}"
            val = float(class_shap[idx])
            top_features.append({
                "feature": name,
                "readable": describe_feature(name),
                "shap_value": round(val, 6),
                "feature_value": round(float(features[0, idx]), 4),
                "contribution_pct": round(float(abs_shap[idx]) / total * 100, 1) if total > 0 else 0.0,
                # Positive SHAP raises the probability of the predicted label.
                "direction": "supports" if val > 0 else "opposes",
            })

        class_explanations = {}
        for i, cls_code in enumerate(self.model.classes_):
            cls = self.label_encoder.inverse_transform([cls_code])[0]
            cs = _class_matrix(shap_values, i, n_classes)
            class_explanations[cls] = {
                "probability": round(float(probabilities[i]), 4),
                "top_3_features": [
                    {"feature": self.feature_names[j], "shap_value": round(float(cs[j]), 6)}
                    for j in np.argsort(np.abs(cs))[::-1][:3]
                ],
            }

        ev = self.explainer.expected_value
        base_value = float(np.asarray(ev).reshape(-1)[pred_idx]) if np.ndim(ev) else float(ev)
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
        print("        Run first: python ml/legacy/feature_extraction.py")
        return

    test_df = pd.read_csv(test_path)
    feature_cols = [c for c in test_df.columns if c not in ("label", "label_name", "file", "folder")]

    # Sample 5 from each class for demonstration
    print(f"[Test] Loaded {len(test_df)} test samples")
    print(f"[Test] Explaining 5 samples per class...\n")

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
                      f"{'+' if feat['direction'] == 'supports' else '-':>6}")

    print(f"\n\n{'=' * 70}")
    print("SHAP analysis complete.")
    print("These explanations show WHY the model made each classification decision.")
    print(f"{'=' * 70}\n")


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
    parser.add_argument("--test", action="store_true", help="Run on test dataset")
    parser.add_argument("--stdin", action="store_true", help="Read features from stdin (pipe mode)")
    args = parser.parse_args()

    if not MODEL_PATH.exists():
        print(f"[ERROR] Model not found at {MODEL_PATH}")
        print("        Run first: python ml/legacy/train_model.py")
        sys.exit(1)

    if not SHAP_AVAILABLE:
        print("[ERROR] shap package not installed.")
        print("        Install: pip install shap")
        sys.exit(1)

    if args.stdin:
        stdin_mode()
    else:
        test_on_dataset()
