"""WIDPS Online Learning — Incremental Model Retraining"""

import sys
import os
import time
import json
import sqlite3
import numpy as np
import pandas as pd
import joblib
from pathlib import Path
from datetime import datetime

try:
    from sklearn.ensemble import RandomForestClassifier, IsolationForest
    from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
    from sklearn.preprocessing import StandardScaler
except ImportError:
    print("[ERROR] scikit-learn required: pip install scikit-learn", file=sys.stderr)
    sys.exit(1)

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
IF_MODEL_PATH = OUTPUT_DIR / "isolation_forest.joblib"
IF_SCALER_PATH = OUTPUT_DIR / "if_scaler.joblib"
TRAIN_DATA_PATH = OUTPUT_DIR / "features_train.csv"
TEST_DATA_PATH = OUTPUT_DIR / "features_test.csv"
LABEL_ENCODER_PATH = OUTPUT_DIR / "label_encoder.joblib"
FEATURE_NAMES_PATH = OUTPUT_DIR / "feature_names.txt"
EVAL_REPORT_PATH = OUTPUT_DIR / "eval_report.json"
META_COLS = {"label", "label_name", "file", "folder"}


def _resolve_db_path() -> Path:
    env_db = os.environ.get("WIDPS_DB", "").strip()
    if env_db:
        return Path(env_db)
    for candidate in (Path("widps-backend/data/widps.db"), Path("data/widps.db")):
        if candidate.exists():
            return candidate
    return Path("widps-backend/data/widps.db")


DB_PATH = _resolve_db_path()

RETRAIN_THRESHOLD = 10      # Minimum confirmed samples before retraining
MIN_ACCURACY = 0.92         # Floor; also rejects >1% accuracy drop vs current model
MAX_RECALL_DROP = 0.03      # Safety guard: refuse update if key attack recall drops >3%
CONFIRMED_SAMPLE_WEIGHT = 4.0  # Weight boost for analyst-confirmed false-positive/true-positive samples
BACKUP_SUFFIX = ".backup"


def get_pending_samples() -> list:
    """Fetch confirmed but not-yet-retrained samples from SQLite."""
    if not DB_PATH.exists():
        print(f"[WARN] Database not found at {DB_PATH}")
        return []

    with sqlite3.connect(str(DB_PATH)) as conn:
        cursor = conn.execute(
            "SELECT id, timestamp, label, features FROM confirmed_samples WHERE used_in_retrain = 0"
        )
        return [
            {"id": row[0], "timestamp": row[1], "label": row[2], "features": row[3]}
            for row in cursor
        ]


def mark_samples_used(sample_ids: list):
    """Mark samples as used in retraining."""
    if not DB_PATH.exists() or not sample_ids:
        return
    with sqlite3.connect(str(DB_PATH)) as conn:
        conn.executemany(
            "UPDATE confirmed_samples SET used_in_retrain = 1 WHERE id = ?",
            [(int(sid),) for sid in sample_ids],
        )
        conn.commit()


def retrain(force: bool = False) -> bool:
    """Perform incremental retraining."""
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Checking for pending samples...")

    pending = get_pending_samples()
    print(f"  Pending confirmed samples: {len(pending)}")

    if not force and len(pending) < RETRAIN_THRESHOLD:
        print(f"  Below threshold ({RETRAIN_THRESHOLD}). Skipping retrain.")
        return False

    if len(pending) == 0 and not force:
        print("  No samples to retrain on.")
        return False

    if not TRAIN_DATA_PATH.exists():
        print(f"[ERROR] Training data not found: {TRAIN_DATA_PATH}")
        return False

    # Verify artifact checksums before loading serialized joblib objects (pickle safety).
    manifest = OUTPUT_DIR / "MODEL_SHA256SUMS"
    if manifest.exists():
        if str(_ML_DIR) not in sys.path:
            sys.path.insert(0, str(_ML_DIR))
        from model_integrity import verify_dir
        verify_dir(OUTPUT_DIR)

    print("  Loading original training data...")
    train_df = pd.read_csv(TRAIN_DATA_PATH)
    test_df = pd.read_csv(TEST_DATA_PATH)
    label_encoder = joblib.load(LABEL_ENCODER_PATH)
    feature_cols = [c for c in train_df.columns if c not in META_COLS]

    print(f"  Original training set: {len(train_df)} samples")
    print(f"  Test set: {len(test_df)} samples")

    new_rows = []
    valid_labels = set(label_encoder.classes_)

    for sample in pending:
        label = sample["label"]
        if label not in valid_labels:
            print(f"  [SKIP] Unknown label '{label}'")
            continue

        try:
            features = json.loads(sample["features"])
            if (
                isinstance(features, list)
                and len(features) == len(feature_cols)
                and all(isinstance(v, (int, float)) and not isinstance(v, bool) and np.isfinite(v) for v in features)
            ):
                row = dict(zip(feature_cols, [float(v) for v in features]))
                row["label"] = int(label_encoder.transform([label])[0])
                row["label_name"] = label
                new_rows.append(row)
            else:
                print(f"  [SKIP] Invalid feature payload (expected {len(feature_cols)} finite numbers)")
        except (json.JSONDecodeError, ValueError, TypeError) as e:
            print(f"  [SKIP] Failed to parse features: {e}")

    if not new_rows and not force:
        print("  No valid new samples after parsing.")
        return False

    print(f"  Valid new samples: {len(new_rows)}")

    # Combine original + new data with modest boost on confirmed analyst feedback
    base_weights = np.ones(len(train_df), dtype=np.float64)
    if new_rows:
        new_df = pd.DataFrame(new_rows)
        combined_df = pd.concat([train_df, new_df], ignore_index=True)
        new_weights = np.full(len(new_df), CONFIRMED_SAMPLE_WEIGHT, dtype=np.float64)
        sample_weights = np.concatenate([base_weights, new_weights])
    else:
        combined_df = train_df
        sample_weights = base_weights

    print(f"  Combined training set: {len(combined_df)} samples ({len(new_rows)} analyst-weighted)")

    # Train new model
    X_train = combined_df[feature_cols].values.astype(np.float64)
    y_train = combined_df["label"].values.astype(int)
    X_train = np.nan_to_num(X_train)

    X_test = test_df[feature_cols].values.astype(np.float64)
    y_test = test_df["label"].values.astype(int)
    X_test = np.nan_to_num(X_test)
    y_test_names = label_encoder.inverse_transform(y_test)
    all_labels = sorted(set(y_test_names) | set(label_encoder.classes_))

    baseline_acc = MIN_ACCURACY
    baseline_recalls: dict[str, float] = {}
    if MODEL_PATH.exists():
        try:
            current_model = joblib.load(MODEL_PATH)
            cur_pred = current_model.predict(X_test)
            cur_acc = accuracy_score(y_test, cur_pred)
            cur_rep = classification_report(y_test_names, label_encoder.inverse_transform(cur_pred), labels=all_labels, output_dict=True, zero_division=0)
            baseline_recalls = {lbl: float(cur_rep[lbl]["recall"]) for lbl in ("Evil_Twin", "Deauth_Flood", "Auth_Flood", "Krack") if lbl in cur_rep}
            baseline_acc = max(MIN_ACCURACY, cur_acc - 0.01)
            print(f"  Current deployed accuracy: {cur_acc:.4f} (gate >= {baseline_acc:.4f})")
        except Exception as e:
            print(f"  [WARN] Could not evaluate baseline model: {e}")

    print("  Training new Random Forest (150 trees, balanced)...")
    t0 = time.perf_counter()

    new_model = RandomForestClassifier(
        n_estimators=150,
        max_depth=15,
        min_samples_leaf=5,
        min_samples_split=10,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    new_model.fit(X_train, y_train, sample_weight=sample_weights)

    train_time = time.perf_counter() - t0
    print(f"  Training complete in {train_time:.2f}s")

    # Evaluate accuracy and per-class attack recall
    y_pred = new_model.predict(X_test)
    y_pred_names = label_encoder.inverse_transform(y_pred)
    accuracy = accuracy_score(y_test, y_pred)
    new_rep = classification_report(y_test_names, y_pred_names, labels=all_labels, output_dict=True, zero_division=0)
    print(f"  New model accuracy: {accuracy:.4f} ({accuracy*100:.2f}%)")

    # Check for accuracy or attack-recall regression
    if accuracy < baseline_acc:
        print(f"  [ABORT] Accuracy {accuracy:.4f} < gate {baseline_acc:.4f}")
        print("  Model NOT updated. New samples may contain noise.")
        return False

    for lbl, old_recall in baseline_recalls.items():
        new_recall = float(new_rep.get(lbl, {}).get("recall", 0.0))
        if new_recall + MAX_RECALL_DROP < old_recall:
            print(f"  [ABORT] {lbl} recall dropped from {old_recall:.4f} to {new_recall:.4f} (> {MAX_RECALL_DROP:.2f} drop)")
            print("  Model NOT updated. Benign samples likely overlapped attack traffic.")
            return False

    # Backup old model
    if MODEL_PATH.exists():
        backup_path = MODEL_PATH.with_suffix(MODEL_PATH.suffix + BACKUP_SUFFIX)
        joblib.dump(joblib.load(MODEL_PATH), backup_path)
        print(f"  Backed up old model to {backup_path}")

    # Deploy new model
    joblib.dump(new_model, MODEL_PATH)
    print(f"  Deployed new model to {MODEL_PATH}")

    # Refresh cached hold-out evaluation metrics while preserving existing CV/baseline metadata
    try:
        report_data = json.loads(EVAL_REPORT_PATH.read_text()) if EVAL_REPORT_PATH.exists() else {}
        report_data["holdout_unseen_files"] = {
            "accuracy": float(accuracy),
            "f1_macro": float(f1_score(y_test_names, y_pred_names, labels=all_labels, average="macro", zero_division=0)),
            "per_class": {k: new_rep[k] for k in all_labels if k in new_rep},
            "labels": all_labels,
            "confusion_matrix": confusion_matrix(y_test_names, y_pred_names, labels=all_labels).tolist(),
        }
        report_data["online_retrain_updated_at"] = datetime.now().isoformat()
        EVAL_REPORT_PATH.write_text(json.dumps(report_data, indent=2))
    except Exception as e:
        print(f"  [WARN] Failed to update eval_report.json: {e}")

    # Mark samples as used
    sample_ids = [s["id"] for s in pending]
    mark_samples_used(sample_ids)
    print(f"  Marked {len(sample_ids)} samples as retrained")

    # Also retrain Isolation Forest on the normal subset
    normal_mask = combined_df["label_name"] == "Normal"
    if normal_mask.sum() > 100:
        print("  Retraining Isolation Forest on updated normal data...")
        X_normal = combined_df[normal_mask][feature_cols].values.astype(np.float64)
        X_normal = np.nan_to_num(X_normal)

        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X_normal)

        if_model = IsolationForest(
            n_estimators=150,
            contamination=0.05,
            random_state=42,
            n_jobs=-1,
        )
        if_model.fit(X_scaled)

        joblib.dump(if_model, IF_MODEL_PATH)
        joblib.dump(scaler, IF_SCALER_PATH)
        print("  Isolation Forest updated")

    try:
        if str(_ML_DIR) not in sys.path:
            sys.path.insert(0, str(_ML_DIR))
        from model_integrity import write_manifest
        manifest_path = write_manifest(OUTPUT_DIR)
        print(f"  Updated model integrity manifest: {manifest_path}")
    except Exception as e:
        print(f"  [WARN] Failed to update MODEL_SHA256SUMS: {e}")

    print(f"\n  Online learning complete. Model improved with {len(new_rows)} new samples.")
    return True


def daemon_mode():
    """Run as a background daemon, checking for new samples periodically."""
    print("=" * 60)
    print("WIDPS Online Learning — Daemon Mode")
    print("=" * 60)
    print(f"  Checking every 60s for new confirmed samples")
    print(f"  Retrain threshold: {RETRAIN_THRESHOLD} samples")
    print(f"  Min accuracy: {MIN_ACCURACY*100:.0f}%")
    print(f"  DB path: {DB_PATH}")
    print()

    while True:
        try:
            updated = retrain()
            if updated:
                print("  [!] Model updated. Restart ML inference for changes to take effect.")
        except Exception as e:
            print(f"  [ERROR] Retrain failed: {e}", file=sys.stderr)

        time.sleep(60)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="WIDPS Online Learning")
    parser.add_argument("--retrain", action="store_true", help="Check and retrain if threshold met")
    parser.add_argument("--daemon", action="store_true", help="Run as background daemon")
    parser.add_argument("--force", action="store_true", help="Force retrain regardless of sample count")
    args = parser.parse_args()

    if args.daemon:
        daemon_mode()
    elif args.force:
        sys.exit(0 if retrain(force=True) else 2)
    elif args.retrain:
        sys.exit(0 if retrain() else 2)
    else:
        retrain()
