"""Regression and accuracy checks for WIDPS management-frame models & live ML pipeline."""

import json
import sys
import time
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

import inference  # noqa: E402
import shap_explainer  # noqa: E402
from model_integrity import verify_dir  # noqa: E402


class TestMlAccuracyAndPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model_dir = ML_DIR / "output_mgmt"
        if not (cls.model_dir / "model_rf.joblib").exists():
            raise unittest.SkipTest("ml/output_mgmt artifacts not present")
        cls.classifier = inference.WIDPSClassifier(enable_shap=True)

    def test_model_manifest_and_holdout_report(self):
        verify_dir(self.model_dir)
        report = json.loads((self.model_dir / "eval_report.json").read_text())
        holdout = report["holdout_unseen_files"]
        self.assertGreaterEqual(holdout["accuracy"], 0.90)
        self.assertGreaterEqual(holdout["f1_macro"], 0.80)

    def test_holdout_predictions_match_saved_accuracy(self):
        test_df = pd.read_csv(self.model_dir / "features_test.csv")
        feature_cols = [c for c in test_df.columns if c not in inference.META_COLS]
        X_test = np.nan_to_num(test_df[feature_cols].to_numpy(dtype=np.float64), nan=0.0)
        y_true = test_df["label_name"].to_numpy()

        probs = self.classifier.model.predict_proba(X_test)
        pred_indices = np.argmax(probs, axis=1)
        cls_codes = self.classifier.model.classes_[pred_indices]
        y_pred = self.classifier.label_encoder.inverse_transform(cls_codes)
        acc = float(np.mean(y_pred == y_true))
        self.assertGreaterEqual(acc, 0.93, f"Holdout accuracy regressed to {acc:.4f}")

    def test_isolation_forest_json_safe(self):
        if self.classifier.isolation_forest is None:
            self.skipTest("Isolation Forest not trained")
        vec = np.zeros((1, len(self.classifier.feature_names)), dtype=np.float64)
        res = self.classifier.isolation_forest.predict(vec)
        self.assertIsInstance(res["is_anomaly"], bool)
        encoded = json.dumps(res)
        self.assertIn("is_anomaly", encoded)

    def test_shap_explainer_outputs_readable_3d_normalized(self):
        if self.classifier.shap_explainer is None:
            self.skipTest("SHAP package not available")
        test_df = pd.read_csv(self.model_dir / "features_test.csv")
        deauth_rows = test_df[test_df["label_name"] == "Deauth_Flood"]
        self.assertFalse(deauth_rows.empty)
        feature_cols = [c for c in test_df.columns if c not in inference.META_COLS]
        vec = deauth_rows.iloc[0][feature_cols].to_numpy(dtype=np.float64).reshape(1, -1)
        exp = self.classifier.shap_explainer.explain(vec, top_k=5)
        self.assertEqual(len(exp["top_features"]), 5)
        for feat in exp["top_features"]:
            self.assertIn("readable", feat)
            self.assertIn(feat["direction"], ("supports", "opposes"))
        json.dumps(exp)

        decoded = shap_explainer.describe_feature("tfidf_t0s12_b1_r1_p0_rt0_d0")
        self.assertIn("deauthentication", decoded)
        self.assertIn("broadcast", decoded)

    def test_window_quiet_gap_does_not_mix_timestamps(self):
        bssid = "66:66:66:66:66:66"
        # Clear any prior buffer
        self.classifier.flush_window()

        base_t = 1000.0
        for i in range(12):
            res = self.classifier.process_frame_grouped({
                "fc_type": 0,
                "fc_subtype": 12,  # deauth
                "bssid": bssid,
                "src": bssid,
                "dst": "ff:ff:ff:ff:ff:ff",
                "rssi": -42,
                "frame_length": 62,
                "duration": 0,
                "protected": 0,
                "retry": 0,
                "reason_code": 7,
                "seq_num": 100 + i,
                "timestamp": base_t + i * 0.01,
            })
            self.assertEqual(res, [])

        # Quiet 10-second gap before a lone beacon arrives: must flush ONLY the 12 deauths cleanly.
        flushed = self.classifier.process_frame_grouped({
            "fc_type": 0,
            "fc_subtype": 8,  # beacon
            "bssid": "11:22:33:44:55:66",
            "src": "11:22:33:44:55:66",
            "dst": "ff:ff:ff:ff:ff:ff",
            "rssi": -68,
            "frame_length": 180,
            "duration": 0,
            "protected": 0,
            "retry": 0,
            "reason_code": 0,
            "seq_num": 1,
            "timestamp": base_t + 10.0,
        })
        self.assertEqual(len(flushed), 1)
        self.assertEqual(flushed[0]["bssid"], bssid)
        self.assertEqual(flushed[0]["frame_count"], 12)
        self.assertNotEqual(flushed[0]["label"], "Normal")
        self.assertIn("features", flushed[0])
        self.assertEqual(len(flushed[0]["features"]), 120)

        # Idle timeout flush emits the trailing beacon cleanly without waiting for another packet
        time.sleep(0.15)
        tail = self.classifier.flush_if_idle(idle_sec=0.10)
        self.assertEqual(len(tail), 1)
        self.assertEqual(tail[0]["bssid"], "11:22:33:44:55:66")

    def test_hot_reload_and_online_trainer_gates(self):
        import online_trainer
        self.assertEqual(online_trainer.RETRAIN_THRESHOLD, 10)
        self.assertLessEqual(online_trainer.MAX_RECALL_DROP, 0.05)
        self.classifier.reload()
        self.assertIsNotNone(self.classifier.model)


if __name__ == "__main__":
    unittest.main()
