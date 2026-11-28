"""Paper experiments for the management-frame model: ablation, split seeds, SHAP, Isolation Forest, latency.

Reads ml/output_mgmt/ (from extract_mgmt_features.py) and writes ml/output_mgmt/paper_results_mgmt.json.
Run from the repository root: ml/.venv/bin/python ml/mgmt_experiments.py
"""

import json
import platform
import subprocess
import time
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")

OUT = Path("ml/output_mgmt")
SEED = 42
SPLIT_SEEDS = list(range(10))
TEST_FILE_FRACTION = 0.30
META = ("label", "label_name", "file", "folder")
RF_PARAMS = dict(n_estimators=150, max_depth=15, min_samples_leaf=5, min_samples_split=10,
                 class_weight="balanced", n_jobs=-1, random_state=SEED)


def rf(**over):
    return RandomForestClassifier(**{**RF_PARAMS, **over})


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def main():
    tr = pd.read_csv(OUT / "features_train.csv")
    te = pd.read_csv(OUT / "features_test.csv")
    feats = [c for c in tr.columns if c not in META]
    stat = [c for c in feats if not c.startswith("tfidf_")]
    tfidf = [c for c in feats if c.startswith("tfidf_")]
    le = joblib.load(OUT / "label_encoder.joblib")
    names = list(le.classes_)
    res = {"environment": {
        "cpu": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "unknown"),
        "machine": platform.machine(), "python": platform.python_version(),
        "git_commit": subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip(),
        "note": "Development workstation (x86_64), not a Raspberry Pi 5.",
    }}

    # 1. dataset distribution and main model
    log("dataset distribution and main model")
    full = pd.concat([tr, te], ignore_index=True)
    res["dataset"] = {
        "train_windows": len(tr), "test_windows": len(te), "total_windows": len(full),
        "train_files": int(tr["file"].nunique()), "test_files": int(te["file"].nunique()),
        "n_features": len(feats), "n_statistical": len(stat), "n_tfidf": len(tfidf),
        "per_class": {n: {"train": int((tr["label_name"] == n).sum()), "test": int((te["label_name"] == n).sum()),
                          "total": int((full["label_name"] == n).sum())} for n in names},
    }
    model = rf().fit(tr[feats].values, tr["label"].values)
    yp = model.predict(te[feats].values)
    yt = te["label"].values
    rep = classification_report(yt, yp, target_names=names, output_dict=True, zero_division=0)
    res["classification"] = {
        "accuracy": accuracy_score(yt, yp), "f1_macro": f1_score(yt, yp, average="macro"),
        "f1_weighted": f1_score(yt, yp, average="weighted"),
        "per_class": {n: {"precision": rep[n]["precision"], "recall": rep[n]["recall"], "f1": rep[n]["f1-score"],
                          "support": int(rep[n]["support"])} for n in names},
    }
    res["confusion_matrix"] = {"labels": names, "matrix": confusion_matrix(yt, yp).tolist()}
    log(f"  accuracy {res['classification']['accuracy']:.4f} macro F1 {res['classification']['f1_macro']:.4f}")

    # 2. ablation
    log("ablation")
    abl = {}
    for key, cols in [("statistical_only", stat), ("tfidf_only", tfidf), ("combined", feats)]:
        m = rf().fit(tr[cols].values, tr["label"].values)
        p = m.predict(te[cols].values)
        abl[key] = {"n_features": len(cols), "accuracy": accuracy_score(yt, p),
                    "f1_macro": f1_score(yt, p, average="macro"), "f1_weighted": f1_score(yt, p, average="weighted")}
        log(f"  {key:17s} acc {abl[key]['accuracy']:.4f} f1m {abl[key]['f1_macro']:.4f}")
    res["ablation"] = abl

    # 3. different file splits (whole files to train or test, 30% of files per folder)
    log(f"file-split seeds {SPLIT_SEEDS}")
    runs = []
    folders = {f: sorted(full[full["folder"] == f]["file"].unique()) for f in full["folder"].unique()}
    for s in SPLIT_SEEDS:
        rng = np.random.default_rng(s)
        test_files = set()
        for folder, files in sorted(folders.items()):
            order = rng.permutation(len(files))
            n_test = max(1, int(round(len(files) * TEST_FILE_FRACTION)))
            test_files.update(files[i] for i in order[:n_test])
        mask = full["file"].isin(test_files).to_numpy()
        a, b = full[~mask], full[mask]
        m = rf().fit(a[feats].values, a["label"].values)
        p = m.predict(b[feats].values)
        per_f1 = f1_score(b["label"].values, p, average=None, labels=list(range(len(names))), zero_division=0)
        runs.append({"seed": s, "train_windows": len(a), "test_windows": len(b),
                     "accuracy": accuracy_score(b["label"].values, p), "f1_macro": f1_score(b["label"].values, p, average="macro"),
                     "f1_per_class": {n: float(v) for n, v in zip(names, per_f1)}})
        log(f"  seed {s}: acc {runs[-1]['accuracy']:.4f} f1m {runs[-1]['f1_macro']:.4f}")
    accs = np.array([r["accuracy"] for r in runs])
    f1s = np.array([r["f1_macro"] for r in runs])
    res["split_seeds"] = {
        "runs": runs, "accuracy_mean": float(accs.mean()), "accuracy_std": float(accs.std()),
        "accuracy_min": float(accs.min()), "accuracy_max": float(accs.max()),
        "f1_macro_mean": float(f1s.mean()), "f1_macro_std": float(f1s.std()),
        "f1_macro_min": float(f1s.min()), "f1_macro_max": float(f1s.max()),
        "caveat": "TF-IDF vocabulary was fitted on the seed-42 training files, so splits with other seeds share that vocabulary.",
    }

    # 4. Isolation Forest (trained on Normal training windows only, as in ml/isolation_forest.py)
    log("isolation forest")
    normal_tr = tr[tr["label_name"] == "Normal"][feats].values
    scaler = StandardScaler().fit(normal_tr)
    iforest = IsolationForest(n_estimators=150, contamination=0.05, random_state=SEED, n_jobs=-1).fit(scaler.transform(normal_tr))
    xs = scaler.transform(te[feats].values)
    flagged = iforest.predict(xs) == -1
    score = -iforest.decision_function(xs)
    is_attack = (te["label_name"] != "Normal").to_numpy()
    rf_normal = (yp == names.index("Normal"))
    ifr = {"n_train_normal": len(normal_tr), "contamination": 0.05, "n_estimators": 150,
           "false_positive_rate_on_normal": float(flagged[~is_attack].mean()),
           "roc_auc_normal_vs_attack": float(roc_auc_score(is_attack, score)),
           "detection_rate_per_class": {}}
    for n in names:
        if n == "Normal":
            continue
        sel = (te["label_name"] == n).to_numpy()
        ifr["detection_rate_per_class"][n] = {"windows": int(sel.sum()), "flagged": int(flagged[sel].sum()),
                                              "rate": float(flagged[sel].mean())}
    ifr["attack_windows_rf_called_normal"] = int((is_attack & rf_normal).sum())
    ifr["of_those_if_flagged"] = int((is_attack & rf_normal & flagged).sum())
    ifr["normal_windows_if_flagged"] = int((~is_attack & flagged).sum())
    ifr["normal_windows"] = int((~is_attack).sum())
    res["isolation_forest"] = ifr
    log(f"  FPR on normal {ifr['false_positive_rate_on_normal']:.3f}, AUC {ifr['roc_auc_normal_vs_attack']:.3f}")
    for n, v in ifr["detection_rate_per_class"].items():
        log(f"  {n:13s} flagged {v['flagged']}/{v['windows']} = {v['rate']:.3f}")

    # 5. latency (this machine)
    log("latency")
    X = te[feats].values.astype(np.float64)
    rng = np.random.default_rng(SEED)
    rows = rng.integers(0, len(X), size=300)

    def timeit(fn, warm=20, reps=300):
        for i in range(warm):
            fn(X[rows[i % len(rows)]].reshape(1, -1))
        ts = []
        for i in range(reps):
            x = X[rows[i]].reshape(1, -1)
            t0 = time.perf_counter()
            fn(x)
            ts.append((time.perf_counter() - t0) * 1000.0)
        t = np.array(ts)
        return {"mean_ms": float(t.mean()), "median_ms": float(np.median(t)), "p95_ms": float(np.percentile(t, 95)), "runs": reps}

    lat = {}
    lat["sklearn_predict_n_jobs_minus1"] = timeit(model.predict)
    lat["sklearn_predict_proba_n_jobs_minus1"] = timeit(model.predict_proba)
    model.set_params(n_jobs=1)
    lat["sklearn_predict_n_jobs_1"] = timeit(model.predict)
    lat["sklearn_predict_proba_n_jobs_1"] = timeit(model.predict_proba)
    model.set_params(n_jobs=-1)
    try:
        import onnxruntime as ort
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType

        onx = convert_sklearn(model, initial_types=[("input", FloatTensorType([None, len(feats)]))], options={id(model): {"zipmap": False}})
        blob = onx.SerializeToString()
        so = ort.SessionOptions()
        so.intra_op_num_threads = 1
        sess = ort.InferenceSession(blob, so, providers=["CPUExecutionProvider"])
        inp = sess.get_inputs()[0].name
        Xf = X.astype(np.float32)
        match = float((sess.run(None, {inp: Xf})[0] == model.predict(X)).mean())
        lat["onnx_runtime_1_thread"] = timeit(lambda x: sess.run(None, {inp: x.astype(np.float32)}))
        res["onnx"] = {"size_bytes": len(blob), "size_kb": round(len(blob) / 1024, 1), "label_agreement_with_sklearn": match}
    except Exception as e:  # noqa
        res["onnx"] = {"error": repr(e)}
    res["model_sizes"] = {"model_rf.joblib_kb": round((OUT / "model_rf.joblib").stat().st_size / 1024, 1)} if (OUT / "model_rf.joblib").exists() else {}
    res["latency"] = lat
    for k, v in lat.items():
        log(f"  {k:40s} mean {v['mean_ms']:.3f} ms  median {v['median_ms']:.3f}  p95 {v['p95_ms']:.3f}")

    # 6. SHAP
    log("shap (this takes a few minutes)")
    try:
        import shap

        sv = shap.TreeExplainer(model).shap_values(te[feats].values, check_additivity=False)
        per_class = list(sv) if isinstance(sv, list) else [np.asarray(sv)[:, :, c] for c in range(np.asarray(sv).shape[2])]
        top = {}
        for ci, n in enumerate(names):
            ma = np.abs(per_class[ci]).mean(axis=0)
            top[n] = [{"feature": feats[j], "mean_abs_shap": float(ma[j])} for j in np.argsort(ma)[::-1][:5]]
        ti = [i for i, c in enumerate(feats) if c.startswith("tfidf_")]
        si = [i for i, c in enumerate(feats) if not c.startswith("tfidf_")]
        tot = sum(np.abs(p).mean(axis=0).sum() for p in per_class)
        res["shap"] = {"top5_per_class": top,
                       "magnitude_share_pct": {"statistical": float(100 * sum(np.abs(p).mean(axis=0)[si].sum() for p in per_class) / tot),
                                               "tfidf": float(100 * sum(np.abs(p).mean(axis=0)[ti].sum() for p in per_class) / tot)}}
        for n, v in top.items():
            log(f"  {n:13s} " + ", ".join(x["feature"] for x in v))
    except Exception as e:  # noqa
        res["shap"] = {"error": repr(e)}
        log(f"  SHAP failed: {e!r}")

    (OUT / "paper_results_mgmt.json").write_text(json.dumps(res, indent=2))
    log(f"saved {OUT / 'paper_results_mgmt.json'}")


if __name__ == "__main__":
    main()
