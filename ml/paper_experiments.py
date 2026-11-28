"""
paper_experiments.py — Reproduce ALL numbers reported in the WIDPS paper.

Produces real, verifiable results for:
  1. Classification metrics on held-out test set (accuracy, per-class P/R/F1)
  2. Confusion matrix
  3. Repeated stratified k-fold cross-validation (mean +/- std) for confidence
  4. Feature ablation: statistical-only vs TF-IDF-only vs combined
  5. SHAP TreeExplainer top-5 features per class
  6. Inference-latency benchmark (sklearn predict + per-sample timing)

Run from repo root:  ml/.venv/bin/python ml/paper_experiments.py
Writes: ml/output/paper_results.json  (machine-readable, used to rewrite the paper)
"""
import json
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import RepeatedStratifiedKFold, cross_validate

warnings.filterwarnings("ignore")

OUTPUT_DIR = Path("ml/output")
SEED = 42

RF_PARAMS = dict(
    n_estimators=150,
    max_depth=15,
    min_samples_leaf=5,
    min_samples_split=10,
    class_weight="balanced",
    n_jobs=-1,
    random_state=SEED,
)


def load():
    tr = pd.read_csv(OUTPUT_DIR / "features_train.csv")
    te = pd.read_csv(OUTPUT_DIR / "features_test.csv")
    feats = [c for c in tr.columns if c not in ("label", "label_name")]
    stat = [c for c in feats if not c.startswith("tfidf_")]
    tfidf = [c for c in feats if c.startswith("tfidf_")]
    # class index -> name
    idx2name = (
        tr[["label", "label_name"]]
        .drop_duplicates()
        .set_index("label")["label_name"]
        .to_dict()
    )
    label_names = [idx2name[i] for i in sorted(idx2name)]
    return tr, te, feats, stat, tfidf, label_names


def make_rf():
    return RandomForestClassifier(**RF_PARAMS)


def eval_on_feats(tr, te, cols, label_names):
    Xtr, ytr = tr[cols].values, tr["label"].values
    Xte, yte = te[cols].values, te["label"].values
    rf = make_rf()
    rf.fit(Xtr, ytr)
    yp = rf.predict(Xte)
    acc = accuracy_score(yte, yp)
    f1m = f1_score(yte, yp, average="macro")
    f1w = f1_score(yte, yp, average="weighted")
    return rf, yp, yte, acc, f1m, f1w


def main():
    tr, te, feats, stat, tfidf, label_names = load()
    results = {}
    results["dataset"] = {
        "train_windows": int(len(tr)),
        "test_windows": int(len(te)),
        "total_windows": int(len(tr) + len(te)),
        "n_features_total": len(feats),
        "n_features_statistical": len(stat),
        "n_features_tfidf": len(tfidf),
        "classes": label_names,
        "train_class_counts": {
            label_names[k]: int(v)
            for k, v in sorted(tr["label"].value_counts().to_dict().items())
        },
        "test_class_counts": {
            label_names[k]: int(v)
            for k, v in sorted(te["label"].value_counts().to_dict().items())
        },
    }

    # -------- 1 & 2: full model classification report + confusion matrix --------
    print("[1] Full model (120 features) ...")
    rf, yp, yte, acc, f1m, f1w = eval_on_feats(tr, te, feats, label_names)
    rep = classification_report(
        yte, yp, target_names=label_names, output_dict=True, digits=4
    )
    cm = confusion_matrix(yte, yp)
    results["classification"] = {
        "accuracy": acc,
        "f1_macro": f1m,
        "f1_weighted": f1w,
        "per_class": {
            name: {
                "precision": rep[name]["precision"],
                "recall": rep[name]["recall"],
                "f1": rep[name]["f1-score"],
                "support": int(rep[name]["support"]),
            }
            for name in label_names
        },
        "macro_avg": {
            "precision": rep["macro avg"]["precision"],
            "recall": rep["macro avg"]["recall"],
            "f1": rep["macro avg"]["f1-score"],
        },
        "weighted_avg": {
            "precision": rep["weighted avg"]["precision"],
            "recall": rep["weighted avg"]["recall"],
            "f1": rep["weighted avg"]["f1-score"],
        },
    }
    results["confusion_matrix"] = {
        "labels": label_names,
        "matrix": cm.tolist(),
    }
    print(f"    accuracy={acc:.4f}  f1_macro={f1m:.4f}  f1_weighted={f1w:.4f}")

    # -------- 3: repeated stratified k-fold CV on the full (train+test) data ----
    print("[2] Repeated 5-fold CV (3 repeats) on full data ...")
    X_all = pd.concat([tr, te], ignore_index=True)
    Xa, ya = X_all[feats].values, X_all["label"].values
    rskf = RepeatedStratifiedKFold(n_splits=5, n_repeats=3, random_state=SEED)
    # RF uses n_jobs=1 here; parallelism is at the CV level to avoid oversubscription
    cv_rf = RandomForestClassifier(**{**RF_PARAMS, "n_jobs": 1})
    cv_res = cross_validate(
        cv_rf, Xa, ya, cv=rskf,
        scoring=["accuracy", "f1_macro"], n_jobs=-1,
    )
    cv_acc = cv_res["test_accuracy"]
    cv_f1 = cv_res["test_f1_macro"]
    results["cross_validation"] = {
        "scheme": "RepeatedStratifiedKFold(5 splits x 3 repeats)",
        "n_fits": int(len(cv_acc)),
        "accuracy_mean": float(cv_acc.mean()),
        "accuracy_std": float(cv_acc.std()),
        "f1_macro_mean": float(cv_f1.mean()),
        "f1_macro_std": float(cv_f1.std()),
    }
    print(
        f"    CV acc = {cv_acc.mean():.4f} +/- {cv_acc.std():.4f} | "
        f"CV f1_macro = {cv_f1.mean():.4f} +/- {cv_f1.std():.4f}"
    )

    # -------- 4: feature ablation ------------------------------------------------
    print("[3] Feature ablation ...")
    ablation = {}
    for name, cols in [
        ("statistical_only", stat),
        ("tfidf_only", tfidf),
        ("combined", feats),
    ]:
        _, yp2, yte2, a2, fm2, fw2 = eval_on_feats(tr, te, cols, label_names)
        ablation[name] = {
            "n_features": len(cols),
            "accuracy": a2,
            "f1_macro": fm2,
            "f1_weighted": fw2,
        }
        print(f"    {name:16s} ({len(cols):3d} feats): acc={a2:.4f} f1m={fm2:.4f}")
    results["ablation"] = ablation

    # -------- 5: SHAP top-5 features per class ----------------------------------
    print("[4] SHAP TreeExplainer ...")
    try:
        import shap

        Xtr = tr[feats].values
        Xte = te[feats].values
        rf_full = make_rf()
        rf_full.fit(Xtr, tr["label"].values)
        explainer = shap.TreeExplainer(rf_full)
        sv = explainer.shap_values(Xte)
        # Normalize shape to list[per-class] of (n_samples, n_features)
        per_class = []
        if isinstance(sv, list):
            per_class = sv
        else:
            arr = np.asarray(sv)
            if arr.ndim == 3:
                # (n_samples, n_features, n_classes)
                per_class = [arr[:, :, c] for c in range(arr.shape[2])]
            else:
                per_class = [arr]
        shap_top = {}
        for ci, cname in enumerate(label_names):
            if ci >= len(per_class):
                break
            mean_abs = np.abs(per_class[ci]).mean(axis=0)
            order = np.argsort(mean_abs)[::-1][:5]
            shap_top[cname] = [
                {"feature": feats[j], "mean_abs_shap": float(mean_abs[j])}
                for j in order
            ]
            top_names = ", ".join(feats[j] for j in order)
            print(f"    {cname:14s}: {top_names}")
        # how much of total SHAP magnitude comes from tfidf vs statistical
        tfidf_idx = [i for i, c in enumerate(feats) if c.startswith("tfidf_")]
        stat_idx = [i for i, c in enumerate(feats) if not c.startswith("tfidf_")]
        total_mag = sum(np.abs(pc).mean(axis=0).sum() for pc in per_class)
        tfidf_mag = sum(np.abs(pc).mean(axis=0)[tfidf_idx].sum() for pc in per_class)
        stat_mag = sum(np.abs(pc).mean(axis=0)[stat_idx].sum() for pc in per_class)
        results["shap"] = {
            "top5_per_class": shap_top,
            "magnitude_share": {
                "statistical_pct": float(100 * stat_mag / total_mag),
                "tfidf_pct": float(100 * tfidf_mag / total_mag),
            },
        }
        print(
            f"    SHAP magnitude share: statistical={100*stat_mag/total_mag:.1f}% "
            f"tfidf={100*tfidf_mag/total_mag:.1f}%"
        )
    except Exception as e:  # noqa
        results["shap"] = {"error": repr(e)}
        print(f"    SHAP failed: {e!r}")

    # -------- 6: inference latency benchmark ------------------------------------
    print("[5] Inference latency benchmark (sklearn) ...")
    rf_bench = make_rf()
    rf_bench.fit(tr[feats].values, tr["label"].values)
    Xte = te[feats].values
    # single-window latency (predict one row at a time), repeated
    reps = 200
    rng = np.random.default_rng(SEED)
    rows = rng.integers(0, len(Xte), size=reps)
    # warmup
    for i in range(10):
        rf_bench.predict(Xte[rows[i]].reshape(1, -1))
    times = []
    for i in range(reps):
        x = Xte[rows[i]].reshape(1, -1)
        t0 = time.perf_counter()
        rf_bench.predict(x)
        times.append((time.perf_counter() - t0) * 1000.0)
    times = np.array(times)
    # batch throughput
    t0 = time.perf_counter()
    rf_bench.predict(Xte)
    batch_s = time.perf_counter() - t0
    results["benchmark"] = {
        "backend": "sklearn RandomForest.predict",
        "per_window_ms_mean": float(times.mean()),
        "per_window_ms_median": float(np.median(times)),
        "per_window_ms_p95": float(np.percentile(times, 95)),
        "windows_per_sec_single": float(1000.0 / times.mean()),
        "batch_windows_per_sec": float(len(Xte) / batch_s),
        "note": "Measured on dev workstation, not Pi 5. Pi 5 will be slower.",
    }
    print(
        f"    per-window: mean={times.mean():.3f}ms median={np.median(times):.3f}ms "
        f"=> {1000.0/times.mean():.0f} windows/sec"
    )

    # -------- model sizes --------------------------------------------------------
    sizes = {}
    for f in ["model_rf.joblib", "widps_model.onnx", "widps_model_fast.onnx",
              "model_rf_fast.joblib"]:
        p = OUTPUT_DIR / f
        if p.exists():
            sizes[f] = {"bytes": p.stat().st_size, "kb": round(p.stat().st_size / 1024, 1)}
    results["model_sizes"] = sizes

    out = OUTPUT_DIR / "paper_results.json"
    out.write_text(json.dumps(results, indent=2))
    print(f"\n[DONE] wrote {out}")


if __name__ == "__main__":
    main()
