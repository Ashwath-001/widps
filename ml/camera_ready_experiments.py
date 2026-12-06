"""Leak-free camera-ready experiments for WIDPS (WCSC 2027 Springer LNNS revision).

Evaluates:
1. Exact dataset extraction counts (raw rows, management frames, files, windows per class).
2. 10 whole-capture-file splits with per-fold TF-IDF fitting (zero vocabulary leakage):
   - Feature ablation: Statistical (20) vs TF-IDF (100) vs Combined (120),
     with paired t-test, Wilcoxon signed-rank test, and McNemar's test on seed 42.
   - Multi-classifier comparison on identical splits (RandomForest, Compact RF,
     ExtraTrees, HistGradientBoosting, DecisionTree, LogisticRegression, MLP).
3. True Zero-Day Holdout (Leave-One-Attack-Out) evaluating Isolation Forest + RF.
4. Timing breakdown: window feature extraction vs TF-IDF vectorization vs sklearn vs ONNX.

Usage:
    ml/.venv/bin/python ml/camera_ready_experiments.py
"""

from __future__ import annotations

import json
import os
import platform
import time
import warnings
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats as sp_stats
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import extract_mgmt_features as emf  # noqa: E402

warnings.filterwarnings("ignore")
os.environ.setdefault("MPLCONFIGDIR", "/tmp/widps_mpl")

OUT_DIRS = [Path("ml/output_mgmt"), Path("widps-docs/results_mgmt")]
SEEDS = [42, 0, 1, 2, 3, 5, 6, 7, 8, 9]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


import joblib


def load_corpus_windows():
    """Load raw per-window statistical features, token strings, labels, and file metadata (single-pass + cached)."""
    cache_path = Path("ml/output_mgmt/corpus_windows_cache.joblib")
    if cache_path.exists():
        log(f"Loaded cached corpus windows from {cache_path}")
        return joblib.load(cache_path)

    rows_stats = []
    sentences: list[str] = []
    meta_records = []
    folder_stats = {}
    total_raw_rows = 0
    total_mgmt_rows = 0

    for folder, attack_label in emf.FOLDER_LABEL_MAP.items():
        t_folder = time.perf_counter()
        folder_path = emf.DATASET_BASE / folder
        files = sorted(folder_path.glob("*.csv"))
        kept_files = 0
        folder_windows = 0
        folder_attack_windows = 0
        for f in files:
            res = emf.file_to_windows(f)
            if res is None:
                continue
            stats_df, sents, attack_frac = res
            kept_files += 1
            total_mgmt_rows += int(stats_df["frame_count"].sum())
            labels = np.where(attack_frac > emf.ATTACK_FRACTION, attack_label, "Normal")
            rows_stats.append(stats_df.reset_index(drop=True))
            sentences.extend(sents)
            file_id = f"{folder}/{f.name}"
            for lab in labels:
                meta_records.append({"label_name": lab, "file": file_id, "folder": folder})
            folder_windows += len(stats_df)
            folder_attack_windows += int((labels != "Normal").sum())

        folder_stats[folder] = {
            "mapped_class": attack_label,
            "files_total": len(files),
            "files_with_mgmt_windows": kept_files,
            "windows": folder_windows,
            "attack_windows": folder_attack_windows,
        }
        log(f"  folder {folder:12s}: {kept_files}/{len(files)} files, {folder_windows} windows ({time.perf_counter() - t_folder:.1f}s)")

    stats_all = pd.concat(rows_stats, ignore_index=True).replace([np.inf, -np.inf], 0.0).fillna(0.0)
    meta_df = pd.DataFrame(meta_records)
    corpus = {
        "stats_df": stats_all,
        "sentences": sentences,
        "meta_df": meta_df,
        "folder_stats": folder_stats,
        "total_raw_rows": total_raw_rows,
        "total_mgmt_rows": total_mgmt_rows,
    }
    joblib.dump(corpus, cache_path)
    log(f"Cached corpus windows to {cache_path}")
    return corpus


def make_file_split_mask(meta_df: pd.DataFrame, seed: int) -> np.ndarray:
    """Split whole capture files per AWID3 folder into test (30%) vs train (70%)."""
    rng = np.random.default_rng(seed)
    test_files = set()
    for folder in emf.FOLDER_LABEL_MAP:
        files = sorted(meta_df.loc[meta_df["folder"] == folder, "file"].unique())
        if len(files) <= 1:
            continue
        order = rng.permutation(len(files))
        n_test = max(1, int(round(len(files) * emf.TEST_FILE_FRACTION)))
        test_files.update(files[idx] for idx in order[:n_test])
    return meta_df["file"].isin(test_files).to_numpy()


def fit_tfidf_split(sentences: list[str], train_mask: np.ndarray):
    """Fit TF-IDF strictly on training capture windows and transform train/test."""
    vec = TfidfVectorizer(
        ngram_range=emf.TFIDF_NGRAM_RANGE,
        max_features=emf.TFIDF_MAX_FEATURES,
        analyzer="word",
        sublinear_tf=True,
        dtype=np.float32,
    )
    train_sents = [s for s, m in zip(sentences, train_mask) if m]
    test_sents = [s for s, m in zip(sentences, train_mask) if not m]
    X_tfidf_tr = vec.fit_transform(train_sents).toarray()
    X_tfidf_te = vec.transform(test_sents).toarray()
    tfidf_names = [f"tfidf_{x}" for x in vec.get_feature_names_out()]
    return vec, X_tfidf_tr, X_tfidf_te, tfidf_names


def build_classifiers(seed: int):
    """Diverse supervised classifiers evaluated on the exact same leak-free splits."""
    return {
        "RandomForest_150": lambda: RandomForestClassifier(
            n_estimators=150,
            max_depth=15,
            min_samples_leaf=5,
            min_samples_split=10,
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed,
        ),
        "RandomForest_Compact_30": lambda: RandomForestClassifier(
            n_estimators=30,
            max_depth=10,
            min_samples_leaf=5,
            min_samples_split=2,
            class_weight="balanced",
            n_jobs=1,
            random_state=seed,
        ),
        "ExtraTrees_150": lambda: ExtraTreesClassifier(
            n_estimators=150,
            max_depth=15,
            min_samples_leaf=5,
            min_samples_split=10,
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed,
        ),
        "HistGradientBoosting": lambda: HistGradientBoostingClassifier(
            max_iter=150,
            max_depth=8,
            learning_rate=0.08,
            class_weight="balanced",
            random_state=seed,
        ),
        "DecisionTree_15": lambda: DecisionTreeClassifier(
            max_depth=15,
            min_samples_leaf=5,
            class_weight="balanced",
            random_state=seed,
        ),
        "LogisticRegression": lambda: make_pipeline(
            StandardScaler(),
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=seed,
            ),
        ),
        "MLP_64_32": lambda: make_pipeline(
            StandardScaler(),
            MLPClassifier(
                hidden_layer_sizes=(64, 32),
                max_iter=300,
                early_stopping=True,
                random_state=seed,
            ),
        ),
    }


def mcnemar_exact(y_true: np.ndarray, pred_a: np.ndarray, pred_b: np.ndarray) -> dict:
    """Compute exact two-sided McNemar test comparing two classifiers' correctness."""
    ok_a = pred_a == y_true
    ok_b = pred_b == y_true
    b = int(np.sum(ok_a & ~ok_b))   # A right, B wrong
    c = int(np.sum(~ok_a & ok_b))   # A wrong, B right
    n_disc = b + c
    p_val = float(sp_stats.binomtest(min(b, c), n=n_disc, p=0.5, alternative="two-sided").pvalue) if n_disc > 0 else 1.0
    return {"a_right_b_wrong": b, "a_wrong_b_right": c, "discordant": n_disc, "exact_p_value": p_val}


def paired_significance(vals_a: list[float], vals_b: list[float]) -> dict:
    """Paired t-test and Wilcoxon signed-rank across multi-seed runs."""
    a = np.asarray(vals_a, dtype=float)
    b = np.asarray(vals_b, dtype=float)
    diff = a - b
    t_stat, t_p = sp_stats.ttest_rel(a, b)
    if np.allclose(diff, 0.0):
        w_stat, w_p = 0.0, 1.0
    else:
        w_res = sp_stats.wilcoxon(a, b, zero_method="wilcox")
        w_stat, w_p = float(w_res.statistic), float(w_res.pvalue)
    return {
        "mean_diff_a_minus_b": float(diff.mean()),
        "std_diff": float(diff.std(ddof=1)) if len(diff) > 1 else 0.0,
        "paired_t_stat": float(t_stat) if np.isfinite(t_stat) else 0.0,
        "paired_t_p": float(t_p) if np.isfinite(t_p) else 1.0,
        "wilcoxon_stat": w_stat,
        "wilcoxon_p": w_p,
    }


def time_fn(fn, rows: np.ndarray, warm: int = 20, reps: int = 300) -> dict:
    rng = np.random.default_rng(42)
    idx = rng.integers(0, len(rows), size=reps)
    for i in range(warm):
        fn(rows[idx[i % len(idx)]].reshape(1, -1))
    ts = []
    for i in idx:
        x = rows[i].reshape(1, -1)
        t0 = time.perf_counter()
        fn(x)
        ts.append((time.perf_counter() - t0) * 1000.0)
    arr = np.asarray(ts)
    return {
        "mean_ms": float(arr.mean()),
        "median_ms": float(np.median(arr)),
        "p95_ms": float(np.percentile(arr, 95)),
        "runs": reps,
    }


def main():
    log("Loading AWID3 management-frame corpus...")
    corpus = load_corpus_windows()
    stats_df = corpus["stats_df"]
    sentences = corpus["sentences"]
    meta_df = corpus["meta_df"]

    le = LabelEncoder().fit(meta_df["label_name"])
    y_all = le.transform(meta_df["label_name"])
    class_names = list(le.classes_)

    X_stat_all = stats_df.to_numpy(dtype=np.float64)

    res = {
        "environment": {
            "cpu": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), platform.processor()),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "dataset": {
            "total_raw_labeled_frames": corpus["total_raw_rows"],
            "total_management_frames": corpus["total_mgmt_rows"],
            "management_fraction_pct": round(100.0 * corpus["total_mgmt_rows"] / max(1, corpus["total_raw_rows"]), 2),
            "total_windows": int(len(meta_df)),
            "window_sec": emf.WINDOW_SEC,
            "attack_fraction_threshold": emf.ATTACK_FRACTION,
            "test_file_fraction": emf.TEST_FILE_FRACTION,
            "total_files": int(meta_df["file"].nunique()),
            "folders": corpus["folder_stats"],
            "class_counts_total": {k: int(v) for k, v in Counter(meta_df["label_name"]).items()},
        },
    }
    log(
        f"Loaded {res['dataset']['total_windows']} windows from {res['dataset']['total_files']} files "
        f"({res['dataset']['total_management_frames']:,} mgmt frames / {res['dataset']['total_raw_labeled_frames']:,} raw frames)"
    )

    # 1. Clean 10-seed file splits: Ablation (Statistical vs TF-IDF vs Combined) + Multi-Classifier Comparison
    ablation_runs = {k: [] for k in ("statistical_only", "tfidf_only", "combined")}
    clf_runs_combined = {name: [] for name in build_classifiers(42)}
    clf_runs_stat = {name: [] for name in build_classifiers(42)}

    canonical_details = {}

    for seed in SEEDS:
        test_mask = make_file_split_mask(meta_df, seed)
        train_mask = ~test_mask
        y_tr, y_te = y_all[train_mask], y_all[test_mask]

        vec, X_tf_tr, X_tf_te, tfidf_names = fit_tfidf_split(sentences, train_mask)
        X_st_tr, X_st_te = X_stat_all[train_mask], X_stat_all[test_mask]
        X_cb_tr = np.hstack([X_st_tr, X_tf_tr])
        X_cb_te = np.hstack([X_st_te, X_tf_te])

        # Feature ablation with canonical RF_150
        preds_by_group = {}
        for grp, Xtr, Xte in [
            ("statistical_only", X_st_tr, X_st_te),
            ("tfidf_only", X_tf_tr, X_tf_te),
            ("combined", X_cb_tr, X_cb_te),
        ]:
            m = RandomForestClassifier(
                n_estimators=150,
                max_depth=15,
                min_samples_leaf=5,
                min_samples_split=10,
                class_weight="balanced",
                n_jobs=-1,
                random_state=42,
            ).fit(Xtr, y_tr)
            p = m.predict(Xte)
            preds_by_group[grp] = p
            ablation_runs[grp].append({
                "seed": seed,
                "train_windows": int(len(y_tr)),
                "test_windows": int(len(y_te)),
                "accuracy": float(accuracy_score(y_te, p)),
                "f1_macro": float(f1_score(y_te, p, average="macro", zero_division=0)),
                "f1_weighted": float(f1_score(y_te, p, average="weighted", zero_division=0)),
            })

        # Same-split classifier comparison (combined 120 + statistical 20)
        clfs = build_classifiers(42)
        for name, factory in clfs.items():
            mc = factory().fit(X_cb_tr, y_tr)
            pc = mc.predict(X_cb_te)
            clf_runs_combined[name].append({
                "seed": seed,
                "accuracy": float(accuracy_score(y_te, pc)),
                "f1_macro": float(f1_score(y_te, pc, average="macro", zero_division=0)),
            })

            ms = factory().fit(X_st_tr, y_tr)
            ps = ms.predict(X_st_te)
            clf_runs_stat[name].append({
                "seed": seed,
                "accuracy": float(accuracy_score(y_te, ps)),
                "f1_macro": float(f1_score(y_te, ps, average="macro", zero_division=0)),
            })

        if seed == 42:
            # Canonical split detailed report + confusion matrix + McNemar + ONNX timing
            m_full = RandomForestClassifier(
                n_estimators=150, max_depth=15, min_samples_leaf=5, min_samples_split=10,
                class_weight="balanced", n_jobs=-1, random_state=42,
            ).fit(X_cb_tr, y_tr)
            m_comp = RandomForestClassifier(
                n_estimators=30, max_depth=10, min_samples_leaf=5, min_samples_split=2,
                class_weight="balanced", n_jobs=1, random_state=42,
            ).fit(X_cb_tr, y_tr)
            m_stat = RandomForestClassifier(
                n_estimators=150, max_depth=15, min_samples_leaf=5, min_samples_split=10,
                class_weight="balanced", n_jobs=-1, random_state=42,
            ).fit(X_st_tr, y_tr)

            p_full = m_full.predict(X_cb_te)
            p_comp = m_comp.predict(X_cb_te)
            p_stat = m_stat.predict(X_st_te)
            rep_full = classification_report(y_te, p_full, target_names=class_names, output_dict=True, zero_division=0)
            rep_stat = classification_report(y_te, p_stat, target_names=class_names, output_dict=True, zero_division=0)

            canonical_details = {
                "train_windows": int(len(y_tr)),
                "test_windows": int(len(y_te)),
                "train_files": int(meta_df.loc[train_mask, "file"].nunique()),
                "test_files": int(meta_df.loc[test_mask, "file"].nunique()),
                "combined_120": {
                    "accuracy": float(accuracy_score(y_te, p_full)),
                    "f1_macro": float(f1_score(y_te, p_full, average="macro")),
                    "f1_weighted": float(f1_score(y_te, p_full, average="weighted")),
                    "per_class": {c: rep_full[c] for c in class_names},
                    "confusion_matrix": confusion_matrix(y_te, p_full).tolist(),
                },
                "statistical_20": {
                    "accuracy": float(accuracy_score(y_te, p_stat)),
                    "f1_macro": float(f1_score(y_te, p_stat, average="macro")),
                    "f1_weighted": float(f1_score(y_te, p_stat, average="weighted")),
                    "per_class": {c: rep_stat[c] for c in class_names},
                    "confusion_matrix": confusion_matrix(y_te, p_stat).tolist(),
                },
                "compact_rf_30": {
                    "accuracy": float(accuracy_score(y_te, p_comp)),
                    "f1_macro": float(f1_score(y_te, p_comp, average="macro")),
                    "f1_weighted": float(f1_score(y_te, p_comp, average="weighted")),
                },
                "mcnemar_stat20_vs_combined120": mcnemar_exact(y_te, p_stat, p_full),
                "class_names": class_names,
            }

            # Timing breakdown on x86_64 host
            import onnxruntime as ort
            from skl2onnx import convert_sklearn
            from skl2onnx.common.data_types import FloatTensorType

            timing = {}
            for label, mod in [("rf_150_combined120", m_full), ("rf_30_compact120", m_comp)]:
                onx = convert_sklearn(
                    mod,
                    initial_types=[("input", FloatTensorType([None, X_cb_te.shape[1]]))],
                    options={id(mod): {"zipmap": False}},
                )
                blob = onx.SerializeToString()
                so = ort.SessionOptions()
                so.intra_op_num_threads = 1
                sess = ort.InferenceSession(blob, so, providers=["CPUExecutionProvider"])
                inp = sess.get_inputs()[0].name
                mod_1 = mod.set_params(n_jobs=1)
                timing[label] = {
                    "onnx_size_kb": round(len(blob) / 1024.0, 1),
                    "sklearn_n_jobs_1": time_fn(mod_1.predict_proba, X_cb_te),
                    "onnx_1_thread": time_fn(lambda x, s=sess, n=inp: s.run(None, {n: x.astype(np.float32)}), X_cb_te),
                }

            # End-to-end window TF-IDF transform timing
            test_sents_list = [s for s, m in zip(sentences, test_mask) if m]
            rng = np.random.default_rng(42)
            sample_idx = rng.integers(0, len(test_sents_list), size=300)
            tf_times = []
            for idx_s in sample_idx:
                s_one = [test_sents_list[idx_s]]
                t0 = time.perf_counter()
                vec.transform(s_one).toarray()
                tf_times.append((time.perf_counter() - t0) * 1000.0)
            tf_arr = np.asarray(tf_times)
            timing["tfidf_transform_per_window"] = {
                "mean_ms": float(tf_arr.mean()),
                "median_ms": float(np.median(tf_arr)),
                "p95_ms": float(np.percentile(tf_arr, 95)),
            }

            # Real file feature extraction timing (sample 20 test capture files)
            sample_files = sorted(meta_df.loc[test_mask, "file"].unique())[:20]
            ext_times = []
            ext_windows = 0
            for rel in sample_files:
                t0 = time.perf_counter()
                out_ext = emf.file_to_windows(emf.DATASET_BASE / rel)
                dt = (time.perf_counter() - t0) * 1000.0
                if out_ext is not None:
                    ext_times.append(dt)
                    ext_windows += len(out_ext[0])
            timing["feature_extraction_awid3_csv"] = {
                "files_benchmarked": len(ext_times),
                "windows_extracted": ext_windows,
                "total_ms": float(sum(ext_times)),
                "mean_ms_per_window_including_csv_io": float(sum(ext_times) / max(1, ext_windows)),
            }
            res["timing_x86_64"] = timing

        log(
            f"  seed {seed:2d}: stat20={ablation_runs['statistical_only'][-1]['accuracy']:.4f} "
            f"(F1={ablation_runs['statistical_only'][-1]['f1_macro']:.4f}) | "
            f"comb120={ablation_runs['combined'][-1]['accuracy']:.4f} "
            f"(F1={ablation_runs['combined'][-1]['f1_macro']:.4f})"
        )

    def summarize_runs(runs: list[dict]) -> dict:
        acc = np.array([r["accuracy"] for r in runs])
        f1 = np.array([r["f1_macro"] for r in runs])
        return {
            "accuracy_mean": float(acc.mean()),
            "accuracy_std": float(acc.std(ddof=1)),
            "f1_macro_mean": float(f1.mean()),
            "f1_macro_std": float(f1.std(ddof=1)),
            "runs": runs,
        }

    ablation_summary = {k: summarize_runs(v) for k, v in ablation_runs.items()}
    ablation_summary["significance_stat20_vs_combined120"] = {
        "accuracy": paired_significance(
            [r["accuracy"] for r in ablation_runs["statistical_only"]],
            [r["accuracy"] for r in ablation_runs["combined"]],
        ),
        "f1_macro": paired_significance(
            [r["f1_macro"] for r in ablation_runs["statistical_only"]],
            [r["f1_macro"] for r in ablation_runs["combined"]],
        ),
    }

    res["canonical_seed42"] = canonical_details
    res["ablation_10_clean_splits"] = ablation_summary
    res["classifiers_10_splits_combined120"] = {k: summarize_runs(v) for k, v in clf_runs_combined.items()}
    res["classifiers_10_splits_stat20"] = {k: summarize_runs(v) for k, v in clf_runs_stat.items()}

    # 2. Leave-One-Attack-Out (LOAO) True Zero-Day Evaluation on seed-42 split
    log("Running Leave-One-Attack-Out (LOAO) Zero-Day Evaluation...")
    test_mask = make_file_split_mask(meta_df, 42)
    train_mask = ~test_mask
    attack_classes = [c for c in class_names if c != "Normal"]
    loao_results = {}

    for held_out in attack_classes:
        # Exclude held_out completely from training AND TF-IDF vocabulary fitting!
        loao_tr_mask = train_mask & (meta_df["label_name"].to_numpy() != held_out)
        vec_l = TfidfVectorizer(
            ngram_range=emf.TFIDF_NGRAM_RANGE, max_features=emf.TFIDF_MAX_FEATURES,
            analyzer="word", sublinear_tf=True, dtype=np.float32,
        )
        tr_sents = [s for s, m in zip(sentences, loao_tr_mask) if m]
        vec_l.fit(tr_sents)

        X_tr_l = np.hstack([X_stat_all[loao_tr_mask], vec_l.transform(tr_sents).toarray()])
        y_tr_names = meta_df.loc[loao_tr_mask, "label_name"].to_numpy()

        # Train RF on Normal + the 4 known attacks
        le_l = LabelEncoder().fit(y_tr_names)
        rf_l = RandomForestClassifier(
            n_estimators=150, max_depth=15, min_samples_leaf=5, min_samples_split=10,
            class_weight="balanced", n_jobs=-1, random_state=42,
        ).fit(X_tr_l, le_l.transform(y_tr_names))

        # Train Isolation Forest STRICTLY on Normal training windows
        normal_tr_idx = y_tr_names == "Normal"
        scaler_l = StandardScaler().fit(X_tr_l[normal_tr_idx])
        if_l = IsolationForest(
            n_estimators=150, contamination=0.05, random_state=42, n_jobs=-1
        ).fit(scaler_l.transform(X_tr_l[normal_tr_idx]))

        # Evaluate on test Normal + unseen held_out windows (across test files, plus all held_out files)
        eval_normal_mask = test_mask & (meta_df["label_name"].to_numpy() == "Normal")
        eval_unseen_mask = test_mask & (meta_df["label_name"].to_numpy() == held_out)
        eval_mask = eval_normal_mask | eval_unseen_mask

        eval_sents = [s for s, m in zip(sentences, eval_mask) if m]
        X_ev_l = np.hstack([X_stat_all[eval_mask], vec_l.transform(eval_sents).toarray()])
        ev_labels = meta_df.loc[eval_mask, "label_name"].to_numpy()
        is_unseen = ev_labels == held_out

        rf_pred_names = le_l.inverse_transform(rf_l.predict(X_ev_l))
        raw_scores = if_l.decision_function(scaler_l.transform(X_ev_l))
        if_conf = np.clip(0.5 - raw_scores, 0.0, 1.0)
        if_flag_05 = raw_scores < 0.0        # predict == -1 (confidence > 0.5)
        if_flag_06 = if_conf > 0.60         # paper Equation (3) rule

        auc = float(roc_auc_score(is_unseen.astype(int), -raw_scores))
        unseen_rf_non_normal = float((rf_pred_names[is_unseen] != "Normal").mean())
        unseen_if_05 = float(if_flag_05[is_unseen].mean())
        unseen_if_06 = float(if_flag_06[is_unseen].mean())
        unseen_combined_05 = float(((rf_pred_names[is_unseen] != "Normal") | if_flag_05[is_unseen]).mean())
        unseen_combined_06 = float(((rf_pred_names[is_unseen] != "Normal") | if_flag_06[is_unseen]).mean())
        normal_fpr_05 = float(if_flag_05[~is_unseen].mean())
        normal_fpr_06 = float(if_flag_06[~is_unseen].mean())

        loao_results[held_out] = {
            "unseen_test_windows": int(is_unseen.sum()),
            "normal_test_windows": int((~is_unseen).sum()),
            "if_roc_auc": auc,
            "rf_flagged_as_other_attack_pct": round(100.0 * unseen_rf_non_normal, 2),
            "if_pred_neg1_pct": round(100.0 * unseen_if_05, 2),
            "if_conf_gt_06_pct": round(100.0 * unseen_if_06, 2),
            "combined_rf_or_if_05_pct": round(100.0 * unseen_combined_05, 2),
            "combined_rf_or_if_06_pct": round(100.0 * unseen_combined_06, 2),
            "normal_if_fpr_05_pct": round(100.0 * normal_fpr_05, 2),
            "normal_if_fpr_06_pct": round(100.0 * normal_fpr_06, 2),
        }
        log(
            f"  LOAO holdout {held_out:12s}: n={int(is_unseen.sum()):3d} | AUC={auc:.3f} | "
            f"IF(>0.5)={100*unseen_if_05:5.1f}% | IF(>0.6)={100*unseen_if_06:5.1f}% | "
            f"RF|IF(>0.6)={100*unseen_combined_06:5.1f}%"
        )

    res["zero_day_loao"] = loao_results

    for d in OUT_DIRS:
        d.mkdir(parents=True, exist_ok=True)
        (d / "camera_ready_results.json").write_text(json.dumps(res, indent=2))
    log("Saved camera_ready_results.json to ml/output_mgmt/ and widps-docs/results_mgmt/")


if __name__ == "__main__":
    main()
