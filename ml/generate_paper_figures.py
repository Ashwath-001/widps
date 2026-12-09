"""Generate 300 DPI Springer LNNS publication-ready figures for WCSC 2027 & conference slides.

Designed specifically for crisp legibility at Springer LNNS single-column text width (12.2 cm / ~4.8 in):
- Fig. 1 & Fig. 2 use clean high-contrast monochrome/slate technical block style matching Springer print standards.
- Figs. 3, 4, 5 use compact full-width stacked panels (a)/(b) so axis labels, ticks, values, and legends
  remain large (~8-10 pt equivalent) when placed in Google Docs / Word / slides.

Reads verified results from widps-docs/results_mgmt/camera_ready_results.json and
widps-docs/results_mgmt/paper_results_mgmt.json plus verified Raspberry Pi 5 benchmarks.

Usage:
    MPLCONFIGDIR=/tmp/widps_mpl ml/.venv/bin/python ml/generate_paper_figures.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/widps_mpl")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np

OUT_DIR = Path("research-paper/figures")
OUT_DIR.mkdir(parents=True, exist_ok=True)

CAM_JSON = Path("widps-docs/results_mgmt/camera_ready_results.json")
MGMT_JSON = Path("widps-docs/results_mgmt/paper_results_mgmt.json")

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9.5,
    "axes.titlesize": 10.5,
    "axes.titleweight": "bold",
    "axes.labelsize": 9.5,
    "xtick.labelsize": 8.8,
    "ytick.labelsize": 8.8,
    "legend.fontsize": 8.5,
    "figure.facecolor": "white",
    "axes.facecolor": "#ffffff",
    "axes.edgecolor": "#334155",
    "axes.linewidth": 0.9,
})


def rect_box(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str = "",
    fc: str = "#ffffff",
    ec: str = "#0f172a",
    lw: float = 1.25,
    title_fs: float = 9.5,
    sub_fs: float = 8.0,
    title_y_frac: float = 0.66,
    sub_y_frac: float = 0.29,
    ls: str = "-",
):
    box = patches.Rectangle(
        (x, y), w, h,
        facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls,
    )
    ax.add_patch(box)
    if subtitle:
        ax.text(x + w / 2, y + h * title_y_frac, title, ha="center", va="center",
                fontsize=title_fs, fontweight="bold", color="#0f172a")
        ax.text(x + w / 2, y + h * sub_y_frac, subtitle, ha="center", va="center",
                fontsize=sub_fs, color="#334155", linespacing=1.28)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center",
                fontsize=title_fs, fontweight="bold", color="#0f172a")


def v_arrow(ax, x1: float, y1: float, x2: float, y2: float, color: str = "#0f172a", lw: float = 1.25, ls: str = "-"):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>,head_length=0.45,head_width=0.25", color=color, lw=lw, linestyle=ls, shrinkA=0, shrinkB=0),
    )


def make_fig1_pipeline():
    """Springer LNNS crisp portrait detection & triage flowchart (zero wasted margin)."""
    fig, ax = plt.subplots(figsize=(6.6, 7.4), dpi=300)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Stage 1: Frame Capture
    rect_box(
        ax, 0.04, 0.895, 0.92, 0.088,
        "1. Passive 802.11 Capture & Parsing (Rust / libpcap)",
        "wlan1mon (AR9271, 300 ms hop / 4 s recon pin)\nMgmt fc.type == 0 + EAPOL 0x888E + Radiotap / IEs",
        title_fs=9.0, sub_fs=7.3, title_y_frac=0.72, sub_y_frac=0.28,
    )
    v_arrow(ax, 0.50, 0.895, 0.50, 0.862)

    # Stage 2: Feature Extraction
    rect_box(
        ax, 0.04, 0.774, 0.92, 0.088,
        "2. 1.0 s BSSID-Grouped Windowing & Feature Extraction",
        "20 Statistical Timing/Seq Features + Optional 7-Tuple TF-IDF n-Grams\nPer-BSSID support gate (>=8 frames/window) to suppress hop sparsity",
        title_fs=9.0, sub_fs=7.3, title_y_frac=0.72, sub_y_frac=0.28,
    )
    v_arrow(ax, 0.50, 0.774, 0.50, 0.740)

    # Stage 3: Outer Parallel Detection Container
    outer = patches.Rectangle((0.02, 0.450), 0.96, 0.290, facecolor="#f8fafc", edgecolor="#0f172a", linewidth=1.3)
    ax.add_patch(outer)
    ax.text(0.50, 0.716, "3. Parallel Three-Layer Edge Detection Engine",
            ha="center", va="center", fontsize=9.4, fontweight="bold", color="#0f172a")

    rect_box(
        ax, 0.038, 0.468, 0.292, 0.222,
        "Deterministic Rules",
        "8 Rust detectors\n(incl. EAPOL M3 KRACK)\n3.5 us/frame (~285k fps)",
        title_fs=8.5, sub_fs=7.2, title_y_frac=0.77, sub_y_frac=0.35,
    )
    rect_box(
        ax, 0.354, 0.468, 0.292, 0.222,
        "ML + XAI Sidecar",
        "RF-150 (10.2 ms) + IF\nZero-Day (AUC 0.86-0.99)\nConditional SHAP (37 ms)",
        title_fs=8.5, sub_fs=7.2, title_y_frac=0.77, sub_y_frac=0.35,
    )
    rect_box(
        ax, 0.670, 0.468, 0.292, 0.222,
        "Composite Scorer",
        "Weighted score (0-100)\n0.5/s decay; 1.5x >=2-src\nbonus + Honeypot traps",
        title_fs=8.5, sub_fs=7.2, title_y_frac=0.77, sub_y_frac=0.35,
    )

    v_arrow(ax, 0.25, 0.450, 0.25, 0.415)
    v_arrow(ax, 0.75, 0.450, 0.75, 0.415)

    # Stage 4: SOC Observation Bay & Policy-Gated Containment
    rect_box(
        ax, 0.02, 0.270, 0.46, 0.145,
        "4a. SOC Observation Bay",
        "64-bit TSF resets, CSA/Quiet,\nNAV abuse, PMF, /proc/net/arp,\n4 s pin -> Clear / Promote",
        title_fs=8.6, sub_fs=7.1, title_y_frac=0.77, sub_y_frac=0.33,
    )
    rect_box(
        ax, 0.52, 0.270, 0.46, 0.145,
        "4b. Policy-Gated Containment",
        "Score >=90 TTL quarantine leases,\nwhitelist & broadcast locks,\ndry_run audit | HMAC webhooks",
        title_fs=8.6, sub_fs=7.1, title_y_frac=0.77, sub_y_frac=0.33,
    )
    v_arrow(ax, 0.48, 0.342, 0.52, 0.342)

    # Converge into Stage 5
    ax.plot([0.25, 0.25], [0.270, 0.242], color="#0f172a", lw=1.25)
    ax.plot([0.75, 0.75], [0.270, 0.242], color="#0f172a", lw=1.25)
    ax.plot([0.25, 0.75], [0.242, 0.242], color="#0f172a", lw=1.25)
    v_arrow(ax, 0.50, 0.242, 0.50, 0.212)

    # Stage 5: Alert Integrity
    rect_box(
        ax, 0.04, 0.128, 0.92, 0.084,
        "5. Tamper-Evident Forensic Logging",
        "HMAC-SHA256 hash-chained SQLite WAL storage (alerts, dossiers, leases, SHAP)",
        title_fs=9.0, sub_fs=7.3, title_y_frac=0.66, sub_y_frac=0.28,
    )
    v_arrow(ax, 0.50, 0.128, 0.50, 0.098)

    # Stage 6: Delivery
    rect_box(
        ax, 0.04, 0.014, 0.92, 0.084,
        "6. Operator Console & SIEM Output",
        "React 19 Web Console (REST / SSE)  |  Wazuh SIEM (JSON Syslog UDP 1514)",
        title_fs=9.0, sub_fs=7.3, title_y_frac=0.66, sub_y_frac=0.28,
    )

    fig.tight_layout(pad=0.15)
    fig.savefig(OUT_DIR / "fig1_detection_pipeline.png", dpi=300, bbox_inches="tight", pad_inches=0.05)
    plt.close(fig)


def make_fig2_architecture():
    """Crisp Springer LNNS edge deployment boundary diagram sized for 12.2 cm print width."""
    fig, ax = plt.subplots(figsize=(6.8, 5.2), dpi=300)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # External Tier (Top)
    ext = patches.Rectangle((0.03, 0.76), 0.94, 0.22, facecolor="#f8fafc", edgecolor="#475569", linewidth=1.1, linestyle="--")
    ax.add_patch(ext)
    ax.text(0.50, 0.948, "External Infrastructure / Operator Tier (LAN, Tailscale HTTPS, UDP Syslog)",
            ha="center", va="center", fontsize=8.3, fontweight="bold", color="#1e293b")

    rect_box(ax, 0.055, 0.785, 0.275, 0.125, "Operator Console", "React 19 + TS (SSE/REST)", title_fs=8.4, sub_fs=7.1)
    rect_box(ax, 0.362, 0.785, 0.276, 0.125, "Wazuh SIEM", "JSON Syslog (UDP 1514)", title_fs=8.4, sub_fs=7.1)
    rect_box(ax, 0.670, 0.785, 0.275, 0.125, "AP / NAC Controller", "HMAC Enforce Webhooks", title_fs=8.4, sub_fs=7.1)

    v_arrow(ax, 0.192, 0.68, 0.192, 0.785)
    v_arrow(ax, 0.500, 0.68, 0.500, 0.785)
    v_arrow(ax, 0.808, 0.68, 0.808, 0.785)

    # Edge Host Boundary
    edge = patches.Rectangle((0.02, 0.02), 0.96, 0.66, facecolor="#ffffff", edgecolor="#0f172a", linewidth=1.6)
    ax.add_patch(edge)
    ax.text(0.50, 0.648, "Edge Sensor: Raspberry Pi 5 ARM64 (8 GB, ~290 MiB RSS, 52-56 °C)",
            ha="center", va="center", fontsize=8.6, fontweight="bold", color="#0f172a")

    # Application Stack inside Edge
    rect_box(
        ax, 0.04, 0.375, 0.425, 0.23,
        "Rust Backend Core\n(7.0 MB binary, 81 MiB RSS)",
        "libpcap + 8 rules (3.5 us/fr) + TSF Bay\nContainmentEngine + Axum TLS/SSE",
        fc="#f8fafc", title_fs=8.1, sub_fs=6.9, title_y_frac=0.73, sub_y_frac=0.27,
    )
    rect_box(
        ax, 0.535, 0.375, 0.425, 0.23,
        "Python ML Sidecar\n(209 MiB RSS via IPC)",
        "1s BSSID window (>=8 fr) + RF-150 (10.2 ms)\nONNX 0.05 ms only | IF (24.8 ms) | SHAP (37 ms)",
        fc="#f8fafc", title_fs=8.1, sub_fs=6.9, title_y_frac=0.73, sub_y_frac=0.27,
    )

    # IPC arrows in wider gap [0.465 .. 0.535]
    v_arrow(ax, 0.465, 0.505, 0.535, 0.505, lw=1.15)
    v_arrow(ax, 0.535, 0.460, 0.465, 0.460, lw=1.15)
    ax.text(0.50, 0.542, "IPC", fontsize=7.0, fontweight="bold", ha="center", va="center", color="#0f172a")

    # Shared Local Persistence Strip
    rect_box(
        ax, 0.04, 0.255, 0.92, 0.075,
        "Local Storage: SQLite WAL + HMAC-SHA256 Chain (Alerts, L2 Dossiers, Leases, SHAP)",
        "", fc="#ffffff", lw=1.05, title_fs=7.8,
    )
    v_arrow(ax, 0.25, 0.375, 0.25, 0.330, lw=1.05)

    # Hardware Radio Interfaces (Bottom)
    rect_box(
        ax, 0.04, 0.045, 0.29, 0.15,
        "Monitor USB (wlan1mon)",
        "Atheros AR9271 (2.4 GHz)\nPassive Capture + 4s Pin",
        title_fs=8.0, sub_fs=7.0, title_y_frac=0.69, sub_y_frac=0.29,
    )
    rect_box(
        ax, 0.355, 0.045, 0.29, 0.15,
        "Mgmt Radio (wlan0)",
        "Broadcom brcmfmac (5 GHz)\nSSH, Nginx TLS, SIEM Out",
        title_fs=8.0, sub_fs=7.0, title_y_frac=0.69, sub_y_frac=0.29,
    )
    rect_box(
        ax, 0.67, 0.045, 0.29, 0.15,
        "Optional Decoy Radio",
        "Dedicated AP USB Dongle\nFreeWiFi + Dynamic Traps",
        title_fs=8.0, sub_fs=7.0, title_y_frac=0.69, sub_y_frac=0.29, ls="--",
    )

    v_arrow(ax, 0.185, 0.195, 0.185, 0.255, lw=1.15)
    ax.text(0.115, 0.225, "RF capture", fontsize=7.0, color="#334155", ha="center", va="center")

    v_arrow(ax, 0.500, 0.255, 0.500, 0.195, lw=1.15)
    ax.text(0.435, 0.225, "out-of-band", fontsize=7.0, color="#334155", ha="center", va="center")

    v_arrow(ax, 0.815, 0.195, 0.815, 0.255, lw=1.15, ls="--", color="#475569")
    ax.text(0.745, 0.225, "trap hits", fontsize=7.0, color="#475569", ha="center", va="center")

    fig.tight_layout(pad=0.15)
    fig.savefig(OUT_DIR / "fig2_edge_architecture.png", dpi=300, bbox_inches="tight", pad_inches=0.05)
    plt.close(fig)


def make_fig3_classifiers_ablation(cam: dict):
    """Stacked full-column layout so all axis labels, error bars, and values stay large in print."""
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(6.6, 6.4), dpi=300, gridspec_kw={"height_ratios": [1.1, 1.0]})

    # Panel A: 7 classifiers across 10 clean file splits
    order = [
        ("HistGradientBoosting", "HistGB"),
        ("LogisticRegression", "LogReg"),
        ("MLP_64_32", "MLP(64,32)"),
        ("RandomForest_150", "RF-150"),
        ("RandomForest_Compact_30", "RF-30"),
        ("ExtraTrees_150", "ExtraTrees"),
        ("DecisionTree_15", "DT-15"),
    ]
    labels = [lbl for _, lbl in order]
    acc_stat = [cam["classifiers_10_splits_stat20"][k]["accuracy_mean"] * 100 for k, _ in order]
    sd_stat = [cam["classifiers_10_splits_stat20"][k]["accuracy_std"] * 100 for k, _ in order]
    acc_comb = [cam["classifiers_10_splits_combined120"][k]["accuracy_mean"] * 100 for k, _ in order]
    sd_comb = [cam["classifiers_10_splits_combined120"][k]["accuracy_std"] * 100 for k, _ in order]

    x = np.arange(len(labels))
    w = 0.36
    ax1.bar(x - w / 2, acc_stat, w, yerr=sd_stat, capsize=3, label="Statistical (20 feats)", color="#94a3b8", edgecolor="#334155", linewidth=0.8)
    b2 = ax1.bar(x + w / 2, acc_comb, w, yerr=sd_comb, capsize=3, label="Combined (120 feats)", color="#1d4ed8", edgecolor="#0f172a", linewidth=0.8)

    ax1.set_ylim(87, 100.8)
    ax1.set_ylabel("Accuracy (%) ± SD")
    ax1.set_title("(a) Same-Split Classifier Comparison (10 File-Disjoint AWID3 Splits)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.grid(axis="y", linestyle="--", alpha=0.45)
    ax1.legend(loc="lower left", ncol=2, framealpha=0.96, fontsize=8.3)

    for bar, sd in zip(b2, sd_comb):
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2, h + sd + 0.25, f"{h:.1f}%",
                 ha="center", va="bottom", fontsize=8.2, fontweight="bold", color="#0f172a")

    # Panel B: Feature Ablation (Acc & Macro F1)
    ab = cam["ablation_10_clean_splits"]
    groups = [("statistical_only", "Statistical Only (20)"), ("tfidf_only", "TF-IDF Only (100)"), ("combined", "Combined (120)")]
    gx = np.arange(len(groups))
    g_acc = [ab[k]["accuracy_mean"] * 100 for k, _ in groups]
    g_acc_sd = [ab[k]["accuracy_std"] * 100 for k, _ in groups]
    g_f1 = [ab[k]["f1_macro_mean"] * 100 for k, _ in groups]
    g_f1_sd = [ab[k]["f1_macro_std"] * 100 for k, _ in groups]

    r1 = ax2.bar(gx - 0.18, g_acc, 0.34, yerr=g_acc_sd, capsize=3, label="Accuracy (%)", color="#0284c7", edgecolor="#0f172a", linewidth=0.8)
    r2 = ax2.bar(gx + 0.18, g_f1, 0.34, yerr=g_f1_sd, capsize=3, label="Macro F1 (%)", color="#059669", edgecolor="#0f172a", linewidth=0.8)

    ax2.set_ylim(60, 108)
    ax2.set_ylabel("Score (%) ± SD")
    ax2.set_title("(b) Random Forest Feature-Group Ablation (Wilcoxon p = 0.375 Acc / p = 0.432 F1)")
    ax2.set_xticks(gx)
    ax2.set_xticklabels([lbl for _, lbl in groups])
    ax2.grid(axis="y", linestyle="--", alpha=0.45)
    ax2.legend(loc="lower right", framealpha=0.96, fontsize=8.3)

    for bars, sds in ((r1, g_acc_sd), (r2, g_f1_sd)):
        for bar, sd in zip(bars, sds):
            h = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2, h + sd + 0.9, f"{h:.2f}%",
                     ha="center", va="bottom", fontsize=8.2, fontweight="bold", color="#0f172a")

    ax2.annotate("Non-significant delta (p = 0.375):\n20 stats drive accuracy; TF-IDF adds SHAP context",
                 xy=(0.02, 0.88), xycoords="axes fraction",
                 fontsize=8.0, bbox=dict(boxstyle="round,pad=0.3", fc="#fffbeb", ec="#b45309"))

    fig.tight_layout(pad=1.0)
    fig.savefig(OUT_DIR / "fig3_classifiers_ablation.png", dpi=300, bbox_inches="tight", pad_inches=0.05)
    plt.close(fig)


def make_fig4_confusion_and_shap(cam: dict, mgmt: dict):
    """Stacked full-column Confusion Matrix + SHAP bars for maximum readability in print."""
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(6.6, 7.2), dpi=300, gridspec_kw={"height_ratios": [1.15, 1.0]})

    cm = np.array(cam["canonical_seed42"]["combined_120"]["confusion_matrix"])
    short = ["Auth", "Deauth", "EvilTwin", "Kr00k", "Krack", "Normal"]
    cm_norm = cm / cm.sum(axis=1, keepdims=True)

    im = ax1.imshow(cm_norm, cmap="Blues", vmin=0.0, vmax=1.0, aspect="auto")
    ax1.set_xticks(np.arange(len(short)))
    ax1.set_yticks(np.arange(len(short)))
    ax1.set_xticklabels(short)
    ax1.set_yticklabels(short)
    ax1.set_xlabel("Predicted Class")
    ax1.set_ylabel("True Class")
    ax1.set_title("(a) Seed-42 Holdout Confusion Matrix (95 Unseen Files, n = 1,521 Windows)")
    cbar = fig.colorbar(im, ax=ax1, fraction=0.036, pad=0.03)
    cbar.set_label("Row Recall", fontsize=8.5)

    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            val = cm[i, j]
            pct = cm_norm[i, j] * 100
            txt_color = "white" if cm_norm[i, j] > 0.52 else "#0f172a"
            label = f"{val}\n({pct:.0f}%)" if val > 0 else "0"
            ax1.text(j, i, label, ha="center", va="center", color=txt_color,
                     fontsize=8.3, fontweight="bold" if i == j else "normal")

    # Panel B: Top-10 SHAP Drivers
    per_cls = mgmt["shap"]["top5_per_class"]
    agg: dict[str, float] = {}
    for _, lst in per_cls.items():
        for item in lst:
            f = item["feature"]
            agg[f] = agg.get(f, 0.0) + float(item["mean_abs_shap"])
    top_items = sorted(agg.items(), key=lambda kv: kv[1], reverse=True)[:10][::-1]

    def clean_name(s: str) -> str:
        if not s.startswith("tfidf_"):
            return s
        toks = s[len("tfidf_"):].replace("t0s", "S").replace("_b", " B").replace("_r", " R").replace("_p", " P").replace("_rt", " RT").replace("_d", " D")
        parts = toks.split()
        if len(parts) == 1:
            return f"TF-IDF [{parts[0][:14]}]"
        return f"TF-IDF {len(parts)}-gram [{parts[0]}..]"

    f_names = [clean_name(k) for k, _ in top_items]
    f_vals = [v for _, v in top_items]
    colors = ["#1d4ed8" if not k.startswith("tfidf_") else "#059669" for k, _ in top_items]

    y = np.arange(len(f_names))
    ax2.barh(y, f_vals, color=colors, edgecolor="#0f172a", linewidth=0.7)
    ax2.set_yticks(y)
    ax2.set_yticklabels(f_names, fontsize=8.5)
    ax2.set_xlim(0, max(f_vals) * 1.15)
    ax2.set_xlabel("Summed Mean |SHAP| Across Top-5 Per-Class Attributions")
    ax2.set_title("(b) Top SHAP Feature Drivers (57.4% Statistical / 42.6% Mgmt TF-IDF)")
    ax2.grid(axis="x", linestyle="--", alpha=0.45)

    for yi, val in zip(y, f_vals):
        ax2.text(val + 0.003, yi, f"{val:.3f}", va="center", fontsize=8.0, fontweight="bold", color="#0f172a")

    p1 = patches.Patch(facecolor="#1d4ed8", edgecolor="#0f172a", label="Statistical Feature")
    p2 = patches.Patch(facecolor="#059669", edgecolor="#0f172a", label="Mgmt-Frame TF-IDF Token")
    ax2.legend(handles=[p1, p2], loc="lower right", framealpha=0.96, fontsize=8.3)

    fig.tight_layout(pad=1.0)
    fig.savefig(OUT_DIR / "fig4_confusion_and_shap.png", dpi=300, bbox_inches="tight", pad_inches=0.05)
    plt.close(fig)


def make_fig5_zeroday_and_pi5(cam: dict):
    """Stacked full-column Zero-Day LOAO + Measured Raspberry Pi 5 Latency Breakdown."""
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(6.6, 6.4), dpi=300, gridspec_kw={"height_ratios": [1.0, 1.1]})

    # Panel A: Leave-One-Attack-Out Zero-Day Holdout
    loao = cam["zero_day_loao"]
    order = ["Kr00k", "Deauth_Flood", "Auth_Flood", "Krack", "Evil_Twin"]
    aucs = [loao[c]["if_roc_auc"] * 100 for c in order]
    if05 = [loao[c]["if_pred_neg1_pct"] for c in order]
    comb = [loao[c]["combined_rf_or_if_05_pct"] for c in order]

    x = np.arange(len(order))
    w = 0.25
    b1 = ax1.bar(x - w, aucs, w, label="IF ROC-AUC (×100)", color="#1d4ed8", edgecolor="#0f172a", linewidth=0.7)
    b2 = ax1.bar(x, if05, w, label="IF > 0.50 (FPR 3.7%)", color="#d97706", edgecolor="#0f172a", linewidth=0.7)
    b3 = ax1.bar(x + w, comb, w, label="RF != Normal OR IF > 0.50", color="#059669", edgecolor="#0f172a", linewidth=0.7)

    ax1.set_ylim(0, 128)
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.set_ylabel("Percentage / AUC×100")
    ax1.set_title("(a) Leave-One-Attack-Out Zero-Day Generalization (Unseen Attack Held Out)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(["Kr00k", "Deauth Flood", "Auth Flood", "Krack", "Evil Twin"])
    ax1.grid(axis="y", linestyle="--", alpha=0.45)
    ax1.legend(loc="upper center", ncol=3, fontsize=7.2, framealpha=0.96, columnspacing=1.0, handletextpad=0.4)

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width() / 2, h + 1.6, f"{h:.0f}",
                     ha="center", va="bottom", fontsize=8.0, fontweight="bold", color="#0f172a")

    # Panel B: Measured Raspberry Pi 5 Stage Latency Breakdown
    stages = [
        "Rust Rule Pipeline (per frame)",
        "ONNX Compact RF-30 (model only)",
        "ONNX Full RF-150 (model only)",
        "Feature + TF-IDF (1s window)",
        "Sklearn RF-150 (deployed)",
        "Isolation Forest (150 trees)",
        "SHAP Explainer (attacks only)",
        "Total ML Attack Win. (incl. SHAP)",
    ]
    ms_vals = [0.0035, 0.026, 0.051, 1.32, 10.2, 24.8, 37.0, 75.7]
    bar_colors = ["#0284c7", "#38bdf8", "#0ea5e9", "#6366f1", "#1d4ed8", "#d97706", "#dc2626", "#0f172a"]

    y = np.arange(len(stages))
    ax2.barh(y, ms_vals, color=bar_colors, edgecolor="#0f172a", linewidth=0.7)
    ax2.set_yticks(y)
    ax2.set_yticklabels(stages, fontsize=8.5)
    ax2.set_xlim(0, 90)
    ax2.set_xlabel("Measured Latency on Raspberry Pi 5 ARM64 (ms)")
    ax2.set_title("(b) Raspberry Pi 5 Processing Latency (~290 MiB RSS, 0 Drops / 82 Min)")
    ax2.grid(axis="x", linestyle="--", alpha=0.45)

    for yi, v in zip(y, ms_vals):
        lbl = f"{v * 1000:.1f} us" if v < 0.01 else f"{v:.3f} ms" if v < 1 else f"{v:.2f} ms" if v < 5 else f"{v:.1f} ms"
        ax2.text(v + 1.1, yi, lbl, va="center", fontsize=8.3, fontweight="bold", color="#0f172a")

    fig.tight_layout(pad=1.0)
    fig.savefig(OUT_DIR / "fig5_zeroday_and_pi5.png", dpi=300, bbox_inches="tight", pad_inches=0.05)
    plt.close(fig)


def main():
    cam = json.loads(CAM_JSON.read_text())
    mgmt = json.loads(MGMT_JSON.read_text())
    make_fig1_pipeline()
    make_fig2_architecture()
    make_fig3_classifiers_ablation(cam)
    make_fig4_confusion_and_shap(cam, mgmt)
    make_fig5_zeroday_and_pi5(cam)
    for f in sorted(OUT_DIR.glob("*.png")):
        print(f"Generated {f} ({f.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
