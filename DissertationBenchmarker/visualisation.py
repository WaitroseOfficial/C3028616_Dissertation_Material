#!/usr/bin/env python3

"""
visualisation.py - Classic & PQC Figure & Table Generator

Contains the script to create visualisations from results and derived metrics.
Reads CSVs from the /results folder, and writes PDF and PNG output of graphs and MD and LaTeX
output of table to /figures and /tables respectively.

Output:
    fig01_kem_overview.(pdf + png)
    fig02_sig_overview.(pdf + png)
    fig03_transmission_costs.(pdf + png)
    fig04_slh_dsa_asymmetry.(pdf + png)
    fig05_pi_degradation.(pdf + png)
    fig06_thermal_timelines.(pdf + png)
    fig07_consistency_heatmap.(pdf + png)
    memory_peaks.(md + tex)
"""

import sys
import traceback
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from scipy.optimize import curve_fit


DATA_DIR   = Path("./results")
OUT_DIR    = Path("./figures")
TABLES_DIR = Path("./tables")
ALSO_PNG   = True

PLATFORMS = ["desktop", "pi4", "pizero"]

PLATFORM_LABELS = {"desktop":"Desktop (WSL2)",
                   "pi4":"Pi 4",
                   "pizero":"Pi Zero 2 W"}

ALGO_LABELS = {"SLH-DSA-PURE-SHAKE-128s":"SLH-DSA-128s",
               "ECDH-P256":"ECDH P-256",
               "ECDSA-P256":"ECDSA P-256"}

KEM_ALGOS = ["X25519", "ECDH-P256", "RSA-2048", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]

SIG_ALGOS = ["Ed25519", "ECDSA-P256", "RSA-2048", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-PURE-SHAKE-128s"]

CLASSICAL = {"X25519", "ECDH-P256", "RSA-2048", "Ed25519", "ECDSA-P256"}


def algo_label(a: str) -> str:
    return ALGO_LABELS.get(a, a)


# Okabe-Ito palette, colour-blind safe
PLATFORM_COLORS = {
    "desktop": "#0072B2",   # blue
    "pi4":     "#E69F00",   # orange
    "pizero":  "#009E73",   # green
}

OP_COLORS = {
    "keygen":  "#56B4E9",   # sky blue
    "encaps":  "#0072B2",   # deep blue
    "decaps":  "#009E73",   # green
    "sign":    "#D55E00",   # vermilion
    "verify":  "#CC79A7",   # pink
}

# LoRaWAN EU868 DR5 (SF7) Max Application Payload
LORA_BYTES = 222

# RPi CPU Throttle thresholds
PI_SOFT_THROTTLE_C = 80
PI_HARD_THROTTLE_C = 85

# KEM/Sig threshold for bar text placement
BAR_THRESHOLD = 1.0

# Matplotlib defaults
plt.rcParams.update({
    "figure.dpi": 110,
    "savefig.dpi": 300,
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.labelsize": 10,
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linestyle": "--",
    "legend.frameon": False,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})


# Data loading
def load_results(data_dir: Path) -> pd.DataFrame:
    parts = []
    for platform in PLATFORMS:
        path = data_dir / f"{platform}_results.csv"
        if not path.exists():
            raise FileNotFoundError(f"Missing results file: {path}")
        parts.append(pd.read_csv(path))
    return pd.concat(parts, ignore_index=True)


def load_transmission(data_dir: Path) -> pd.DataFrame:
    return pd.read_csv(data_dir / "transmission_costs.csv")


def load_degradation(data_dir: Path) -> pd.DataFrame:
    return pd.read_csv(data_dir / "degradation_ratios.csv")


def load_consistency(data_dir: Path) -> pd.DataFrame:
    return pd.read_csv(data_dir / "consistency.csv")


def load_thermal(data_dir: Path, platform: str) -> pd.DataFrame:
    df = pd.read_csv(data_dir / f"{platform}_thermal.csv")
    df["elapsed_min"] = df["elapsed_s"] / 60.0
    return df


# Save helper
def save_fig(fig, out_dir: Path, name: str, *, also_png: bool) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf = out_dir / f"{name}.pdf"
    fig.savefig(pdf, bbox_inches="tight")
    print(f"  wrote {pdf}")
    if also_png:
        png = out_dir / f"{name}.png"
        fig.savefig(png, bbox_inches="tight")
        print(f"  wrote {png}")
    plt.close(fig)



# Figure 01 - KEM timing overview
def plot_kem_overview(results: pd.DataFrame, out_dir: Path, *, also_png: bool) -> None:

    df = results[results["algorithm"].isin(KEM_ALGOS)]
    ops = ["keygen", "encaps", "decaps"]

    fig, axes = plt.subplots(1, 3, figsize=(13, 4.2), sharey=True)
    x = np.arange(len(KEM_ALGOS))
    width = 0.27

    for ax, op in zip(axes, ops):
        for i, plat in enumerate(PLATFORMS):
            sub = df[(df["operation"] == op) & (df["platform"] == plat)]
            means = [sub[sub["algorithm"] == a]["mean_ms"].iloc[0] for a in KEM_ALGOS]


            bars = ax.bar(
                x + (i - 1) * width, means, width,
                label=PLATFORM_LABELS[plat], color=PLATFORM_COLORS[plat],
                edgecolor="black", linewidth=0.4,
            )
            for bar, val in zip(bars, means):
                x_pos = bar.get_x() + bar.get_width() / 2
                h_pos = bar.get_height()

                if val >= BAR_THRESHOLD:
                    y = h_pos * 0.02
                    va = "bottom"
                    color = "white"
                else:
                    # above
                    y = h_pos * 1.1
                    va = "bottom"
                    color = "black"

                ax.text(
                    x_pos, y,
                    f"{val:.2f}ms",
                    ha="center",
                    va=va,
                    rotation=90,
                    fontsize=7,
                    color=color
                )

        ax.set_yscale("log")
        ax.set_title(op.capitalize())
        ax.set_xticks(x)
        ax.set_xticklabels([algo_label(a) for a in KEM_ALGOS], rotation=30, ha="right")
        ax.set_axisbelow(True)

    axes[0].set_ylabel("Mean time per operation (ms, log scale)")
    axes[0].legend(loc="upper left", fontsize=9)
    fig.suptitle("KEM operation timing across platforms", y=1.02, fontsize=12)
    fig.tight_layout()
    save_fig(fig, out_dir, "fig01_kem_overview", also_png=also_png)



# Figure 02 - Signature timing overview
def plot_sig_overview(results: pd.DataFrame, out_dir: Path, *, also_png: bool) -> None:

    df = results[
        results["algorithm"].isin(SIG_ALGOS)
        & results["operation"].isin(["keygen", "sign", "verify"])
    ]
    ops = ["keygen", "sign", "verify"]

    fig, axes = plt.subplots(1, 3, figsize=(14, 4.4), sharey=True)
    x = np.arange(len(SIG_ALGOS))
    width = 0.27

    for ax, op in zip(axes, ops):
        for i, plat in enumerate(PLATFORMS):
            sub = df[(df["operation"] == op) & (df["platform"] == plat)]
            sub = sub.drop_duplicates(subset=["algorithm"], keep="last") # Cut out the RSA KEM keygen
            means = [sub[sub["algorithm"] == a]["mean_ms"].iloc[0] for a in SIG_ALGOS]
            bars = ax.bar(
                x + (i - 1) * width, means, width,
                label=PLATFORM_LABELS[plat], color=PLATFORM_COLORS[plat],
                edgecolor="black", linewidth=0.4,
            )

            for bar, val in zip(bars, means):
                x_pos = bar.get_x() + bar.get_width() / 2
                h_pos = bar.get_height()

                if val >= BAR_THRESHOLD:
                    y = h_pos * 0.02
                    va = "bottom"
                    color = "white"
                else:
                    # above
                    y = h_pos * 1.1
                    va = "bottom"
                    color = "black"

                ax.text(
                    x_pos, y,
                    f"{val:.2f}ms",
                    ha="center",
                    va=va,
                    rotation=90,
                    fontsize=7,
                    color=color
                )

        ax.set_yscale("log")
        ax.set_title(op.capitalize())
        ax.set_xticks(x)
        ax.set_xticklabels([algo_label(a) for a in SIG_ALGOS], rotation=35, ha="right")
        ax.set_axisbelow(True)

    axes[0].set_ylabel("Mean time per operation (ms, log scale)")
    axes[0].legend(loc="upper left", fontsize=9)
    fig.suptitle("Signature operation timing across platforms", y=1.02, fontsize=12)
    fig.tight_layout()
    save_fig(fig, out_dir, "fig02_sig_overview", also_png=also_png)



# Figure 03 - Transmission costs
def plot_transmission_costs(trans: pd.DataFrame, out_dir: Path, *, also_png: bool) -> None:

    kem_order = ["X25519", "ECDH-P256", "RSA-2048", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    sig_order = ["Ed25519", "ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-PURE-SHAKE-128s"]

    kem = (trans[trans["category"] == "kem"].set_index("algorithm").loc[kem_order].reset_index())
    sig = (trans[trans["category"] == "signature"].set_index("algorithm").loc[sig_order].reset_index())

    CLASSICAL_PUBKEY  = "#CCCCCC"
    CLASSICAL_PAYLOAD = "#555555"
    PQC_PUBKEY        = "#FFB380"
    PQC_PAYLOAD       = "#D55E00"

    def draw_panel(ax, df, payload_field, payload_name, title):
        x = np.arange(len(df))
        pub = df["public_key_bytes"].to_numpy()
        payload = df[payload_field].fillna(0).to_numpy()

        pub_colours     = [CLASSICAL_PUBKEY  if t == "classical" else PQC_PUBKEY
                           for t in df["type"]]
        payload_colours = [CLASSICAL_PAYLOAD if t == "classical" else PQC_PAYLOAD
                           for t in df["type"]]

        ax.bar(x, pub,     color=pub_colours,     edgecolor="black", linewidth=0.4)
        ax.bar(x, payload, bottom=pub, color=payload_colours, edgecolor="black", linewidth=0.4)

        ax.set_yscale("log")
        ax.axhline(LORA_BYTES, color="crimson", linestyle="--", linewidth=1)
        ax.set_xticks(x)
        ax.set_xticklabels([algo_label(a) for a in df["algorithm"]], rotation=30, ha="right")
        ax.set_title(title)
        ax.set_ylabel("Bytes (log scale)")
        ax.set_axisbelow(True)

        # Annotate totals
        totals = pub + payload
        for xi, total in zip(x, totals):
            ax.text(xi, total * 1.05, f"{int(total):,} B",
                    ha="center", va="bottom", fontsize=8)

        # Manual legend, bars may be classical or PQC colour, matplotlib's automatic legend would label them incorrectly
        legend_items = [
            Patch(facecolor=CLASSICAL_PUBKEY,  edgecolor="black", label="Classical: public key"),
            Patch(facecolor=CLASSICAL_PAYLOAD, edgecolor="black", label=f"Classical: {payload_name}"),
            Patch(facecolor=PQC_PUBKEY,        edgecolor="black", label="PQC: public key"),
            Patch(facecolor=PQC_PAYLOAD,       edgecolor="black", label=f"PQC: {payload_name}"),
            Line2D([0], [0], color="crimson", linestyle="--", linewidth=1,
                   label=f"LoRa EU868 SF7 max ({LORA_BYTES} B)"),
        ]
        ax.legend(handles=legend_items, loc="upper left", fontsize=8)

    fig, axes = plt.subplots(1, 2, figsize=(13, 5.0))
    draw_panel(axes[0], kem, "ciphertext_bytes", "ciphertext",
               "KEM transmission cost (public key + ciphertext)")
    draw_panel(axes[1], sig, "signature_bytes", "signature",
               "Signature transmission cost (public key + signature)")

    fig.tight_layout()
    save_fig(fig, out_dir, "fig03_transmission_costs", also_png=also_png)



# Figure 4 - SLH-DSA sign vs verify asymmetry
def plot_slh_dsa_asymmetry(results: pd.DataFrame, out_dir: Path, *, also_png: bool) -> None:

    slh = results[results["algorithm"] == "SLH-DSA-PURE-SHAKE-128s"]
    ed  = results[results["algorithm"] == "Ed25519"]

    fig, ax = plt.subplots(figsize=(9, 5))
    x = np.arange(len(PLATFORMS))
    width = 0.18

    positions = {
        ("sign",   "SLH"): x - 1.5 * width,
        ("sign",   "Ed"):  x - 0.5 * width,
        ("verify", "SLH"): x + 0.7 * width,
        ("verify", "Ed"):  x + 1.7 * width,
    }

    def draw_bars(op, algo_key, source_df, colour, hatch, label):
        vals = [
            source_df[(source_df["platform"] == p) & (source_df["operation"] == op)]["mean_ms"].iloc[0]
            for p in PLATFORMS
        ]
        ax.bar(positions[(op, algo_key)], vals, width,
               color=colour, edgecolor="black", linewidth=0.4,
               hatch=hatch, label=label)

        for xi, v in zip(positions[(op, algo_key)], vals):
            if v >= 1000:
                ax.text(xi, v * 1.12, f"{v / 1000:.1f} s",
                        ha="center", va="bottom", fontsize=8)
            else:
                ax.text(xi, v * 1.12, f"{v:.2f} ms",
                        ha="center", va="bottom", fontsize=8)


    draw_bars("sign",   "SLH", slh, "#D55E00", "",   "SLH-DSA sign")
    draw_bars("sign",   "Ed",  ed,  "#888888", "//", "Ed25519 sign")
    draw_bars("verify", "SLH", slh, "#F0B070", "",   "SLH-DSA verify")
    draw_bars("verify", "Ed",  ed,  "#CCCCCC", "//", "Ed25519 verify")

    ax.set_yscale("log")
    ax.set_ylabel("Mean time per operation (ms, log scale)")
    ax.set_xticks(x)
    ax.set_xticklabels([PLATFORM_LABELS[p] for p in PLATFORMS])
    ax.set_title("SLH-DSA sign vs verify asymmetry (Ed25519 baseline shown for scale)")
    ax.legend(loc="upper left", fontsize=8.5, ncol=2)
    ax.set_axisbelow(True)

    fig.tight_layout()
    save_fig(fig, out_dir, "fig04_slh_dsa_asymmetry", also_png=also_png)



# Figure 5 - Pi Zero vs Pi 4 degradation
def plot_pi_degradation(deg: pd.DataFrame, out_dir: Path, *, also_png: bool) -> None:

    kem_ops = ["keygen", "encaps", "decaps"]
    sig_ops = ["keygen", "sign", "verify"]

    def draw_panel(ax, algos, ops, title, category):
        df = deg[deg["algorithm"].isin(algos) & deg["operation"].isin(ops) & (deg["category"] == category)]

        x = np.arange(len(algos))
        width = 0.8 / len(ops)

        # Mean degradation across classical algorithms
        classical_in_panel = [a for a in algos if a in CLASSICAL]
        classical_mean = (
            df[df["algorithm"].isin(classical_in_panel)]["pizero_vs_pi4"].mean()
        )

        for i, op in enumerate(ops):
            vals = []
            for a in algos:
                row = df[(df["algorithm"] == a) & (df["operation"] == op)]
                vals.append(row["pizero_vs_pi4"].iloc[0] if not row.empty else 0)
            offset = (i - (len(ops) - 1) / 2) * width
            ax.bar(
                x + offset, vals, width,
                color=OP_COLORS[op], edgecolor="black", linewidth=0.4,
                label=op,
            )

        ax.axhline(classical_mean, color="black", linestyle="--", linewidth=1,
                   label=f"Classical mean = {classical_mean:.1f}\u00d7")
        ax.set_xticks(x)
        ax.set_xticklabels([algo_label(a) for a in algos], rotation=30, ha="right")
        ax.set_ylabel("Pi Zero / Pi 4 degradation ratio (\u00d7)")
        ax.set_title(title)
        ax.legend(loc="upper left", fontsize=8.5)
        ax.set_axisbelow(True)

    fig, axes = plt.subplots(2, 1, figsize=(12, 9))
    draw_panel(axes[0], KEM_ALGOS, kem_ops,
               "KEM operation degradation: Pi Zero vs Pi 4", "kem")
    draw_panel(axes[1], SIG_ALGOS, sig_ops,
               "Signature operations degradation: Pi Zero vs Pi 4", "signature")
    fig.suptitle(
        "Pi degradation (Cortex-A72 1.5GHz-RPi Lite 64 to Cortex-A53 1.0GHz-RPi Lite 32)",
        y=1.00, fontsize=12,
    )
    fig.tight_layout()
    save_fig(fig, out_dir, "fig05_pi_degradation", also_png=also_png)



# Figure 6 - Thermal timelines
def plot_thermal_timelines(data_dir: Path, out_dir: Path, *, also_png: bool) -> None:

    pi4    = load_thermal(data_dir, "pi4")
    pizero = load_thermal(data_dir, "pizero")

    def draw_panel(ax, df, title, colour):
        smoothed = df["temp_c"].rolling(window=10, min_periods=1, center=True).mean()
        ax.plot(df["elapsed_min"], smoothed, color=colour, linewidth=1.5,
                label="10-sample rolling mean")

        ax.axhline(PI_SOFT_THROTTLE_C, color="orange", linestyle="--", linewidth=1,
                   label=f"{PI_SOFT_THROTTLE_C} \u00b0C (soft throttle)")
        ax.axhline(PI_HARD_THROTTLE_C, color="red", linestyle="--", linewidth=1,
                   label=f"{PI_HARD_THROTTLE_C} \u00b0C (hard throttle)")

        idx    = df["temp_c"].idxmax()
        peak_t = df.loc[idx, "temp_c"]
        peak_x = df.loc[idx, "elapsed_min"]
        ax.annotate(f"peak {peak_t:.1f} \u00b0C",
                    xy=(peak_x, peak_t),
                    xytext=(peak_x + 10, peak_t + 10),
                    fontsize=8.5,
                    arrowprops=dict(arrowstyle="->", lw=0.6, color="black"))

        ax.set_ylim(25, 90)
        ax.set_ylabel("CPU temperature (\u00b0C)")
        ax.set_xlabel("Elapsed time (minutes)")
        ax.set_title(title)
        ax.legend(loc="center right", fontsize=8, ncol=2)
        ax.set_axisbelow(True)

    fig, axes = plt.subplots(2, 1, figsize=(11, 6.8))
    draw_panel(axes[0], pi4,    "Pi 4 thermal timeline",        "#E69F00")
    draw_panel(axes[1], pizero, "Pi Zero 2 W thermal timeline", "#009E73")

    # Pi 4 thermal projection
    peak_idx  = pi4["temp_c"].idxmax()
    df_fit = pi4.iloc[160:peak_idx+1] # I manually set the benchmarking start point, there's already enough code here

    x = df_fit["elapsed_min"].values
    y = df_fit["temp_c"].values

    def sat_model(x, a, b, c):
        return a - b * np.exp(-c * x)

    p0     = (y[-1] + 15, y[-1] - y[0], 0.05)
    bounds = ([25, 0, 0], [120, 100, 5])
    result = curve_fit(sat_model, x, y, p0=p0, bounds=bounds, maxfev=8000)
    popt   = result[0]

    x_end  = pi4["elapsed_min"].max() # stop at data end, prevents x expansion
    x_proj = np.linspace(x[-1], x_end, 200)
    y_proj = sat_model(x_proj, *popt)

    axes[0].plot(x_proj, y_proj,
                 color="#E69F00", linewidth=1.2, linestyle="--", alpha=0.7,
                 label=f"Projection ({popt[0]:.1f}°C)")  #< throwing a hissy, but it's fine, it works
    axes[0].legend(loc='center', bbox_to_anchor=(0.8, 0.4), fontsize=8, ncol=2)
    # ===

    fig.suptitle("Thermal monitoring on Pi 4 and Pi Zero",
                 y=1.00, fontsize=12)
    fig.tight_layout()
    save_fig(fig, out_dir, "fig06_thermal_timelines", also_png=also_png)



# Figure 7 - Measurement consistency heatmap
def plot_consistency_heatmap(df: pd.DataFrame, out_dir: Path, *, also_png: bool) -> None:

    df["label"] = (df["category"].str.upper() + " | "+ df["algorithm"].map(algo_label)+ " / "+ df["operation"])

    kem_rows = [f"KEM | {algo_label(a)} / {op}"
        for a in KEM_ALGOS for op in ["keygen", "encaps", "decaps"]
    ]

    sig_rows = [f"SIGNATURE | {algo_label(a)} / {op}"
                for a in SIG_ALGOS for op in ["keygen", "sign", "verify"]
    ]

    row_order = kem_rows + sig_rows
    present = set(df["label"])
    row_order = [r for r in row_order if r in present]

    platform_order = ["desktop", "pi4", "pizero"]
    platform_titles = {"desktop": "Desktop (WSL2)", "pi4": "Pi 4", "pizero": "Pi Zero 2 W"}

    CV_CAP = 1.0 # Clip display at 1.0

    # Build column per platform, then stack into n_rows x 3 matrix
    pivots = {}
    for plat in platform_order:
        sub = df[df["platform"] == plat].copy()
        sub2 = sub.set_index("label")["coefficient_of_variation"].reindex(row_order)
        pivots[plat] = sub2.clip(upper=CV_CAP).to_numpy().reshape(-1, 1)

    matrix = np.hstack([pivots[p] for p in platform_order])

    n_rows = len(row_order)
    fig_height = max(6.0, n_rows * 0.28)
    fig, ax = plt.subplots(figsize=(7, fig_height))

    im = ax.imshow(matrix, aspect="auto", cmap="YlOrRd",
                   vmin=0, vmax=CV_CAP, interpolation="nearest")

    # Axes labels
    ax.set_xticks([0, 1, 2])
    ax.set_xticklabels([platform_titles[p] for p in platform_order], fontsize=9)
    ax.set_yticks(range(n_rows))
    ax.set_yticklabels(row_order, fontsize=7.5)
    ax.tick_params(axis="x", top=True, labeltop=True, bottom=False, labelbottom=False)

    # CV annotations
    for row_i, label in enumerate(row_order):
        for col_i, plat in enumerate(platform_order):
            val = matrix[row_i, col_i]
            text_colour = "white" if val > 0.55 else "black"
            raw_row = df[(df["platform"] == plat) & (df["label"] == label)]
            raw_val = raw_row["coefficient_of_variation"].iloc[0] if not raw_row.empty else 0
            ax.text(col_i, row_i, f"{raw_val:.2f}",
                    ha="center", va="center", fontsize=6.5,
                    color=text_colour, fontweight="normal")

    # KEM/Signature seperator
    n_kem_rows = len(kem_rows)

    if 0 < n_kem_rows < n_rows:
        ax.axhline(n_kem_rows - 0.5, color="black", linewidth=1.2)

    # Colourbar
    cbar = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02)
    cbar.set_label("Coefficient of variation (CV = σ/μ, capped at 1.0)", fontsize=8)
    cbar.ax.tick_params(labelsize=8)
    cbar.set_ticks([0, 0.05, 0.25, 0.5, 0.75, 1.0])
    cbar.set_ticklabels(["0", "0.05", "0.25", "0.50", "0.75", "≥1.0"])

    ax.set_title(
        "Consistency: Coefficient of Variation per algorithm-operation",
        fontsize=9, pad=10,
    )

    fig.tight_layout()
    save_fig(fig, out_dir, "fig07_consistency_heatmap", also_png=also_png)



# Memory table
def write_memory_table(results: pd.DataFrame, tables_dir: Path) -> None:

    tables_dir.mkdir(parents=True, exist_ok=True)

    def build(algos):
        sub = results[results["algorithm"].isin(algos)].copy()

        # RSA-2048 appears for keygen in KEM and Signature, max() takes the higher peak across both
        pivot = (
            sub.groupby(["algorithm", "platform"])["peak_memory_kb"]
            .max()
            .unstack("platform")
            .reindex(algos)[["desktop", "pi4", "pizero"]]
        )
        pivot["overall_max_kb"] = pivot.max(axis=1)
        pivot = pivot.round(2)
        pivot.index = [algo_label(a) for a in pivot.index]
        pivot.columns = ["Desktop", "Pi 4", "Pi Zero 2 W", "Overall max"]
        return pivot

    kem = build(KEM_ALGOS)
    sig = build(SIG_ALGOS)

    md = tables_dir / "memory_peaks.md"
    with md.open("w") as f:
        f.write("# Peak memory per algorithm (KB)\n\n")
        f.write("Max across operations; values from Python `tracemalloc`.\n\n")
        f.write("## KEMs\n\n")
        f.write(kem.to_markdown())
        f.write("\n\n## Signatures\n\n")
        f.write(sig.to_markdown())
        f.write("\n")
    print(f"  wrote {md}")

    tex = tables_dir / "memory_peaks.tex"
    with tex.open("w") as f:
        f.write("% Values in kilobytes from tracemalloc; max across operations per platform.\n\n")
        for df, caption, label in [
            (kem, "Peak memory usage during KEM operations (KB).",       "tab:memory_kem"),
            (sig, "Peak memory usage during signature operations (KB).", "tab:memory_sig"),
        ]:
            body = df.to_latex(float_format="%.2f", column_format="lrrrr",
                               escape=False, index=True, index_names=False)
            f.write("\\begin{table}[htbp]\n\\centering\n"
                    f"\\caption{{{caption}}}\n\\label{{{label}}}\n"
                    + body +
                    "\\end{table}\n\n")
    print(f"  wrote {tex}")




# Main
def main() -> int:

    if not DATA_DIR.exists():
        print(f"ERROR: data directory does not exist: {DATA_DIR}", file=sys.stderr)
        return 1

    try:
        results         = load_results(DATA_DIR)
        transmission    = load_transmission(DATA_DIR)
        degradation     = load_degradation(DATA_DIR)
        consistency     = load_consistency(DATA_DIR)
    except FileNotFoundError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    plots = [
        ("fig01 KEM overview", lambda: plot_kem_overview            (results, OUT_DIR, also_png=ALSO_PNG)),
        ("fig02 signature overview", lambda: plot_sig_overview      (results, OUT_DIR, also_png=ALSO_PNG)),
        ("fig03 transmission costs", lambda: plot_transmission_costs(transmission, OUT_DIR, also_png=ALSO_PNG)),
        ("fig04 SLH-DSA asymmetry", lambda: plot_slh_dsa_asymmetry  (results, OUT_DIR, also_png=ALSO_PNG)),
        ("fig05 Pi degradation", lambda: plot_pi_degradation        (degradation, OUT_DIR, also_png=ALSO_PNG)),
        ("fig06 thermal timelines", lambda: plot_thermal_timelines  (DATA_DIR, OUT_DIR, also_png=ALSO_PNG)),
        ("fig07 consistency heatmap", lambda: plot_consistency_heatmap(consistency, OUT_DIR, also_png=ALSO_PNG))
    ]

    failures = []
    for name, fn in plots:
        print(f"[{name}]")
        try:
            fn()
        except Exception as e:
            print(f"  FAILED: {type(e).__name__}: {e}", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)
            failures.append(name)
        print()

    if failures:
        print(f"Finished with {len(failures)} failure(s): {', '.join(failures)}")
        return 1
    print("All outputs generated successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
