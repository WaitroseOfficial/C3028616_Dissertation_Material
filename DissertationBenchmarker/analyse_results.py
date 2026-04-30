#!/usr/bin/env python3

import csv
import json
import os
import sys

RESULTS_DIR = "results"

PLATFORM_FILES = {
    "desktop": "desktop_results.csv",
    "pi4": "pi4_results.csv",
    "pizero": "pizero_results.csv",
}

ML_KEM_PAIRS = {
    "ML-KEM-512":  ["X25519", "ECDH-P256"],
    "ML-KEM-768":  ["X25519", "ECDH-P256"],
    "ML-KEM-1024": ["X25519", "ECDH-P256"],
}

ML_DSA_PAIRS = {
    "ML-DSA-44": ["Ed25519", "ECDSA-P256", "RSA-2048"],
    "ML-DSA-65": ["Ed25519", "ECDSA-P256", "RSA-2048"],
    "ML-DSA-87": ["Ed25519", "ECDSA-P256", "RSA-2048"],
}

SLH_DSA_PAIRS = {
    "SLH-DSA-PURE-SHAKE-128s": ["Ed25519", "RSA-2048"],
}


def load_csv(filepath):
    rows = []
    with open(filepath, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            for key in ("iterations", "total_ms", "mean_ms", "median_ms",
                        "std_dev_ms", "ops_per_sec", "peak_memory_kb",
                        "public_key_bytes", "private_key_bytes",
                        "ciphertext_bytes", "signature_bytes"):
                val = row.get(key, "")
                if val != "":
                    try:
                        row[key] = float(val)
                    except ValueError:
                        pass
            if row.get("ciphertext_bytes") and row["ciphertext_bytes"] != "":
                row["category"] = "kem"
            elif row.get("signature_bytes") and row["signature_bytes"] != "":
                row["category"] = "signature"

            rows.append(row)
    return rows


def load_all_platforms():
    data = {}
    for plat, filename in PLATFORM_FILES.items():
        path = os.path.join(RESULTS_DIR, filename)
        if os.path.exists(path):
            data[plat] = load_csv(path)
            print(f"  Loaded {path} ({len(data[plat])} rows)")
        else:
            print(f"  Skipping {path} (not found)")
    return data


def lookup(rows, algorithm, operation, category=None):
    for r in rows:
        if r["algorithm"] == algorithm and r["operation"] == operation:
            if category is None or r.get("category") == category:
                return r
    return None


def compute_degradation_ratios(data):
    ratios = []

    pairs = [
        ("pi4", "desktop", "pi4_vs_desktop"),
        ("pizero", "pi4", "pizero_vs_pi4"),
        ("pizero", "desktop", "pizero_vs_desktop"),
    ]

    # Get all algorithm+operation combos from any available platform
    all_combos = set()
    for rows in data.values():
        for r in rows:
            all_combos.add((r["algorithm"], r["operation"], r.get("category", "")))

    for algo, op, category in sorted(all_combos):
        entry = {"algorithm": algo, "operation": op, "category": category}

        for slower, faster, label in pairs:
            if slower not in data or faster not in data:
                continue
            slow_row = lookup(data[slower], algo, op, category)
            fast_row = lookup(data[faster], algo, op, category)
            if slow_row and fast_row:
                fast_mean = fast_row.get("mean_ms", 0)
                slow_mean = slow_row.get("mean_ms", 0)
                if fast_mean and fast_mean > 0:
                    entry[label] = round(slow_mean / fast_mean, 2)

        if len(entry) > 2:
            ratios.append(entry)

    return ratios


def compute_pqc_overhead(data):
    overhead = []

    all_pairs = {**ML_KEM_PAIRS, **ML_DSA_PAIRS, **SLH_DSA_PAIRS}

    for plat, rows in data.items():
        for pqc_algo, classical_algos in all_pairs.items():
            for classical_algo in classical_algos:
                pqc_ops = {r["operation"] for r in rows if r["algorithm"] == pqc_algo}
                classical_ops = {r["operation"] for r in rows if r["algorithm"] == classical_algo}
                common_ops = pqc_ops & classical_ops

                for op in sorted(common_ops):
                    pqc_row = lookup(rows, pqc_algo, op)
                    classical_row = lookup(rows, classical_algo, op)

                    if pqc_row and classical_row:
                        c_mean = classical_row.get("mean_ms", 0)
                        p_mean = pqc_row.get("mean_ms", 0)
                        ratio = (p_mean / c_mean) if c_mean > 0 else None


                        overhead.append({
                            "platform": plat,
                            "pqc_algorithm": pqc_algo,
                            "classical_algorithm": classical_algo,
                            "operation": op,
                            "pqc_mean_ms": p_mean,
                            "classical_mean_ms": c_mean,
                            "overhead_ratio": ratio,
                        })
    return overhead


def compute_transmission_costs(data):
    costs = []
    seen = set()

    for plat, rows in data.items():
        for r in rows:
            algo = r["algorithm"]
            if algo in seen:
                continue

            pub = r.get("public_key_bytes", 0)
            ct = r.get("ciphertext_bytes", "")
            sig = r.get("signature_bytes", "")

            if ct and ct != "":
                costs.append({
                    "algorithm": algo,
                    "type": r.get("type", ""),
                    "public_key_bytes": pub,
                    "ciphertext_bytes": ct,
                    "total_transmission_bytes": pub + ct,
                    "category": "kem",
                })
                seen.add(algo)
            elif sig and sig != "":
                costs.append({
                    "algorithm": algo,
                    "type": r.get("type", ""),
                    "public_key_bytes": pub,
                    "signature_bytes": sig,
                    "total_transmission_bytes": pub + sig,
                    "category": "signature",
                })
                seen.add(algo)

    return sorted(costs, key=lambda x: (x["category"], x["total_transmission_bytes"]))


def compute_consistency(data):
    consistency = []
    for plat, rows in data.items():
        for r in rows:
            mean = r.get("mean_ms", 0)
            std = r.get("std_dev_ms", 0)
            n = r.get("iterations", 0)

            cv = round(std / mean, 4) if mean > 0 else None
            se = round(std / (n ** 0.5), 6) if n > 0 else None

            op = r["operation"]
            if op in ["encaps", "decaps"]:
                category = "kem"
            elif op in ["sign", "verify"]:
                category = "signature"
            else:
                if r.get("signature_bytes", "") not in ("", 0):
                    category = "signature"
                else:
                    category = "kem"

            consistency.append({
                "platform": plat,
                "category": category,
                "algorithm": r["algorithm"],
                "operation": r["operation"],
                "mean_ms": mean,
                "std_dev_ms": std,
                "coefficient_of_variation": cv,
                "standard_error_ms": se,
            })
    return consistency


def print_summary(degradation, overhead, costs, consistency):
    print(f"\n{'='*74}")
    print("  CROSS-PLATFORM DEGRADATION RATIOS")
    print(f"{'='*74}")
    print(f"  {'Algorithm':<26} {'Operation':<10} {'Pi4/Desk':>10} {'PiZ/Pi4':>10} {'PiZ/Desk':>10}")
    print(f"  {'-'*26} {'-'*10} {'-'*10} {'-'*10} {'-'*10}")
    for r in degradation:
        print(f"  {r['algorithm']:<26} {r['operation']:<10} "
              f"{r.get('pi4_vs_desktop', ''):>10} "
              f"{r.get('pizero_vs_pi4', ''):>10} "
              f"{r.get('pizero_vs_desktop', ''):>10}")

    print(f"\n{'='*74}")
    print("  PQC OVERHEAD vs CLASSICAL")
    print(f"{'='*74}")
    print(f"  {'Platform':<10} {'PQC':<26} {'vs':<12} {'Op':<10} {'Ratio':>8}")
    print(f"  {'-'*10} {'-'*26} {'-'*12} {'-'*10} {'-'*8}")
    for r in overhead:
        ratio = r["overhead_ratio"]
        ratio_str = format_ratio(ratio)
        print(f"  {r['platform']:<10} {r['pqc_algorithm']:<26} {r['classical_algorithm']:<12} "
              f"{r['operation']:<10} {ratio_str:>8}")

    print(f"\n{'='*74}")
    print("  TRANSMISSION COSTS (bytes)")
    print(f"{'='*74}")
    print(f"  {'Algorithm':<26} {'Type':<10} {'PubKey':>8} {'CT/Sig':>8} {'Total':>8}")
    print(f"  {'-'*26} {'-'*10} {'-'*8} {'-'*8} {'-'*8}")
    for r in costs:
        ct_or_sig = r.get("ciphertext_bytes", r.get("signature_bytes", ""))
        print(f"  {r['algorithm']:<26} {r['type']:<10} "
              f"{int(r['public_key_bytes']):>8} {int(ct_or_sig):>8} {int(r['total_transmission_bytes']):>8}")

    print(f"\n{'=' * 74}")
    print("  CONSISTENCY (COEFFICIENT OF VARIATION)")
    print(f"{'=' * 74}")
    print(f"  {'Platform':<10} {'Algorithm':<26} {'Operation':<10} {'Mean ms':>10} {'Std Dev':>10} {'CV':>8}")
    print(f"  {'-' * 10} {'-' * 26} {'-' * 10} {'-' * 10} {'-' * 10} {'-' * 8}")
    last_plat = None
    for r in consistency:
        if last_plat is not None and r['platform'] != last_plat:
            print()
        last_plat = r['platform']
        cv = r['coefficient_of_variation']
        cv_str = f"{cv:.4f}" if cv is not None else "N/A"
        print(f"  {r['platform']:<10} {r['algorithm']:<26} {r['operation']:<10} "
              f"{r['mean_ms']:>10.3f} {r['std_dev_ms']:>10.3f} {cv_str:>8}")


def format_ratio(ratio):
    if ratio is None:
        return "N/A"
    if ratio == 0.0:
        return "0x"
    precision = 2
    while precision < 8:
        if round(ratio, precision) != 0.0:
            return f"{round(ratio, precision)}x"
        precision += 1
    return f"{ratio:.2e}x"


def save_json(analysis, filepath):
    with open(filepath, "w") as f:
        json.dump(analysis, f, indent=2)
    print(f"  Saved {filepath}")

def save_csv(rows, fieldnames, filepath):
    with open(filepath, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    print(f"  Saved {filepath}")


def main():
    print("\nPQC Benchmark Analysis")
    print("=" * 40)

    data = load_all_platforms()
    if not data:
        print("No result files found in results/ directory.")
        sys.exit(1)

    degradation = compute_degradation_ratios(data)
    overhead    = compute_pqc_overhead(data)
    costs       = compute_transmission_costs(data)
    consistency = compute_consistency(data)

    print_summary(degradation, overhead, costs, consistency)

    print("\nSaving outputs...")
    save_json(
        {"degradation_ratios": degradation, "pqc_overhead": overhead,
        "transmission_costs": costs, "consistency": consistency},
        os.path.join(RESULTS_DIR, "analysis.json"))

    save_csv(degradation,
         ["algorithm", "operation", "category", "pi4_vs_desktop", "pizero_vs_pi4", "pizero_vs_desktop"],
        os.path.join(RESULTS_DIR, "degradation_ratios.csv"))

    save_csv(overhead,
        ["platform", "pqc_algorithm", "classical_algorithm", "operation",
         "pqc_mean_ms", "classical_mean_ms", "overhead_ratio"],
        os.path.join(RESULTS_DIR, "pqc_overhead.csv"))

    save_csv(costs,
        ["algorithm", "type", "category", "public_key_bytes",
         "ciphertext_bytes", "signature_bytes", "total_transmission_bytes"],
        os.path.join(RESULTS_DIR, "transmission_costs.csv"))

    save_csv(consistency,
        ["platform", "category", "algorithm", "operation",
         "mean_ms", "std_dev_ms","coefficient_of_variation", "standard_error_ms"],
        os.path.join(RESULTS_DIR, "consistency.csv"))


if __name__ == "__main__":
    main()
