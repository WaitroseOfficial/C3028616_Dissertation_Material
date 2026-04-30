import csv
import json
import os
import statistics
import time
import tracemalloc
from pathlib import Path

from config import COOLDOWN_SECONDS, RESULTS_DIR, THERMAL_THRESHOLD, WARMUP_ITERATIONS

def time_operation(func, iterations, warmup=WARMUP_ITERATIONS):

    # Warmup
    for _ in range(warmup):
        func()

    times = []
    for _ in range(iterations):
        start = time.perf_counter()
        func()
        end = time.perf_counter()
        times.append((end - start) * 1000)

    total_ms = sum(times)
    mean_ms = statistics.mean(times)
    median_ms = statistics.median(times)
    std_dev_ms = statistics.stdev(times) if len(times) > 1 else 0.0
    ops_per_sec = (iterations / total_ms) * 1000 if total_ms > 0 else 0.0

    return {
        "iterations": iterations,
        "total_ms": round(total_ms, 4),
        "mean_ms": round(mean_ms, 6),
        "median_ms": round(median_ms, 6),
        "std_dev_ms": round(std_dev_ms, 6),
        "ops_per_sec": round(ops_per_sec, 2),
    }

def measure_memory(func):

    tracemalloc.start()
    func()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return round(peak / 1024, 2)  # KB

def get_cpu_temp():

    try:
        with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
            return int(f.read().strip()) / 1000.0
    except (FileNotFoundError, ValueError):
        return None

def wait_for_cooldown(threshold=THERMAL_THRESHOLD):

    temp = get_cpu_temp()
    if temp is None:
        time.sleep(COOLDOWN_SECONDS)
        return

    while temp > threshold:
        print(f"Warning: CPU temp {temp:.1f}°C > {threshold}°C, cooling down...")
        time.sleep(5)
        temp = get_cpu_temp()
        if temp is None:
            break

    time.sleep(COOLDOWN_SECONDS)


def measure_sizes(public_key, private_key, extra=None, extra_label="ciphertext"):

    sizes = {
        "public_key_bytes": len(public_key) if public_key else 0,
        "private_key_bytes": len(private_key) if private_key else 0,
    }
    if extra is not None:
        sizes[f"{extra_label}_bytes"] = len(extra)
    return sizes


# --- Results ---

CSV_COLUMNS = [
    "platform",
    "algorithm",
    "type",
    "operation",
    "iterations",
    "total_ms",
    "mean_ms",
    "median_ms",
    "std_dev_ms",
    "ops_per_sec",
    "peak_memory_kb",
    "public_key_bytes",
    "private_key_bytes",
    "ciphertext_bytes",
    "signature_bytes",
]

def ensure_results_dir():
    Path(RESULTS_DIR).mkdir(exist_ok=True)

def save_results_csv(results, platform_name):
    ensure_results_dir()
    filepath = os.path.join(RESULTS_DIR, f"{platform_name}_results.csv")
    file_exists = os.path.exists(filepath)

    with open(filepath, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        if not file_exists:
            writer.writeheader()
        for row in results:
            writer.writerow(row)

    print(f"  Results appended to {filepath}")


def save_results_json(results, platform_name):
    ensure_results_dir()
    filepath = os.path.join(RESULTS_DIR, f"{platform_name}_results.json")

    existing = []
    if os.path.exists(filepath):
        with open(filepath, "r") as f:
            try:
                existing = json.load(f)
            except json.JSONDecodeError:
                existing = []

    existing.extend(results)

    with open(filepath, "w") as f:
        json.dump(existing, f, indent=2)

    print(f"  Results saved to {filepath}")

def save_results(results, platform_name):
    save_results_csv(results, platform_name)
    save_results_json(results, platform_name)
