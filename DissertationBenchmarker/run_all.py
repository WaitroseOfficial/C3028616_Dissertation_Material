#!/usr/bin/env python3
"""
PQC Benchmarking Suite - Master Runner
Post-Quantum Cryptography on Performance-Constrained Devices

Usage:
    python run_all.py          # Run everything
    python run_all.py kems     # KEMs only
    python run_all.py sigs     # Signatures only
    python run_all.py test     # Run test benchmarks, 10 iterations instead of 1,000
"""

import sys
import time
from datetime import datetime

import config
from config import get_platform_name
from benchmark_kems import benchmark_all_kems
from benchmark_sigs import benchmark_all_sigs
from utils import get_cpu_temp


def print_banner():
    platform = get_platform_name()
    temp = get_cpu_temp()
    temp_str = f"{temp:.1f}°C" if temp else "N/A"


    print()
    print("Classic & Post-Quantum Benchmarking Suite")
    print("Post-Quantum Cryptography on Constrained Devices")
    print()
    print(f"  Platform: {platform:<45}")
    print(f"  CPU Temp: {temp_str:<45}")
    print(f"  Started:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S'):<45}")
    print()


def main():
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "all"

    if mode == "test":
        config.DEFAULT_ITERATIONS = 10
        mode = "all"
        print("  TEST MODE: 100 iterations per algorithm")

    print_banner()

    start = time.time()

    if mode in ("all", "kems"):
        benchmark_all_kems()

    if mode in ("all", "sigs"):
        benchmark_all_sigs()

    elapsed = time.time() - start
    mins, secs = divmod(elapsed, 60)

    print()
    print(f"Benchmarking complete. Total time: {int(mins)}m {secs:.1f}s")
    print(f"Results saved in results/ directory.")


if __name__ == "__main__":
    main()
