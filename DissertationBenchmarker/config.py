"""
PQC Benchmarking Configuration
Post-Quantum Cryptography on Performance-Constrained Devices
"""

import platform
import socket

# --- Iteration counts ---
DEFAULT_ITERATIONS = 1000
WARMUP_ITERATIONS = 10

# Per-algorithm overrides (slow algorithms get fewer iterations)
ITERATION_OVERRIDES = {
    "SLH-DSA-PURE-SHAKE-128s": 100,
}

# Cooldown between algorithm benchmarks (seconds)
COOLDOWN_SECONDS = 2

# Thermal throttle threshold (Celsius) - Pi only
THERMAL_THRESHOLD = 65

# --- KEM algorithms ---
CLASSICAL_KEMS = [
    "ECDH-P256",
    "X25519",
    "RSA-2048",
]

PQC_KEMS = [
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
]

ALL_KEMS = CLASSICAL_KEMS + PQC_KEMS

# --- Signature algorithms ---
CLASSICAL_SIGS = [
    "ECDSA-P256",
    "Ed25519",
    "RSA-2048",
]

PQC_SIGS = [
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-PURE-SHAKE-128s",
]

ALL_SIGS = CLASSICAL_SIGS + PQC_SIGS

# --- liboqs algorithm name mapping ---

LIBOQS_KEM_NAMES = {
    "ML-KEM-512": "ML-KEM-512",
    "ML-KEM-768": "ML-KEM-768",
    "ML-KEM-1024": "ML-KEM-1024",
}

LIBOQS_SIG_NAMES = {
    "ML-DSA-44": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
    "SLH-DSA-PURE-SHAKE-128s": "SLH_DSA_PURE_SHAKE_128S",
}

# --- Output ---
RESULTS_DIR = "results"

# Message to sign/verify in signature benchmarks
SIGN_MESSAGE = b"Benchmark test message for benchmarking program, roughly the size of a short to medium sentence."


def get_platform_name():
    node = socket.gethostname().lower()
    machine = platform.machine().lower()
    system = platform.system()

    if "x1carbon" in node or "thinkpad" in node:
        return "desktop"

    # Detect Raspberry Pi model from /proc/cpuinfo or device-tree
    try:
        with open("/proc/device-tree/model", "r") as f:
            model = f.read().strip().lower()
            if "zero 2" in model:
                return "pizero"
            elif "pi 4" in model or "pi4" in model:
                return "pi4"
            elif "raspberry" in model:
                return "pi_unknown"
    except FileNotFoundError:
        pass

    # Fallback heuristics
    if machine in ("aarch64", "armv7l"):
        return "pi_unknown"
    if system == "Windows" or "x86_64" in machine or "amd64" in machine.lower():
        return "desktop"

    return node


def get_iterations(algorithm_name):
    return ITERATION_OVERRIDES.get(algorithm_name, DEFAULT_ITERATIONS)
