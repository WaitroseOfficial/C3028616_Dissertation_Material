#!/usr/bin/env python3
"""
Thermal Monitor for Raspberry Pi Platforms

Samples CPU temperature every second and writes a timestamped CSV log containing
timestamp, elapsed_s, temp_c and throttled columns
to results/{platform}_thermal.csv. Stop and save with Ctrl + C.
"""

import csv
import os
import subprocess
import sys
import threading
import time
from datetime import datetime

RESULTS_DIR = "results"

def get_platform_name():
    try:
        with open("/proc/device-tree/model", "r") as f:
            model = f.read().strip().lower()
            if "zero 2" in model:
                return "pizero"
            elif "pi 4" in model:
                return "pi4"
            return "pi_unknown"
    except FileNotFoundError:
        return "unknown"


def read_cpu_temp():
    try:
        with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
            return int(f.read().strip()) / 1000.0
    except (FileNotFoundError, ValueError):
        return None


def read_throttle_status():
    try:
        result = subprocess.run(
            ["vcgencmd", "get_throttled"],
            capture_output=True, text=True, timeout=2,
        )
        raw = result.stdout.strip().split("=")[-1]
        val = int(raw, 16)

        return {
            "throttled": bool(val & (1 << 1)),      # bit 1: arm freq capped NOW
            "freq_capped": bool(val & (1 << 2)),    # bit 2: currently throttled
            "under_voltage": bool(val & (1 << 0)),  # bit 0: under-voltage NOW
            "raw_hex": raw,
        }
    except (FileNotFoundError, subprocess.TimeoutExpired, ValueError):
        return None


class ThermalMonitor:

    def __init__(self, interval=1.0):
        self.interval = interval
        self.readings = []
        self._running = False
        self._thread = None
        self._start_time = None

    def start(self):
        self._running = True
        self._start_time = time.monotonic()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        print(f"  Thermal monitor started (sampling every {self.interval}s)")

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        print(f"  Thermal monitor stopped ({len(self.readings)} readings)")

    def _loop(self):
        while self._running:
            temp = read_cpu_temp()
            throttle = read_throttle_status()
            elapsed = time.monotonic() - self._start_time

            reading = {
                "timestamp": datetime.now().isoformat(),
                "elapsed_s": round(elapsed, 1),
                "temp_c": temp,
                "throttled": throttle["throttled"] if throttle else None,
                "freq_capped": throttle["freq_capped"] if throttle else None,
                "under_voltage": throttle["under_voltage"] if throttle else None,
                "throttle_raw": throttle["raw_hex"] if throttle else None,
            }
            self.readings.append(reading)
            time.sleep(self.interval)

    def save(self, filepath=None):
        if not self.readings:
            print("No thermal readings to save.")
            return

        if filepath is None:
            os.makedirs(RESULTS_DIR, exist_ok=True)
            platform = get_platform_name()
            filepath = os.path.join(RESULTS_DIR, f"{platform}_thermal.csv")

        fieldnames = [
            "timestamp", "elapsed_s", "temp_c",
            "throttled", "freq_capped", "under_voltage", "throttle_raw",
        ]
        with open(filepath, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(self.readings)

        print(f"Thermal log saved to {filepath}")

    def summary(self):
        if not self.readings:
            print("No readings.")
            return

        temps = [r["temp_c"] for r in self.readings if r["temp_c"] is not None]
        throttle_count = sum(1 for r in self.readings if r.get("throttled"))
        total = len(self.readings)

        if temps:
            print(f"\n  Thermal Summary:")
            print(f"    Readings:     {total}")
            print(f"    Duration:     {self.readings[-1]['elapsed_s']:.0f}s")
            print(f"    Min temp:     {min(temps):.1f}°C")
            print(f"    Max temp:     {max(temps):.1f}°C")
            print(f"    Mean temp:    {sum(temps)/len(temps):.1f}°C")
            print(f"    Throttled:    {throttle_count}/{total} readings")
            print(f"{    100*throttle_count/total:.1f}%")



# main
def main():
    temp = read_cpu_temp()
    if temp is None:
        print("Cannot read CPU temperature. Please check platform.")
        sys.exit(1)

    platform = get_platform_name()
    print(f"\nThermal Monitor - {platform}")
    print(f"Current temp: {temp:.1f}°C")
    print(f"Logging every 1 second. Press Ctrl+C to stop.\n")

    monitor = ThermalMonitor(interval=1.0)
    monitor.start()

    try:
        while True:
            time.sleep(1)
            # Print live reading
            latest = monitor.readings[-1] if monitor.readings else None
            if latest:
                throttle_str = " [THROTTLED]" if latest.get("throttled") else ""
                print(f"  {latest['elapsed_s']:>6.0f}s  {latest['temp_c']:.1f}°C{throttle_str}",
                      end="\r")
    except KeyboardInterrupt:
        print()

    monitor.stop()
    monitor.summary()
    monitor.save()


if __name__ == "__main__":
    main()
