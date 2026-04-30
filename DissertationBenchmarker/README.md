# PQC Benchmarking Suite - C3028616

Benchmarks NIST post-quantum cryptographic algorithms against classical equivalents across multiple hardware platforms.

## Setup

### All platforms

```bash
pip install cryptography liboqs-python
```

### Raspberry Pi (if liboqs-python fails to install)

```bash
sudo apt update
sudo apt install -y cmake gcc g++ libssl-dev python3-dev

git clone https://github.com/open-quantum-safe/liboqs.git
cd liboqs
mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=/usr/local ..
make -j$(nproc)
sudo make install
sudo ldconfig

pip install liboqs-python
```

## Usage

```bash
# Run all benchmarks
python run_all.py

# Run benchmark tests (to ensure program is stable)
python run_all.py tests

# KEMs only
python run_all.py kems

# Signatures only
python run_all.py sigs

# Individual modules
python benchmark_kems.py
python benchmark_sigs.py
```

## Output

Results are saved to `results/` as both CSV and JSON:

- `{platform}_results.csv`
- `{platform}_results.json`

## Configuration

Edit `config.py` to adjust:

- `DEFAULT_ITERATIONS` - default iteration count (1000)
- `TEST_ITERATIONS` - test iteration count (10)
- `ITERATION_OVERRIDES` - per-algorithm overrides (SPHINCS+ defaults to 100)
- `THERMAL_THRESHOLD` - max CPU temp before cooldown pause (65°C)
- `COOLDOWN_SECONDS` - pause between algorithms (2s)
- Algorithm lists (`ALL_KEMS`, `ALL_SIGS`)

## Platforms Tested

| Device | Identifier |
|--------|-----------|
| ThinkPad X1 Carbon Gen 12 | `desktop` |
| Raspberry Pi 4 | `pi4` |
| Raspberry Pi Zero 2 W | `pizero` |

Platform is auto-detected.

