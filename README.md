# Hash Engine Pro ⚡

![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Build](https://img.shields.io/badge/build-passing-brightgreen.svg)
![Architecture](https://img.shields.io/badge/architecture-multiprocessing-orange.svg)

**Hash Engine Pro** is a high-performance, multi-core Python cryptographic hash auditing engine designed for security researchers, SOC analysts, and penetration testers. By utilizing Python's `concurrent.futures.ProcessPoolExecutor`, it bypasses the Global Interpreter Lock (GIL) and distributes heavy dictionary hashing across all available hardware CPU cores.

---

## 🌟 Key Features

- 🚀 **Multi-Core Parallel Execution:** Spawns worker process pools that scale linearly across multi-core systems.
- ⚡ **IPC Chunk Batching:** Eliminates inter-process IPC bottleneck by streaming batched wordlist chunks (e.g., 10,000 words per process transmission).
- 🔍 **Automatic Algorithm Detection:** Automatically identifies hash algorithms (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`) based on string length.
- 🧂 **Salt Injection Support:** Supports prefix and suffix salting configurations for audited hash dumps (`salt + word` or `word + salt`).
- 🧬 **Rule-Based Password Mutations:** Dynamically expands candidate coverage with rule transformations (casing, leetspeak, common numeric/symbol suffixes).
- 📊 **Real-Time Benchmarking:** Tracks total candidate evaluations and displays live **Hashes Per Second (H/s)** execution throughput.
- 🛡️ **Zero RAM Exhaustion:** Uses streaming generators to process multi-gigabyte wordlists (e.g., `rockyou.txt`) with minimal memory footprint.

---

## 🏗️ Architecture & Processing Flow
┌─────────────────────────────────┐
│   Input Target Hash & Options   │
└────────────────┬────────────────┘
│
┌───────────────▼───────────────┐
│ Automatic Algorithm Detection  │
│ (MD5 / SHA1 / SHA256 / SHA512)│
└───────────────┬───────────────┘
│
┌───────────────▼───────────────┐
│ Memory-Safe Chunk Generator   │
│    (Streams 10,000 lines)     │
└───────────────┬───────────────┘
│
┌────────────────────────────┼────────────────────────────┐
│                            │                            │
┌──────────▼──────────┐      ┌──────────▼──────────┐      ┌──────────▼──────────┐
│ Process Worker #1   │      │ Process Worker #2   │      │ Process Worker #N   │
│ - Mutations (-m)    │      │ - Mutations (-m)    │      │ - Mutations (-m)    │
│ - Salt Application  │      │ - Salt Application  │      │ - Salt Application  │
│ - Hash Comparison   │      │ - Hash Comparison   │      │ - Hash Comparison   │
└──────────┬──────────┘      └──────────┬──────────┘      └──────────┬──────────┘
│                            │                            │
└────────────────────────────┼────────────────────────────┘
│
┌───────────────▼───────────────┐
│   Early Match / Shutdown      │
│   Prints Plaintext & H/s      │
└───────────────────────────────┘
---

## 💻 Installation & Quick Start

### Prerequisites
- Python 3.10 or higher
- Standard library dependencies only (Zero external runtime package requirements!)

### Installation
```bash
# Clone repository
git clone [https://github.com/your-username/hash-engine-pro.git](https://github.com/your-username/hash-engine-pro.git)
cd hash-engine-pro

# Verify installation
python hash_engine_pro.py --help
