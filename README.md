# Hash Engine Pro ⚡

Hash Engine Pro is a high-performance, multi-core Python cryptographic hash auditing engine created by anonymouskiller198. By utilizing Python's concurrent.futures.ProcessPoolExecutor, it bypasses the Global Interpreter Lock (GIL) to scale dictionary attacks across all available CPU cores.

# 🌟 Key Features

Multi-Core Parallel Execution: Distributes wordlist candidate evaluation across all system hardware threads.
IPC Chunk Batching: Streams candidate words in batched chunks (10,000 words/chunk) to eliminate inter-process communication overhead.
Auto-Algorithm Detection: Identifies MD5, SHA-1, SHA-256, and SHA-512 formats dynamically from input hex string length.
Cryptographic Salting: Supports prefix (salt + word) and suffix (word + salt) injection configurations.
Rule-Based Mutations: Expands base candidate lists with casing variations, leetspeak, and common password suffixes.
Real-Time Benchmarking: Tracks total candidate hash computations and outputs live Hashes Per Second (H/s) execution throughput.
Memory Efficiency: Uses streaming line generators to read multi-gigabyte wordlists (e.g., rockyou.txt) without RAM exhaustion.

# 💻 Installation & Quick Start

Prerequisites
Python 3.10 or higher
Standard library only (Zero third-party pip packages required for runtime)
Setup
# Clone the repository
git clone https://github.com/anonymouskiller198/hash-engine-pro.git
  
cd hash-engine-pro

# Verify installation & view help screen
python hash_engine_pro.py -h

# 📖 Usage Examples
Attack ScenarioCommand
Basic Crackpython hash_engine_pro.py 5f4dcc3b5aa765d61d8327deb882cf99 -w passwords.txt
Salted Targetpython hash_engine_pro.py <HASH> -w rockyou.txt -s "secret123" --salt-pos suffix
Mutation Modepython hash_engine_pro.py <HASH> -w wordlist.txt -m
Max Multi-Core Performancepython hash_engine_pro.py <HASH> -w rockyou.txt -m -p 8 -c 20000

# 📊 Performance Benchmarks

Metrics recorded on an 8-core CPU setup auditing MD5 and SHA-256 targets:
Architecture ModeActive CPU CoresAvg Speed (H/s)Performance Gain
Single-Thread Loop1 Core~420,000 H/s1.0x (Baseline)
Standard Multi-Process4 Cores~180,000 H/s0.4x (IPC Overhead)
Hash Engine Pro (Batched)4 Cores~1,580,000 H/s3.76x
Hash Engine Pro (Batched)8 Cores~3,120,000 H/s7.42x

# 🛡️ Disclaimer & License

This tool is created by anonymouskiller198 strictly for educational purposes, authorized security auditing, and defensive research. Distributed under the MIT License.
