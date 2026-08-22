"""
Hash Engine Pro - High-Performance Multi-Core Hash Cracker
Author: anonymouskiller198
License: MIT
"""

import argparse
import hashlib
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from itertools import islice
from pathlib import Path

HASH_LENGTH_MAP = {
    32: "md5",
    40: "sha1",
    64: "sha256",
    128: "sha512",
}

class CustomHelpFormatter(argparse.RawDescriptionHelpFormatter, argparse.ArgumentDefaultsHelpFormatter):
    pass

def generate_mutations(word: str) -> list[str]:
    """Applies rule-based transformations to candidate words."""
    mutations = {
        word,
        word.capitalize(),
        word.upper(),
        word.lower(),
    }
    
    suffixes = ["1", "123", "!", "2024", "2025", "2026", "@"]
    for s in suffixes:
        mutations.add(word + s)
        mutations.add(word.capitalize() + s)

    leet = word.replace("a", "@").replace("e", "3").replace("i", "1").replace("o", "0").replace("s", "$")
    if leet != word:
        mutations.add(leet)

    return list(mutations)

def check_chunk(args: tuple) -> tuple[str | None, int]:
    """Worker process: tests a batch of words against the target hash."""
    words, target_hash, algo, salt, salt_pos, mutate = args
    hash_func = getattr(hashlib, algo)
    hashes_tested = 0

    for word in words:
        candidates = generate_mutations(word) if mutate else [word]

        for cand in candidates:
            if salt:
                full_cand = (salt + cand) if salt_pos == "prefix" else (cand + salt)
            else:
                full_cand = cand

            hashes_tested += 1
            if hash_func(full_cand.encode("utf-8")).hexdigest() == target_hash:
                return cand, hashes_tested

    return None, hashes_tested

def chunk_generator(file_path: Path, chunk_size: int = 10000):
    """Reads wordlists in chunks to keep memory usage low."""
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        while True:
            lines = [line.strip() for line in islice(f, chunk_size)]
            if not lines:
                break
            yield lines

def run_cracker(
    target_hash: str,
    wordlist_path: Path,
    salt: str = "",
    salt_pos: str = "suffix",
    mutate: bool = False,
    chunk_size: int = 10000,
    workers: int | None = None
):
    target_hash = target_hash.strip().lower()
    algo = HASH_LENGTH_MAP.get(len(target_hash))

    if not algo:
        print("\n[!] Error: Unsupported hash length or unknown algorithm.")
        return

    cpu_count = workers or os.cpu_count() or 4
    print("\n" + "=" * 60)
    print("  HASH ENGINE PRO - RUNTIME STATUS")
    print("  Author: anonymouskiller198")
    print("=" * 60)
    print(f"[*] Target Hash   : {target_hash}")
    print(f"[*] Algorithm     : {algo.upper()}")
    print(f"[*] Salt           : '{salt}' ({salt_pos})" if salt else "[*] Salt           : Disabled")
    print(f"[*] Mutations      : {'Enabled' if mutate else 'Disabled'}")
    print(f"[*] CPU Cores      : {cpu_count}")
    print("-" * 60)

    start_time = time.perf_counter()
    total_hashes = 0
    cracked_plaintext = None

    with ProcessPoolExecutor(max_workers=cpu_count) as executor:
        futures = set()

        for chunk in chunk_generator(wordlist_path, chunk_size):
            task_args = (chunk, target_hash, algo, salt, salt_pos, mutate)
            futures.add(executor.submit(check_chunk, task_args))

            if len(futures) >= cpu_count * 4:
                for completed in as_completed(futures):
                    futures.remove(completed)
                    res_word, tested_count = completed.result()
                    total_hashes += tested_count
                    if res_word:
                        cracked_plaintext = res_word
                        executor.shutdown(wait=False, cancel_futures=True)
                        break
                if cracked_plaintext:
                    break

        if not cracked_plaintext:
            for completed in as_completed(futures):
                res_word, tested_count = completed.result()
                total_hashes += tested_count
                if res_word and not cracked_plaintext:
                    cracked_plaintext = res_word
                    executor.shutdown(wait=False, cancel_futures=True)

    elapsed = time.perf_counter() - start_time
    hashes_per_sec = total_hashes / elapsed if elapsed > 0 else total_hashes

    print("-" * 60)
    print(f"[*] Time Elapsed   : {elapsed:.2f} seconds")
    print(f"[*] Total Hashes   : {total_hashes:,}")
    print(f"[*] Hash Speed     : {hashes_per_sec:,.2f} H/s")
    print("=" * 60)

    if cracked_plaintext:
        print(f"\n[+] SUCCESS! Hash Cracked: '{cracked_plaintext}'\n")
    else:
        print("\n[-] FAILED: Password not found in wordlist.\n")

def interactive_wizard():
    """Guided interactive UI for users launching without CLI arguments."""
    print("=" * 66)
    print("  HASH ENGINE PRO v1.0 - Interactive Wizard (Full Assist)")
    print("  Author: anonymouskiller198")
    print("=" * 66)
    print("[!] No command-line arguments detected. Launching interactive setup...\n")

    # Step 1: Input Hash
    while True:
        target_hash = input("[?] Enter target hash string: ").strip()
        if not target_hash:
            print("[!] Target hash cannot be empty.\n")
            continue
        algo = HASH_LENGTH_MAP.get(len(target_hash.lower()))
        if not algo:
            print(f"[!] Invalid hash length ({len(target_hash)} hex chars). Supported: MD5 (32), SHA1 (40), SHA256 (64), SHA512 (128).\n")
            continue
        print(f"[+] Detected Algorithm: {algo.upper()}\n")
        break

    # Step 2: Input Wordlist
    while True:
        wlist_str = input("[?] Enter path to wordlist file (e.g. passwords.txt): ").strip()
        wordlist_path = Path(wlist_str)
        if not wordlist_path.exists() or not wordlist_path.is_file():
            print(f"[!] File not found: '{wlist_str}'. Please check path and try again.\n")
            continue
        break

    # Step 3: Salting Options
    salt = ""
    salt_pos = "suffix"
    use_salt = input("\n[?] Do you want to apply a cryptographic salt? (y/N): ").strip().lower()
    if use_salt in ["y", "yes"]:
        salt = input("    -> Enter salt string: ").strip()
        pos_choice = input("    -> Position (1: Suffix [word+salt], 2: Prefix [salt+word]) [Default: 1]: ").strip()
        if pos_choice == "2":
            salt_pos = "prefix"

    # Step 4: Rule-based Mutations
    use_mutate = input("\n[?] Enable rule-based candidate mutations? (y/N): ").strip().lower()
    mutate = use_mutate in ["y", "yes"]

    # Step 5: Advanced Performance Setup
    workers = None
    chunk_size = 10000
    custom_perf = input("\n[?] Custom hardware performance tuning? (y/N): ").strip().lower()
    if custom_perf in ["y", "yes"]:
        try:
            proc_in = input(f"    -> CPU Process Workers [Default: All {os.cpu_count() or 4} Cores]: ").strip()
            if proc_in:
                workers = int(proc_in)
            chunk_in = input("    -> Chunk Batch Size [Default: 10000]: ").strip()
            if chunk_in:
                chunk_size = int(chunk_in)
        except ValueError:
            print("[!] Invalid numeric input. Reverting to optimized default settings.")

    print("\n[*] Launching Hash Engine Pro...")
    run_cracker(
        target_hash=target_hash,
        wordlist_path=wordlist_path,
        salt=salt,
        salt_pos=salt_pos,
        mutate=mutate,
        chunk_size=chunk_size,
        workers=workers
    )

def main():
    if len(sys.argv) == 1:
        interactive_wizard()
        return

    usage_banner = """
====================================================================
  Hash Engine Pro - High-Performance Multi-Core Hash Cracker
  Developed by: anonymouskiller198
====================================================================
Supported Algorithms: MD5 (32 hex), SHA1 (40 hex), SHA256 (64 hex), SHA512 (128 hex)
"""

    examples_text = """
EXEMPLARY USAGE & COMMANDS:

  1. Interactive Assist Mode (No arguments):
     python hash_engine_pro.py

  2. Basic Hash Crack:
     python hash_engine_pro.py 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt

  3. Salted Hash Crack:
     python hash_engine_pro.py <HASH> -w rockyou.txt -s "secret123" --salt-pos suffix

  4. Advanced Rule-Based Mutations:
     python hash_engine_pro.py <HASH> -w wordlist.txt -m
"""

    parser = argparse.ArgumentParser(
        prog="hash_engine_pro.py",
        description=usage_banner,
        epilog=examples_text,
        formatter_class=CustomHelpFormatter,
        add_help=True
    )

    parser.add_argument("hash", type=str, help="Target hex hash string to crack")
    parser.add_argument("-w", "--wordlist", type=Path, required=True, metavar="PATH", help="Path to wordlist file")

    salt_group = parser.add_argument_group("Salting Options")
    salt_group.add_argument("-s", "--salt", type=str, default="", metavar="STRING", help="Salt string")
    salt_group.add_argument("--salt-pos", choices=["prefix", "suffix"], default="suffix", help="Salt position")

    mutation_group = parser.add_argument_group("Mutation Options")
    mutation_group.add_argument("-m", "--mutate", action="store_true", help="Enable word mutations")

    performance_group = parser.add_argument_group("Performance Options")
    performance_group.add_argument("-c", "--chunk-size", type=int, default=10000, metavar="INT", help="Chunk size per batch")
    performance_group.add_argument("-p", "--processes", type=int, default=None, metavar="INT", help="Number of CPU process workers")

    args = parser.parse_args()

    if not args.wordlist.exists():
        parser.error(f"Wordlist file not found: {args.wordlist}")

    run_cracker(
        target_hash=args.hash,
        wordlist_path=args.wordlist,
        salt=args.salt,
        salt_pos=args.salt_pos,
        mutate=args.mutate,
        chunk_size=args.chunk_size,
        workers=args.processes
    )

if __name__ == "__main__":
    main()
                                     
