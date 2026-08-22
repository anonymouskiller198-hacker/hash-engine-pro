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
import threading
from concurrent.futures import ProcessPoolExecutor, as_completed
from itertools import islice
from pathlib import Path

# Tkinter imports for GUI
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

HASH_LENGTH_MAP = {
    32: "md5",
    40: "sha1",
    64: "sha256",
    128: "sha512",
}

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
    workers: int | None = None,
    log_callback=print
):
    target_hash = target_hash.strip().lower()
    algo = HASH_LENGTH_MAP.get(len(target_hash))

    if not algo:
        log_callback("[!] Error: Unsupported hash length or unknown algorithm.")
        return

    cpu_count = workers or os.cpu_count() or 4
    log_callback("=" * 60)
    log_callback("  HASH ENGINE PRO - RUNTIME STATUS")
    log_callback("  Author: anonymouskiller198")
    log_callback("=" * 60)
    log_callback(f"[*] Target Hash   : {target_hash}")
    log_callback(f"[*] Algorithm     : {algo.upper()}")
    log_callback(f"[*] Salt           : '{salt}' ({salt_pos})" if salt else "[*] Salt           : Disabled")
    log_callback(f"[*] Mutations      : {'Enabled' if mutate else 'Disabled'}")
    log_callback(f"[*] CPU Cores      : {cpu_count}")
    log_callback("-" * 60)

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

    log_callback("-" * 60)
    log_callback(f"[*] Time Elapsed   : {elapsed:.2f} seconds")
    log_callback(f"[*] Total Hashes   : {total_hashes:,}")
    log_callback(f"[*] Hash Speed     : {hashes_per_sec:,.2f} H/s")
    log_callback("=" * 60)

    if cracked_plaintext:
        log_callback(f"\n[+] SUCCESS! Hash Cracked: '{cracked_plaintext}'\n")
    else:
        log_callback("\n[-] FAILED: Password not found in wordlist.\n")


# ==============================================================================
# GRAPHICAL USER INTERFACE (Tkinter Dark Modern UI)
# ==============================================================================

class HashEngineGUI(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("Hash Engine Pro v1.0 — anonymouskiller198")
        self.geometry("820x680")
        self.minsize(780, 620)

        # Color Palette (Dark Dracula / Cyber Theme)
        self.BG_COLOR = "#0f172a"        # Dark slate blue
        self.PANEL_BG = "#1e293b"        # Card background
        self.TEXT_COLOR = "#f8fafc"      # White
        self.ACCENT_COLOR = "#38bdf8"    # Electric Cyan
        self.SUCCESS_COLOR = "#4ade80"   # Bright Green
        self.MUTED_COLOR = "#94a3b8"     # Muted Gray
        self.ENTRY_BG = "#020617"        # Dark input fields
        self.BTN_BG = "#0284c7"          # Primary Button

        self.configure(bg=self.BG_COLOR)

        self.setup_ui()

    def setup_ui(self):
        # Header Banner
        header_frame = tk.Frame(self, bg=self.PANEL_BG, pady=15, padx=20)
        header_frame.pack(fill="x", side="top")

        title_lbl = tk.Label(
            header_frame,
            text="⚡ HASH ENGINE PRO",
            font=("Segoe UI", 18, "bold"),
            fg=self.ACCENT_COLOR,
            bg=self.PANEL_BG
        )
        title_lbl.pack(anchor="w")

        subtitle_lbl = tk.Label(
            header_frame,
            text="High-Performance Multi-Core Cryptographic Audit Suite | Author: anonymouskiller198",
            font=("Segoe UI", 9),
            fg=self.MUTED_COLOR,
            bg=self.PANEL_BG
        )
        subtitle_lbl.pack(anchor="w", pady=(2, 0))

        # Main Scrollable Form Panel
        form_frame = tk.Frame(self, bg=self.BG_COLOR, padx=20, pady=15)
        form_frame.pack(fill="x")

        # 1. Target Hash Input
        tk.Label(form_frame, text="Target Hash String:", font=("Segoe UI", 10, "bold"), fg=self.TEXT_COLOR, bg=self.BG_COLOR).grid(row=0, column=0, sticky="w", pady=(5, 2))
        self.hash_entry = tk.Entry(form_frame, font=("Consolas", 11), bg=self.ENTRY_BG, fg="#38bdf8", insertbackground="white", relief="flat", highlightthickness=1, highlightbackground=self.MUTED_COLOR)
        self.hash_entry.grid(row=1, column=0, columnspan=2, sticky="ew", ipady=6, pady=(0, 10))
        self.hash_entry.bind("<KeyRelease>", self.on_hash_type)

        self.algo_badge = tk.Label(form_frame, text="Auto-Detecting Algo...", font=("Segoe UI", 9, "bold"), fg=self.MUTED_COLOR, bg=self.BG_COLOR)
        self.algo_badge.grid(row=0, column=1, sticky="e")

        # 2. Wordlist Selection
        tk.Label(form_frame, text="Wordlist Dictionary File:", font=("Segoe UI", 10, "bold"), fg=self.TEXT_COLOR, bg=self.BG_COLOR).grid(row=2, column=0, sticky="w", pady=(5, 2))
        
        wlist_inner_frame = tk.Frame(form_frame, bg=self.BG_COLOR)
        wlist_inner_frame.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(0, 10))

        self.wordlist_entry = tk.Entry(wlist_inner_frame, font=("Segoe UI", 10), bg=self.ENTRY_BG, fg=self.TEXT_COLOR, insertbackground="white", relief="flat", highlightthickness=1, highlightbackground=self.MUTED_COLOR)
        self.wordlist_entry.pack(side="left", fill="x", expand=True, ipady=5)

        browse_btn = tk.Button(wlist_inner_frame, text="Browse File", font=("Segoe UI", 9, "bold"), bg=self.PANEL_BG, fg=self.TEXT_COLOR, activebackground=self.ACCENT_COLOR, relief="flat", padx=12, command=self.browse_wordlist)
        browse_btn.pack(side="right", padx=(8, 0))

        # 3. Options Grid (Salt, Mutations, CPU Cores)
        opts_frame = tk.Frame(form_frame, bg=self.PANEL_BG, padx=12, pady=12)
        opts_frame.grid(row=4, column=0, columnspan=2, sticky="ew", pady=5)

        # Salt Text
        tk.Label(opts_frame, text="Salt Value:", font=("Segoe UI", 9, "bold"), fg=self.TEXT_COLOR, bg=self.PANEL_BG).grid(row=0, column=0, sticky="w")
        self.salt_entry = tk.Entry(opts_frame, font=("Segoe UI", 9), bg=self.ENTRY_BG, fg=self.TEXT_COLOR, insertbackground="white", relief="flat", width=18)
        self.salt_entry.grid(row=0, column=1, sticky="w", padx=(5, 15), ipady=3)

        # Salt Pos
        tk.Label(opts_frame, text="Position:", font=("Segoe UI", 9, "bold"), fg=self.TEXT_COLOR, bg=self.PANEL_BG).grid(row=0, column=2, sticky="w")
        self.salt_pos_var = tk.StringVar(value="suffix")
        pos_dropdown = ttk.Combobox(opts_frame, textvariable=self.salt_pos_var, values=["suffix", "prefix"], state="readonly", width=8)
        pos_dropdown.grid(row=0, column=3, sticky="w", padx=(5, 15))

        # Mutations Checkbox
        self.mutate_var = tk.BooleanVar(value=False)
        mutate_chk = tk.Checkbutton(opts_frame, text="Rule Mutations (-m)", variable=self.mutate_var, font=("Segoe UI", 9, "bold"), fg=self.TEXT_COLOR, bg=self.PANEL_BG, selectcolor=self.ENTRY_BG, activebackground=self.PANEL_BG, activeforeground=self.TEXT_COLOR)
        mutate_chk.grid(row=0, column=4, sticky="w")

        form_frame.columnconfigure(0, weight=1)

        # Start Execution Button
        self.run_btn = tk.Button(
            self,
            text="🚀 START CRACKING ENGINE",
            font=("Segoe UI", 11, "bold"),
            bg=self.BTN_BG,
            fg="white",
            activebackground=self.ACCENT_COLOR,
            relief="flat",
            pady=8,
            command=self.start_cracking_thread
        )
        self.run_btn.pack(fill="x", padx=20, pady=(5, 10))

        # Output Log Box (Terminal Style)
        log_frame = tk.Frame(self, bg=self.BG_COLOR, padx=20, pady=(0, 15))
        log_frame.pack(fill="both", expand=True)

        tk.Label(log_frame, text="Execution Terminal Output:", font=("Segoe UI", 9, "bold"), fg=self.MUTED_COLOR, bg=self.BG_COLOR).pack(anchor="w", pady=(0, 4))

        self.log_text = scrolledtext.ScrolledText(
            log_frame,
            font=("Consolas", 10),
            bg="#020617",
            fg="#4ade80",
            insertbackground="white",
            relief="flat",
            wrap="word"
        )
        self.log_text.pack(fill="both", expand=True)
        self.log("[+] GUI Ready. Enter target hash and select wordlist to launch...\n")

    def browse_wordlist(self):
        filename = filedialog.askopenfilename(title="Select Wordlist File", filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")])
        if filename:
            self.wordlist_entry.delete(0, tk.END)
            self.wordlist_entry.insert(0, filename)

    def on_hash_type(self, event=None):
        val = self.hash_entry.get().strip().lower()
        algo = HASH_LENGTH_MAP.get(len(val))
        if algo:
            self.algo_badge.config(text=f"Detected: {algo.upper()}", fg=self.SUCCESS_COLOR)
        elif len(val) == 0:
            self.algo_badge.config(text="Auto-Detecting Algo...", fg=self.MUTED_COLOR)
        else:
            self.algo_badge.config(text=f"Unknown Length ({len(val)} chars)", fg="#ef4444")

    def log(self, text: str):
        self.log_text.insert(tk.END, text + "\n")
        self.log_text.see(tk.END)

    def start_cracking_thread(self):
        target_hash = self.hash_entry.get().strip()
        wordlist_str = self.wordlist_entry.get().strip()

        if not target_hash:
            messagebox.showerror("Input Error", "Please provide a target hash string.")
            return

        if not wordlist_str or not Path(wordlist_str).exists():
            messagebox.showerror("File Error", "The specified wordlist file does not exist.")
            return

        self.run_btn.config(state="disabled", bg=self.MUTED_COLOR, text="⚡ ENGINE RUNNING...")
        self.log_text.delete("1.0", tk.END)

        salt = self.salt_entry.get().strip()
        salt_pos = self.salt_pos_var.get()
        mutate = self.mutate_var.get()

        def worker():
            run_cracker(
                target_hash=target_hash,
                wordlist_path=Path(wordlist_str),
                salt=salt,
                salt_pos=salt_pos,
                mutate=mutate,
                log_callback=self.log
            )
            self.run_btn.config(state="normal", bg=self.BTN_BG, text="🚀 START CRACKING ENGINE")

        threading.Thread(target=worker, daemon=True).start()

def launch_gui():
    app = HashEngineGUI()
    app.mainloop()

def main():
    if len(sys.argv) == 1:
        launch_gui()
        return

    usage_banner = """
====================================================================
  Hash Engine Pro - High-Performance Multi-Core Hash Cracker
  Developed by: anonymouskiller198
====================================================================
"""

    parser = argparse.ArgumentParser(
        prog="hash_engine_pro.py",
        description=usage_banner,
        add_help=True
    )

    parser.add_argument("hash", nargs="?", type=str, help="Target hex hash string to crack")
    parser.add_argument("-w", "--wordlist", type=Path, metavar="PATH", help="Path to wordlist file")
    parser.add_argument("-s", "--salt", type=str, default="", metavar="STRING", help="Salt string")
    parser.add_argument("--salt-pos", choices=["prefix", "suffix"], default="suffix", help="Salt position")
    parser.add_argument("-m", "--mutate", action="store_true", help="Enable word mutations")
    parser.add_argument("-c", "--chunk-size", type=int, default=10000, metavar="INT", help="Chunk size per batch")
    parser.add_argument("-p", "--processes", type=int, default=None, metavar="INT", help="Number of CPU process workers")

    args = parser.parse_args()

    if not args.hash or not args.wordlist:
        launch_gui()
        return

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
    
