"""Read live stdout from the isolated real V-PUFT protocol process in a GUI.

This monitor only displays process output; it does not calculate decisions.
"""

from __future__ import annotations

import argparse
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(output: Path, start_delay_seconds: int) -> None:
    output = output.resolve()
    command = [sys.executable, "-u", str(ROOT / "scripts/record_real_execution_final.py"),
               "protocol", "--output", str(output)]
    pending: queue.Queue[str] = queue.Queue()
    window = tk.Tk()
    window.title("V-PUFT HRW-PS Real Protocol Monitor")
    window.geometry("1500x800")
    window.configure(bg="#0b1930")
    tk.Label(window, text="V-PUFT  |  HRW-PS  |  REAL PROTOCOL EXECUTION",
             bg="#0b1930", fg="white", font=("Segoe UI", 23, "bold"),
             anchor="w", padx=24, pady=14).pack(fill="x")
    tk.Label(window, text="Scenario 5 / C8  •  Density 20  •  Seed 710002  •  8 RSUs / 5 validators  •  QB=4/5",
             bg="#0b1930", fg="#9ed1ff", font=("Segoe UI", 15),
             anchor="w", padx=24, pady=5).pack(fill="x")
    tk.Label(window, text="Stage 2: actual Python code consumes the newly generated SUMO/TraCI trace. One complete case is selected for display.",
             bg="#0b1930", fg="#ffe0a6", font=("Segoe UI", 13),
             anchor="w", padx=24, pady=7).pack(fill="x")
    command_label = "COMMAND  " + " ".join(command)
    tk.Label(window, text=command_label, bg="#182b48", fg="#cfe7ff",
             font=("Consolas", 10), anchor="w", padx=24, pady=8).pack(fill="x")
    body = tk.Text(window, bg="#f7f9fc", fg="#12233c", font=("Consolas", 13),
                   wrap="word", padx=20, pady=15, borderwidth=0)
    body.pack(fill="both", expand=True, padx=16, pady=16)
    body.insert("end", f"Waiting {start_delay_seconds} seconds for screen capture, then starting the actual protocol process...\n")
    body.configure(state="disabled")

    def append(line: str) -> None:
        body.configure(state="normal")
        body.insert("end", line)
        body.see("end")
        body.configure(state="disabled")

    def worker() -> None:
        with (output / "protocol_monitor.log").open("w", encoding="utf-8") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True,
                                       encoding="utf-8", errors="replace", bufsize=1)
            assert process.stdout is not None
            for line in process.stdout:
                log.write(line)
                log.flush()
                pending.put(line)
            pending.put(f"\nProcess exit code: {process.wait()}\n")

    def drain() -> None:
        while True:
            try:
                append(pending.get_nowait())
            except queue.Empty:
                break
        window.after(100, drain)

    window.after(start_delay_seconds * 1000, lambda: threading.Thread(target=worker, daemon=True).start())
    window.after(100, drain)
    window.mainloop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--start-delay", type=int, default=8)
    args = parser.parse_args()
    if not 0 <= args.start_delay <= 120:
        raise ValueError("Documentary start delay must be between 0 and 120 seconds")
    main(args.output, args.start_delay)
