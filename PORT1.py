import socket
import threading
import time
import queue
import sys
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import re

COMMON_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
    3306: 'MySQL', 3389: 'RDP', 5900: 'VNC', 8080: 'HTTP-Alt'
}

IMPORTANT_PORTS = [21, 22, 80, 443]


class PortScanner:
    def __init__(self, target, start_port, end_port, timeout=0.5, max_workers=500):
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.timeout = timeout
        self.max_workers = max_workers
        self._stop_event = threading.Event()

        self.total_ports = max(0, end_port - start_port + 1)
        self.scanned_count = 0
        self.open_ports = []
        self._lock = threading.Lock()
        self.result_queue = queue.Queue()

    def stop(self):
        self._stop_event.set()

    def resolve_target(self):
        return socket.gethostbyname(self.target)

    def _scan_port(self, port):
        if self._stop_event.is_set():
            return

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            result = s.connect_ex((self.target, port))

            if result == 0:
                service = COMMON_PORTS.get(port, 'Unknown')
                banner = ""

                try:
                    s.send(b"Hello\r\n")
                    banner = s.recv(1024).decode().strip()
                except:
                    banner = "No banner"

                with self._lock:
                    self.open_ports.append((port, service, banner))

                self.result_queue.put(('open', port, service, banner))

            s.close()

        except Exception:
            pass

        finally:
            with self._lock:
                self.scanned_count += 1
            self.result_queue.put(('progress', self.scanned_count, self.total_ports))

    def run(self):
        sem = threading.Semaphore(self.max_workers)
        threads = []

        for port in range(self.start_port, self.end_port + 1):
            if self._stop_event.is_set():
                break

            sem.acquire()
            t = threading.Thread(target=self._worker_wrapper, args=(sem, port), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        self.result_queue.put(('done', None, None))

    def _worker_wrapper(self, sem, port):
        try:
            self._scan_port(port)
        finally:
            sem.release()


class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("Network Port Scanner - Professional UI")
        self.geometry("750x550")

        style = ttk.Style()
        style.theme_use('clam')

        self.scanner = None
        self.scanner_thread = None
        self.start_time = None

        self._build_ui()

    def _build_ui(self):
        frm_top = ttk.LabelFrame(self, text="Scan Settings")
        frm_top.pack(fill="x", padx=10, pady=10)

        ttk.Label(frm_top, text="Target (IP / Hostname):").grid(row=0, column=0, padx=8, pady=8)
        self.ent_target = ttk.Entry(frm_top, width=30)
        self.ent_target.grid(row=0, column=1)

        ttk.Label(frm_top, text="Start Port:").grid(row=0, column=2)
        self.ent_start = ttk.Entry(frm_top, width=8)
        self.ent_start.insert(0, "1")
        self.ent_start.grid(row=0, column=3)

        ttk.Label(frm_top, text="End Port:").grid(row=0, column=4)
        self.ent_end = ttk.Entry(frm_top, width=8)
        self.ent_end.insert(0, "1024")
        self.ent_end.grid(row=0, column=5)

        ttk.Label(frm_top, text="Speed:").grid(row=1, column=0)
        self.speed = tk.StringVar(value="Medium")
        ttk.Combobox(frm_top, textvariable=self.speed,
                     values=["Slow", "Medium", "Fast"], width=12).grid(row=1, column=1)

        ttk.Label(frm_top, text="Scan Type:").grid(row=1, column=2)
        self.scan_type = tk.StringVar(value="Full")
        ttk.Combobox(frm_top, textvariable=self.scan_type,
                     values=["Common", "Full", "Custom"], width=12).grid(row=1, column=3)

        self.btn_start = ttk.Button(frm_top, text="Start Scan", command=self.start_scan)
        self.btn_start.grid(row=1, column=4, padx=5)

        self.btn_stop = ttk.Button(frm_top, text="Stop", command=self.stop_scan)
        self.btn_stop.grid(row=1, column=5)

        frm_status = ttk.LabelFrame(self, text="Status")
        frm_status.pack(fill="x", padx=10, pady=5)

        self.status = tk.StringVar(value="Idle")
        ttk.Label(frm_status, textvariable=self.status).pack(side="left", padx=10)

        self.elapsed = tk.StringVar(value="Elapsed: 0s")
        ttk.Label(frm_status, textvariable=self.elapsed).pack(side="right", padx=10)

        self.progress = ttk.Progressbar(frm_status, orient="horizontal", mode="determinate")
        self.progress.pack(fill="x", padx=10, pady=8)

        frm_results = ttk.LabelFrame(self, text="Open Ports")
        frm_results.pack(fill="both", expand=True, padx=10, pady=5)

        self.txt = tk.Text(frm_results, wrap="none", height=15)
        self.txt.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=10)

        scroll_y = ttk.Scrollbar(frm_results, orient="vertical", command=self.txt.yview)
        scroll_y.pack(side="right", fill="y")
        self.txt.configure(yscrollcommand=scroll_y.set)

        self.txt.tag_config("open", foreground="green")
        self.txt.tag_config("important", foreground="red")
        self.txt.tag_config("info", foreground="blue")

        frm_bottom = ttk.Frame(self)
        frm_bottom.pack(fill="x", padx=10, pady=10)

        ttk.Button(frm_bottom, text="Clear", command=self.clear_text).pack(side="left")
        ttk.Button(frm_bottom, text="Save Results", command=self.save).pack(side="right")

    def start_scan(self):
        target = self.ent_target.get()

        if not re.match(r"^[a-zA-Z0-9.\-]+$", target):
            messagebox.showerror("Error", "Invalid target")
            return

        start = int(self.ent_start.get())
        end = int(self.ent_end.get())

        if self.scan_type.get() == "Common":
            start, end = 1, 1024
        elif self.scan_type.get() == "Full":
            start, end = 1, 65535

        speed = self.speed.get()
        if speed == "Slow":
            timeout, workers = 1, 100
        elif speed == "Fast":
            timeout, workers = 0.2, 800
        else:
            timeout, workers = 0.5, 500

        self.scanner = PortScanner(target, start, end, timeout, workers)

        try:
            ip = self.scanner.resolve_target()
            self.txt.insert(tk.END, f"Target: {target} ({ip})\n\n")
        except:
            messagebox.showerror("Error", "DNS failed")
            return
        self.txt.insert(tk.END, "Scanning started...\n", "info")
        self.start_time = time.time()
        self.update_elapsed()

        self.scanner_thread = threading.Thread(target=self.scanner.run, daemon=True)
        self.scanner_thread.start()

        self.after(50, self.update_ui)

    def update_ui(self):
        try:
            while True:
                msg = self.scanner.result_queue.get_nowait()

                if msg[0] == 'open':
                    port, service, banner = msg[1:]

                    if port in IMPORTANT_PORTS:
                        self.txt.insert(tk.END, f"🔥 IMPORTANT Port {port} ({service}) | {banner}\n", "important")
                    else:
                        self.txt.insert(tk.END, f"[+] Port {port} ({service}) | {banner}\n", "open")

                elif msg[0] == 'progress':
                    scanned, total = msg[1:]
                    self.progress["maximum"] = total
                    self.progress["value"] = scanned

                    elapsed = time.time() - self.start_time
                    rate = scanned / elapsed if elapsed > 0 else 1
                    eta = (total - scanned) / rate if rate else 0

                    self.status.set(f"Scanning... {scanned}/{total} | ETA: {eta:.1f}s")

                elif msg[0] == 'done':
                    self.status.set("Completed")

        except queue.Empty:
            pass

        if self.scanner_thread.is_alive():
            self.after(50, self.update_ui)

    def update_elapsed(self):
        if self.start_time:
            elapsed = time.time() - self.start_time
            self.elapsed.set(f"Elapsed: {elapsed:.2f}s")
            self.after(200, self.update_elapsed)

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()

    def clear_text(self):
        self.txt.delete("1.0", tk.END)

    def save(self):
        file = filedialog.asksaveasfilename(defaultextension=".csv")
        if not file:
            return

        with open(file, "w") as f:
            f.write("Port,Service,Banner\n")
            for p, s, b in self.scanner.open_ports:
                f.write(f"{p},{s},{b}\n")


if __name__ == "__main__":
    app = ScannerGUI()
    app.mainloop()