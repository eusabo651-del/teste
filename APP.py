"""
FAKHER ASSEMBLY PROXY — Desktop GUI
"""
import os
import socket
import subprocess
import socket
import sys
import threading
import time
import webbrowser
import tkinter as tk
from pathlib import Path
from tkinter import ttk, messagebox, filedialog

ROOT = Path(__file__).resolve().parent
PAYLOAD_DIR = ROOT / "payload"
SOURCE_DIR = ROOT / "source"

BG       = "#0a0c10"
SF       = "#111520"
SF2      = "#161b28"
BR       = "#1e2535"
BR2      = "#2a3550"
FG       = "#c8d4e8"
DIM      = "#5a6a85"
AC       = "#00d4ff"
OK       = "#22d36b"
WARN     = "#f59e0b"
DANGER   = "#ef4444"


def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


class App:
    def __init__(self, root):
        self.root = root
        self.proc = None
        self.log_thread = None
        self._stop_log = False
        self._channel_job = None

        root.title("Fakher Assembly Proxy")
        root.configure(bg=BG)
        root.geometry("780x620")
        root.minsize(680, 540)

        self._build_ui()
        self._update_status()

    def _build_ui(self):
        # ─── Header ──────────────────────────────────────────────
        head = tk.Frame(self.root, bg=BG)
        head.pack(fill="x", padx=20, pady=(18, 10))

        tk.Label(head, text="FAKHER ASSEMBLY PROXY",
                 bg=BG, fg=AC, font=("Segoe UI", 18, "bold"),
                 ).pack(anchor="w")
        tk.Label(head, text="iOS 1.132.10  ·  Local Desktop",
                 bg=BG, fg=DIM, font=("Consolas", 9),
                 ).pack(anchor="w", pady=(2, 0))

        # ─── Status card ─────────────────────────────────────────
        stat = tk.Frame(self.root, bg=SF, highlightbackground=BR, highlightthickness=1)
        stat.pack(fill="x", padx=20, pady=8)

        row = tk.Frame(stat, bg=SF)
        row.pack(fill="x", padx=16, pady=12)

        # Status dot
        self.status_dot = tk.Label(row, text="●", bg=SF, fg=DIM, font=("Segoe UI", 14))
        self.status_dot.grid(row=0, column=0, sticky="w")
        self.status_text = tk.Label(row, text="STOPPED", bg=SF, fg=DIM,
                                     font=("Consolas", 10, "bold"))
        self.status_text.grid(row=0, column=1, sticky="w", padx=(6, 24))

        tk.Label(row, text="IP:", bg=SF, fg=DIM, font=("Consolas", 9)
                 ).grid(row=0, column=2, sticky="w")
        self.ip_label = tk.Label(row, text=local_ip(), bg=SF, fg=OK,
                                  font=("Consolas", 10, "bold"))
        self.ip_label.grid(row=0, column=3, sticky="w", padx=(4, 16))

        tk.Label(row, text="PORT:", bg=SF, fg=DIM, font=("Consolas", 9)
                 ).grid(row=0, column=4, sticky="w")
        self.port_label = tk.Label(row, text="7777", bg=SF, fg=OK,
                                    font=("Consolas", 10, "bold"))
        self.port_label.grid(row=0, column=5, sticky="w", padx=(4, 16))

        tk.Button(row, text="Copy", command=self._copy_proxy,
                  bg=SF2, fg=FG, bd=0, padx=10, pady=2,
                  activebackground=BR2, activeforeground=AC,
                  font=("Segoe UI", 9), cursor="hand2",
                  ).grid(row=0, column=6, sticky="e")
        row.grid_columnconfigure(5, weight=1)

        # ─── Main buttons ────────────────────────────────────────
        btns = tk.Frame(self.root, bg=BG)
        btns.pack(fill="x", padx=20, pady=8)

        self.start_btn = self._mk_btn(btns, "START PROXY", self.start_proxy, OK)
        self.start_btn.pack(side="left", padx=(0, 8))

        self.stop_btn = self._mk_btn(btns, "STOP", self.stop_proxy, DANGER, dis=True)
        self.stop_btn.pack(side="left", padx=(0, 8))

        self._mk_btn(btns, "⟳ CHECK", self._update_status, AC
                     ).pack(side="left", padx=(0, 8))

        self._mk_btn(btns, "CLEAR LOG", self._clear_log, DIM
                     ).pack(side="right")

        # ─── Tools row ───────────────────────────────────────────
        tools = tk.Frame(self.root, bg=BG)
        tools.pack(fill="x", padx=20, pady=(0, 8))

        self._mk_small(tools, "📁 Change Patch File", self.change_patch
                       ).pack(side="left", padx=(0, 6))
        self._mk_small(tools, "🔨 Rebuild Payload", self.rebuild
                       ).pack(side="left", padx=(0, 6))
        self._mk_small(tools, "🔥 Firewall Fix", self.firewall_fix
                       ).pack(side="left", padx=(0, 6))
        self._mk_small(tools, "📱 CA Cert Help", self.ca_help
                       ).pack(side="left", padx=(0, 6))

        # ─── Log area ────────────────────────────────────────────
        log_wrap = tk.Frame(self.root, bg=SF, highlightbackground=BR,
                            highlightthickness=1)
        log_wrap.pack(fill="both", expand=True, padx=20, pady=(4, 8))

        log_head = tk.Frame(log_wrap, bg=SF)
        log_head.pack(fill="x", padx=12, pady=(10, 4))

        tk.Label(log_head, text="LIVE LOG", bg=SF, fg=DIM,
                 font=("Consolas", 9, "bold")).pack(side="left")
        tk.Label(log_head, text="  //  Look for 'SERVED ASSEMBLY' to confirm delivery",
                 bg=SF, fg=DIM, font=("Consolas", 8)).pack(side="left")

        self.log = tk.Text(log_wrap, bg="#05080c", fg="#8ea4c0",
                            font=("Consolas", 9), bd=0, padx=12, pady=10,
                            wrap="word", insertbackground=FG)
        self.log.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        # tags
        self.log.tag_config("ok", foreground=OK)
        self.log.tag_config("warn", foreground=WARN)
        self.log.tag_config("err", foreground=DANGER)
        self.log.tag_config("ac", foreground=AC)
        self.log.tag_config("dim", foreground=DIM)

        self._log("Fakher Proxy is ready. Click START PROXY to begin.\n", "dim")

        # ─── Footer ──────────────────────────────────────────────
        foot = tk.Frame(self.root, bg=BG)
        foot.pack(fill="x", padx=20, pady=(0, 12))
        tk.Label(foot, text="Phone: Wi-Fi → HTTP Proxy → Manual",
                 bg=BG, fg=DIM, font=("Consolas", 8)
                 ).pack(side="left")

    def _mk_btn(self, parent, text, cmd, color, dis=False):
        b = tk.Button(parent, text=text, command=cmd,
                       bg=color, fg="#001018" if color in (OK, AC) else "#200",
                       activebackground=color, activeforeground="#000",
                       bd=0, padx=16, pady=9, cursor="hand2",
                       font=("Segoe UI", 10, "bold"),
                       state="disabled" if dis else "normal")
        return b

    def _mk_small(self, parent, text, cmd):
        return tk.Button(parent, text=text, command=cmd,
                          bg=SF2, fg=FG, activebackground=BR2,
                          activeforeground=AC, bd=0, padx=10, pady=5,
                          cursor="hand2", font=("Segoe UI", 9))

    # ─── Logging ─────────────────────────────────────────────────
    def _log(self, msg, tag=None):
        self.log.insert("end", msg, tag or "")
        self.log.see("end")

    def _clear_log(self):
        self.log.delete("1.0", "end")

    # ─── Status ──────────────────────────────────────────────────
    def _update_status(self):
        running = self.proc is not None and self.proc.poll() is None
        if running:
            self.status_dot.config(fg=OK)
            self.status_text.config(text="RUNNING", fg=OK)
            self.start_btn.config(state="disabled")
            self.stop_btn.config(state="normal")
        else:
            self.status_dot.config(fg=DIM)
            self.status_text.config(text="STOPPED", fg=DIM)
            self.start_btn.config(state="normal")
            self.stop_btn.config(state="disabled")
        self.ip_label.config(text=local_ip())

    def _copy_proxy(self):
        text = f"{local_ip()}:{getattr(self, 'proxy_port', 7777)}"
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._log(f"→ Copied: {text}\n", "ac")

    # ─── Proxy control ───────────────────────────────────────────
    def start_proxy(self):
        if not (PAYLOAD_DIR / "assembly-csharp-patch.bytes").exists():
            self._log("[X] Payload missing. Click Rebuild Payload first.\n", "err")
            return

        try:
            if self.proc and self.proc.poll() is None:
                self._log("[INFO] Proxy is already running.\n", "warn")
                return
            # Test actual binding availability, not TCP connectivity.
            # Fall back automatically if the preferred port is unavailable.
            selected_port = None
            for candidate in (7777, 7779, 7781, 7783, 7785):
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind(("0.0.0.0", candidate))
                    selected_port = candidate
                    break
                except OSError:
                    continue
            if selected_port is None:
                self._log("[ERROR] No available proxy port among 7777, 7779, 7781, 7783, 7785.\n", "err")
                return
            if selected_port != 7777:
                self._log(f"[INFO] Port 7777 unavailable. Switching to {selected_port}.\n", "warn")
            self.proxy_port = selected_port
            self._log("→ Starting mitmdump...\n", "ac")
            run_py = ROOT / "run.py"
            if not run_py.exists():
                self._log("[X] run.py was not found.\n", "err")
                return

            self.proc = subprocess.Popen(
                [sys.executable, str(run_py), "--host", "0.0.0.0", "--port", str(selected_port)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                bufsize=1, universal_newlines=True, cwd=str(ROOT),
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )

            # start log reader thread
            self._stop_log = False
            self.log_thread = threading.Thread(target=self._pump_log, daemon=True)
            self.log_thread.start()

            time.sleep(1.5)
            self._update_status()

            if self.proc.poll() is not None:
                self._log("[X] Proxy failed to start. Review the error messages above.\n", "err")
                return

            self._log(f"[OK] Proxy running at {local_ip()}:{selected_port}\n", "ok")
            self._log(f"     On iPhone: Wi-Fi → Proxy Manual → {local_ip()}:{selected_port}\n", "dim")
            self._log("     Install the CA certificate in Safari: http://mitm.it\n", "dim")
            self._schedule_channel()
        except Exception as e:
            self._log(f"[X] {e}\n", "err")

    def _schedule_channel(self):
        if self._channel_job is not None:
            self.root.after_cancel(self._channel_job)
        self._channel_job = self.root.after(30000, self._open_channel)
        self._log("[INFO] Telegram channel will open in 30 seconds.\n", "dim")

    def _open_channel(self):
        self._channel_job = None
        if self.proc is not None and self.proc.poll() is None:
            webbrowser.open("https://t.me/+gWDlKiD7hWRlODNk")
            self._log("[INFO] Opening Telegram channel.\n", "ac")

    def _pump_log(self):
        if not self.proc or not self.proc.stdout:
            return
        for line in iter(self.proc.stdout.readline, ''):
            if self._stop_log:
                break
            if not line:
                break
            tag = None
            low = line.lower()
            if "served assembly" in low or "replaced" in low or "ok" in low:
                tag = "ok"
            elif "error" in low or "fail" in low or "warn" in low:
                tag = "warn"
            elif "codepatch" in low or "fileinfo" in low or "request" in low:
                tag = "ac"
            self.root.after(0, self._log, line, tag)
        self.root.after(0, self._update_status)

    def stop_proxy(self):
        if self._channel_job is not None:
            self.root.after_cancel(self._channel_job)
            self._channel_job = None
        self._stop_log = True
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            except Exception as e:
                self._log(f"[!] stop error: {e}\n", "warn")
        self.proc = None
        self._log("[■] Proxy stopped\n", "warn")
        self._update_status()

    # ─── Tools ───────────────────────────────────────────────────
    def change_patch(self):
        path = filedialog.askopenfilename(
            title="Select Assembly-CSharp-patch BASE file",
            filetypes=[("Bytes files", "*.bytes"), ("All files", "*.*")],
            initialdir=str(SOURCE_DIR),
        )
        if not path:
            return
        try:
            target = SOURCE_DIR / "Assembly-CSharp-patch-BASE.bytes"
            data = Path(path).read_bytes()
            target.write_bytes(data)
            self._log(f"[OK] BASE file updated - {len(data)} bytes\n", "ok")
            self._log("     Click 'Rebuild Payload' to apply the new file\n", "dim")
        except Exception as e:
            self._log(f"[X] {e}\n", "err")

    def rebuild(self):
        self._log("→ Rebuilding payload...\n", "ac")

        def _run():
            try:
                r = subprocess.run(
                    [sys.executable, "build_assembly.py"],
                    cwd=str(ROOT), capture_output=True, text=True, timeout=120,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                out = (r.stdout or "") + (r.stderr or "")
                for line in out.splitlines():
                    self.root.after(0, self._log, line + "\n",
                                     "ok" if r.returncode == 0 else "warn")
                if r.returncode == 0:
                    self.root.after(0, self._log, "[OK] Rebuild done\n", "ok")
                    # verify
                    v = subprocess.run(
                        [sys.executable, "verify.py"],
                        cwd=str(ROOT), capture_output=True, text=True, timeout=30,
                        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                    )
                    for line in (v.stdout + v.stderr).splitlines():
                        self.root.after(0, self._log, line + "\n", "ac")
                else:
                    self.root.after(0, self._log, "[X] Rebuild failed\n", "err")
            except Exception as e:
                self.root.after(0, self._log, f"[X] {e}\n", "err")

        threading.Thread(target=_run, daemon=True).start()

    def firewall_fix(self):
        self._log("→ Adding firewall rule (needs admin)...\n", "ac")

        def _run():
            try:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule",
                     "name=FakherProxy"],
                    capture_output=True, text=True,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                r = subprocess.run(
                    ["netsh", "advfirewall", "firewall", "add", "rule",
                     "name=FakherProxy", "dir=in", "action=allow",
                     "protocol=TCP", "localport=7777"],
                    capture_output=True, text=True,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                if r.returncode == 0:
                    self.root.after(0, self._log, "[OK] Firewall rule added\n", "ok")
                else:
                    self.root.after(0, self._log,
                                     f"[X] Firewall failed - try Run as Administrator\n{r.stderr}\n",
                                     "err")
            except Exception as e:
                self.root.after(0, self._log, f"[X] {e}\n", "err")

        threading.Thread(target=_run, daemon=True).start()

    def ca_help(self):
        msg = (
            "Bash l proxy ykhdem m3a HTTPS, khas CA cert dyal mitmproxy:\n\n"
            "1. Mn Safari f telefon, ftah: http://mitm.it\n"
            "2. Clic 3la 'Apple'\n"
            "3. Allow → Settings → Profile Downloaded → Install\n"
            "4. Settings → General → About → Certificate Trust Settings\n"
            "5. Fa33el mitmproxy\n\n"
            "Mohim: khasek l proxy ykhdem ola t7mel CA."
        )
        messagebox.showinfo("CA Certificate Install", msg)

    def on_close(self):
        if self.proc and self.proc.poll() is None:
            self.stop_proxy()
        self.root.destroy()


def main():
    root = tk.Tk()
    app = App(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()


if __name__ == "__main__":
    main()
