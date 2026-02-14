import socket
import threading
import tkinter as tk
from tkinter import messagebox, filedialog, ttk
import json
import os
import time
import zlib
import random
import logging
import base64
import struct

from consts import *

# --- Bonus: Crypto (E2E Encryption) ---
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- Bonus: Voice chat (requires optional dependency) ---
try:
    import pyaudio  # pip install pyaudio
except Exception:
    pyaudio = None

# ---------------- LOGGING (client.log) ----------------
LOG = logging.getLogger("filesharex_client")
if not LOG.handlers:
    LOG.setLevel(logging.INFO)
    _fh = logging.FileHandler("client.log", encoding="utf-8")
    _fh.setLevel(logging.INFO)
    _fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    _fh.setFormatter(_fmt)
    LOG.addHandler(_fh)


class ClientApp:
    def __init__(self, root):
        self.root = root
        self.root.title("FileShareX - Client (Complete)")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.username = ""
        self.connected = False

        # Thread safety
        self.send_lock = threading.Lock()
        self.state_lock = threading.Lock()

        # ACK state
        self.ack_events = {}   # { (tid, seq) OR "RES_tid": Event }
        self.ack_status = {}   # { (tid, seq) OR "RES_tid": 'ACK'/'NACK'/dict }

        self.finish_events = {}  # { tid: Event }
        self.finish_results = {} # { tid: dict }

        # Upload / Download sessions
        self.active_uploads = {}    # { tid: {...} }
        self.active_downloads = {}  # { tid: {f, expected_seq, total, curr, name, path, start_time} }

        # Server-side Resume info (sent after login)
        self.server_pending = {}  # { tid: {'bytes_acked': int, ...} }

        # ---------------- Bonus: E2E Encryption KeyPair ----------------
        self.kx_private = x25519.X25519PrivateKey.generate()
        self.kx_public_bytes = self.kx_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.kx_public_b64 = base64.b64encode(self.kx_public_bytes).decode('ascii')

        # ---------------- Bonus: Parallel + Throttling ----------------
        self.parallel_window = DEFAULT_PARALLEL_WINDOW
        self.max_upload_kbps = DEFAULT_MAX_UPLOAD_KBPS  # 0=unlimited

        # ---------------- Bonus: Voice Chat ----------------
        self.voice_calls = {}        # { tid: {key, in_stream, out_stream, stop_event, target, seq} }
        self.current_voice_tid = None

        self.setup_gui()

    # ------------------ UI helpers (Thread-safe) ------------------
    def _ui(self, fn, *args, **kwargs):
        self.root.after(0, lambda: fn(*args, **kwargs))

    def log(self, msg):
        # UI log
        def _do():
            self.txt_log.config(state='normal')
            self.txt_log.insert(tk.END, f"[{time.strftime('%H:%M:%S')}] {msg}\n")
            self.txt_log.see(tk.END)
            self.txt_log.config(state='disabled')
        self._ui(_do)
        # File log (project requirement)
        try:
            LOG.info(msg)
        except Exception:
            pass

    def set_progress(self, value):
        self._ui(lambda: self.pb.configure(value=value))

    def set_status(self, txt):
        self._ui(lambda: self.lbl_status.configure(text=txt))

    def set_stats(self, txt):
        self._ui(lambda: self.lbl_stats.configure(text=txt))

    def update_users(self, users):
        def _do():
            self.lst_users.delete(0, tk.END)
            for u in users:
                if u and u != self.username:
                    self.lst_users.insert(tk.END, u)
        self._ui(_do)

    def info_box(self, title, msg):
        self._ui(lambda: messagebox.showinfo(title, msg))

    def warn_box(self, title, msg):
        self._ui(lambda: messagebox.showwarning(title, msg))

    def err_box(self, title, msg):
        self._ui(lambda: messagebox.showerror(title, msg))

    # ------------------ GUI ------------------
    def setup_gui(self):
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill='both', expand=True)

        self.f_auth = tk.Frame(self.nb)
        self.f_dash = tk.Frame(self.nb)

        self.nb.add(self.f_auth, text="Authentication")
        self.nb.add(self.f_dash, text="Dashboard")

        tk.Label(self.f_auth, text="Username:", font=("Arial", 12)).pack(pady=5)
        self.e_user = tk.Entry(self.f_auth); self.e_user.pack()
        tk.Label(self.f_auth, text="Password:", font=("Arial", 12)).pack(pady=5)
        self.e_pass = tk.Entry(self.f_auth, show="*"); self.e_pass.pack()

        btn_frame = tk.Frame(self.f_auth); btn_frame.pack(pady=20)
        tk.Button(btn_frame, text="Login", command=self.do_login, width=12, bg="#dddddd").pack(side=tk.LEFT, padx=10)
        tk.Button(btn_frame, text="Register", command=self.do_register, width=12, bg="#dddddd").pack(side=tk.LEFT, padx=10)

        tk.Label(self.f_dash, text="Online Users").pack(pady=5)
        self.lst_users = tk.Listbox(self.f_dash, height=8)
        self.lst_users.pack(fill=tk.X, padx=10)
        tk.Button(self.f_dash, text="Refresh List", command=lambda: self.send_packet(CMD_LIST_USERS, "")).pack(pady=2)

        # -------- Bonus: Parallel + Throttling controls --------
        f_opts = tk.Frame(self.f_dash)
        f_opts.pack(pady=4, fill=tk.X, padx=10)

        tk.Label(f_opts, text="Max Upload (KB/s, 0=∞):").pack(side=tk.LEFT)
        self.e_limit = tk.Entry(f_opts, width=7)
        self.e_limit.insert(0, str(self.max_upload_kbps))
        self.e_limit.pack(side=tk.LEFT, padx=(4, 12))

        tk.Label(f_opts, text="Parallel Window:").pack(side=tk.LEFT)
        self.e_window = tk.Entry(f_opts, width=4)
        self.e_window.insert(0, str(self.parallel_window))
        self.e_window.pack(side=tk.LEFT, padx=(4, 0))

        # -------- Bonus: Voice Chat buttons --------
        f_voice = tk.Frame(self.f_dash)
        f_voice.pack(pady=4, fill=tk.X, padx=10)

        self.btn_voice = tk.Button(f_voice, text="VOICE CALL", command=self.init_voice_call)
        self.btn_voice.pack(side=tk.LEFT, padx=(0, 8))
        self.btn_voice_end = tk.Button(f_voice, text="END CALL", command=self.end_voice_call, state=tk.DISABLED)
        self.btn_voice_end.pack(side=tk.LEFT)

        if pyaudio is None:
            self.btn_voice.configure(state=tk.DISABLED)
            self.btn_voice_end.configure(state=tk.DISABLED)

        tk.Button(self.f_dash, text="SEND FILE", bg="#4CAF50", fg="white",
                  font=("Arial", 10, "bold"), command=self.init_send).pack(pady=10, fill=tk.X, padx=30)

        self.lbl_status = tk.Label(self.f_dash, text="Ready", fg="blue")
        self.lbl_status.pack()

        self.lbl_stats = tk.Label(self.f_dash, text="Stats: -", fg="#444")
        self.lbl_stats.pack(pady=2)

        self.pb = ttk.Progressbar(self.f_dash, length=300)
        self.pb.pack(pady=5)

        self.txt_log = tk.Text(self.f_dash, height=12, state='disabled', font=("Consolas", 9))
        self.txt_log.pack(fill='both', padx=5, pady=5)

    # ------------------ Network ------------------
    def connect_server(self):
        if self.connected:
            return True
        try:
            self.sock.connect((HOST, PORT))
            self.connected = True
            threading.Thread(target=self.listener, daemon=True).start()
            return True
        except Exception as e:
            self.err_box("Connection Error", f"Cannot reach server: {e}")
            return False

    def send_packet(self, cmd, data, seq=0, tid=0):
        with self.send_lock:
            try:
                pkt = create_packet(cmd, data, seq, tid)
                self.sock.sendall(pkt)
            except Exception:
                self.log("Socket Send Error")


    # ------------------ Bonus Helpers ------------------
    def _get_upload_limit(self) -> int:
        """Max upload speed in KB/s. 0 means unlimited."""
        try:
            v = int(self.e_limit.get().strip())
            return max(v, 0)
        except Exception:
            return int(self.max_upload_kbps or 0)

    def _get_parallel_window(self) -> int:
        """Pipeline window size for file chunks."""
        try:
            v = int(self.e_window.get().strip())
            return max(1, min(v, 32))
        except Exception:
            return int(self.parallel_window or 4)

    def _derive_e2e_key(self, peer_pub_b64: str, tid: int) -> bytes:
        """Derive per-transfer symmetric key using X25519 + HKDF."""
        peer_raw = base64.b64decode(peer_pub_b64.encode('ascii'))
        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_raw)
        shared = self.kx_private.exchange(peer_pub)

        salt = struct.pack("!I", tid & 0xffffffff)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"filesharex-e2e-v1",
        )
        return hkdf.derive(shared)

    def _encrypt_payload(self, key: bytes, tid: int, seq: int, plaintext: bytes) -> bytes:
        """AES-GCM: returns nonce(12) + ciphertext."""
        nonce = os.urandom(12)
        aad = struct.pack("!II", tid & 0xffffffff, seq & 0xffffffff)
        ct = AESGCM(key).encrypt(nonce, plaintext, aad)
        return nonce + ct

    def _decrypt_payload(self, key: bytes, tid: int, seq: int, payload: bytes) -> bytes:
        """AES-GCM: expects nonce(12) + ciphertext."""
        if not payload or len(payload) < 13:
            raise ValueError("bad encrypted payload")
        nonce = payload[:12]
        ct = payload[12:]
        aad = struct.pack("!II", tid & 0xffffffff, seq & 0xffffffff)
        return AESGCM(key).decrypt(nonce, ct, aad)

    # ------------------ Auth ------------------
    def do_login(self):
        if not self.connect_server():
            return
        self.username = self.e_user.get().strip()
        self.send_packet(CMD_LOGIN, f"{self.username},{self.e_pass.get()}")

    def do_register(self):
        if not self.connect_server():
            return
        self.send_packet(CMD_REGISTER, f"{self.e_user.get().strip()},{self.e_pass.get()}")

    # ------------------ Sender ------------------
    def _new_tid(self):
        return random.randint(1, 0xFFFFFFFF - 1)

    def init_send(self):
        sel = self.lst_users.curselection()
        if not sel:
            self.warn_box("Warning", "Please select a user first.")
            return
        target = self.lst_users.get(sel[0])
        fpath = filedialog.askopenfilename()
        if not fpath:
            return

        tid = self._new_tid()
        threading.Thread(target=self.sender_thread, args=(target, fpath, tid), daemon=True).start()


    # ------------------ Bonus: Voice Chat ------------------
    def init_voice_call(self):
        if pyaudio is None:
            self.warn_box("Voice Chat", "PyAudio not installed. Install with: pip install pyaudio")
            return

        sel = self.lst_users.curselection()
        if not sel:
            self.warn_box("Warning", "Please select a user first.")
            return
        target = self.lst_users.get(sel[0])

        if self.current_voice_tid is not None:
            self.warn_box("Voice Chat", "A call is already active. End it first.")
            return

        tid = self._new_tid()
        self.current_voice_tid = tid
        self._ui(lambda: self.btn_voice_end.configure(state=tk.NORMAL))
        threading.Thread(target=self._voice_call_thread, args=(target, tid), daemon=True).start()

    def end_voice_call(self):
        tid = self.current_voice_tid
        if not tid:
            return
        with self.state_lock:
            ctx = self.voice_calls.get(tid)
        if ctx:
            try:
                ctx['stop'].set()
            except Exception:
                pass
        # notify peer
        self.send_packet(CMD_VOICE_END, {"reason": "user_end"}, 0, tid)
        self._cleanup_voice_session(tid)
        self.log(f"VOICE ended tid={tid}")

    def _cleanup_voice_session(self, tid: int):
        with self.state_lock:
            ctx = self.voice_calls.pop(tid, None)
        if ctx:
            try:
                if ctx.get('in_stream'): ctx['in_stream'].stop_stream(); ctx['in_stream'].close()
            except Exception:
                pass
            try:
                if ctx.get('out_stream'): ctx['out_stream'].stop_stream(); ctx['out_stream'].close()
            except Exception:
                pass
            try:
                if ctx.get('pa'): ctx['pa'].terminate()
            except Exception:
                pass

        if self.current_voice_tid == tid:
            self.current_voice_tid = None
            self._ui(lambda: self.btn_voice_end.configure(state=tk.DISABLED))

    def _voice_call_thread(self, target: str, tid: int):
        # Handshake: request call
        res_event = threading.Event()
        with self.state_lock:
            self.ack_events[f"VCRES_{tid}"] = res_event
            self.ack_status[f"VCRES_{tid}"] = None

        payload = {
            "target": target,
            "sender_pubkey": self.kx_public_b64,
            "rate": 16000,
            "channels": 1,
        }
        self.send_packet(CMD_VOICE_CALL_REQ, payload, 0, tid)
        self.log(f"VOICE call request -> {target} (tid={tid})")

        if not res_event.wait(12):
            self.log("VOICE handshake timeout.")
            with self.state_lock:
                self.ack_events.pop(f"VCRES_{tid}", None)
                self.ack_status.pop(f"VCRES_{tid}", None)
            self._cleanup_voice_session(tid)
            return

        with self.state_lock:
            res = self.ack_status.pop(f"VCRES_{tid}", None)
            self.ack_events.pop(f"VCRES_{tid}", None)

        if not res or res.get("status") != "OK":
            self.log("VOICE call rejected.")
            self._cleanup_voice_session(tid)
            return

        receiver_pub = res.get("receiver_pubkey")
        if not receiver_pub:
            self.log("VOICE: missing receiver pubkey (cannot encrypt).")
            self._cleanup_voice_session(tid)
            return

        key = self._derive_e2e_key(receiver_pub, tid)
        self._start_voice_session(tid, key)
        self.log("VOICE call started. Speak now...")

    def _start_voice_session(self, tid: int, key: bytes):
        # Full-duplex session (send mic + play received frames)
        stop_ev = threading.Event()
        pa = pyaudio.PyAudio()

        fmt = pyaudio.paInt16
        rate = 16000
        channels = 1
        frames_per_buf = 1024

        try:
            in_stream = pa.open(format=fmt, channels=channels, rate=rate, input=True, frames_per_buffer=frames_per_buf)
            out_stream = pa.open(format=fmt, channels=channels, rate=rate, output=True, frames_per_buffer=frames_per_buf)
        except Exception as e:
            self.log(f"VOICE audio device error: {e}")
            try: pa.terminate()
            except Exception: pass
            self._cleanup_voice_session(tid)
            return

        with self.state_lock:
            self.voice_calls[tid] = {
                "key": key,
                "pa": pa,
                "in_stream": in_stream,
                "out_stream": out_stream,
                "stop": stop_ev,
                "seq": 1,
            }

        threading.Thread(target=self._voice_sender_loop, args=(tid,), daemon=True).start()

    def _voice_sender_loop(self, tid: int):
        with self.state_lock:
            ctx = self.voice_calls.get(tid)
        if not ctx:
            return

        key = ctx["key"]
        in_stream = ctx["in_stream"]
        stop_ev = ctx["stop"]

        while not stop_ev.is_set():
            try:
                pcm = in_stream.read(1024, exception_on_overflow=False)
                comp = zlib.compress(pcm)
                with self.state_lock:
                    seq = int(ctx.get("seq") or 1)
                    ctx["seq"] = seq + 1
                enc = self._encrypt_payload(key, tid, seq, comp)
                self.send_packet(CMD_VOICE_DATA, enc, seq, tid)
            except Exception:
                # ignore transient audio errors
                time.sleep(0.01)

        # Sender loop end
        self.send_packet(CMD_VOICE_END, {"reason": "stop"}, 0, tid)

    def sender_thread(self, target, fpath, tid):
        fname = os.path.basename(fpath)
        fsize = os.path.getsize(fpath)

        t0 = time.time()
        self.set_status("Uploading...")
        self.log(f"START Transfer #{tid}: {fname} -> {target}")

        # Handshake
        res_event = threading.Event()
        with self.state_lock:
            self.ack_events[f"RES_{tid}"] = res_event
            self.ack_status[f"RES_{tid}"] = None
            self.active_uploads[tid] = {"filename": fname, "size": fsize, "start": t0, "retries": 0}

        req = {'target': target, 'filename': fname, 'filesize': fsize, 'sender_pubkey': self.kx_public_b64}
        self.send_packet(CMD_REQ_FILE, req, 0, tid)

        if not res_event.wait(10):
            self.log("Handshake Timeout (No response from peer).")
            with self.state_lock:
                self.ack_events.pop(f"RES_{tid}", None)
                self.ack_status.pop(f"RES_{tid}", None)
                self.active_uploads.pop(tid, None)
            self.set_status("Idle")
            return

        with self.state_lock:
            res_data = self.ack_status.pop(f"RES_{tid}", None)
            self.ack_events.pop(f"RES_{tid}", None)

        if not res_data or res_data.get('status') != 'OK':
            self.log("Transfer Rejected by Peer.")
            with self.state_lock:
                self.active_uploads.pop(tid, None)
            self.set_status("Idle")
            return

        offset = int(res_data.get('offset', 0) or 0)
        receiver_pubkey = res_data.get('receiver_pubkey')
        key = None
        if receiver_pubkey:
            try:
                key = self._derive_e2e_key(str(receiver_pubkey), tid)
                self.log("E2E Encryption: ENABLED (AES-GCM)")
            except Exception as e:
                key = None
                self.log(f"E2E Encryption: FAILED ({e}) -> fallback to plain")

        self.log(f"Resuming upload from {offset} bytes..." if offset > 0 else "Starting upload...")

        retries_total = 0

        window = self._get_parallel_window()
        limit_kbps = self._get_upload_limit()

        with open(fpath, 'rb') as f:
            f.seek(offset)
            file_pos = offset
            next_seq = int(offset / BUFFER_SIZE) + 1

            bytes_sent = offset
            bytes_acked_local = offset

            inflight = {}  # {seq: {event, comp, raw_len, sent_ts, retries}}

            def _send_seq(sq: int, comp_bytes: bytes, raw_len: int):
                ack_key = (tid, sq)
                ack_event = threading.Event()
                with self.state_lock:
                    self.ack_events[ack_key] = ack_event
                    self.ack_status[ack_key] = None

                payload = self._encrypt_payload(key, tid, sq, comp_bytes) if key else comp_bytes
                self.send_packet(CMD_FILE_CHUNK, payload, sq, tid)

                inflight[sq] = {
                    "event": ack_event,
                    "comp": comp_bytes,
                    "raw_len": raw_len,
                    "sent_ts": time.time(),
                    "retries": 0,
                }

            # Fill / process pipeline
            while bytes_acked_local < fsize or inflight:
                # Fill window
                while file_pos < fsize and len(inflight) < window:
                    raw = f.read(BUFFER_SIZE)
                    if not raw:
                        break
                    comp = zlib.compress(raw)
                    _send_seq(next_seq, comp, len(raw))

                    file_pos += len(raw)
                    bytes_sent += len(raw)
                    next_seq += 1

                    # Bandwidth throttling (average upload cap)
                    if limit_kbps > 0:
                        elapsed = max(time.time() - t0, 1e-3)
                        expected = ((bytes_sent - offset) / 1024.0) / float(limit_kbps)
                        if expected > elapsed:
                            time.sleep(min(expected - elapsed, 0.2))

                now = time.time()
                progressed = False

                for sq, info in list(inflight.items()):
                    ev = info["event"]

                    if ev.is_set():
                        with self.state_lock:
                            status = self.ack_status.pop((tid, sq), None)
                            self.ack_events.pop((tid, sq), None)

                        if status == 'ACK':
                            bytes_acked_local += int(info["raw_len"] or 0)
                            inflight.pop(sq, None)
                            progressed = True
                        else:
                            # NACK
                            info["retries"] += 1
                            retries_total += 1
                            progressed = True

                            if info["retries"] >= 10:
                                self.log(f"Critical Error: Max Retries Exceeded (seq={sq}).")
                                # cleanup inflight acks
                                with self.state_lock:
                                    for k in list(inflight.keys()):
                                        self.ack_events.pop((tid, k), None)
                                        self.ack_status.pop((tid, k), None)
                                with self.state_lock:
                                    self.active_uploads.pop(tid, None)
                                self.set_status("Idle")
                                return

                            # resend
                            ack_event = threading.Event()
                            with self.state_lock:
                                self.ack_events[(tid, sq)] = ack_event
                                self.ack_status[(tid, sq)] = None
                            info["event"] = ack_event
                            info["sent_ts"] = time.time()

                            payload = self._encrypt_payload(key, tid, sq, info["comp"]) if key else info["comp"]
                            self.send_packet(CMD_FILE_CHUNK, payload, sq, tid)

                    else:
                        # timeout resend
                        if now - float(info.get("sent_ts") or now) > 1.5:
                            info["retries"] += 1
                            retries_total += 1
                            progressed = True

                            if info["retries"] >= 10:
                                self.log(f"Critical Error: Timeout Max Retries Exceeded (seq={sq}).")
                                with self.state_lock:
                                    for k in list(inflight.keys()):
                                        self.ack_events.pop((tid, k), None)
                                        self.ack_status.pop((tid, k), None)
                                with self.state_lock:
                                    self.active_uploads.pop(tid, None)
                                self.set_status("Idle")
                                return

                            with self.state_lock:
                                self.ack_events.pop((tid, sq), None)
                                self.ack_status.pop((tid, sq), None)

                            ack_event = threading.Event()
                            with self.state_lock:
                                self.ack_events[(tid, sq)] = ack_event
                                self.ack_status[(tid, sq)] = None
                            info["event"] = ack_event
                            info["sent_ts"] = time.time()

                            payload = self._encrypt_payload(key, tid, sq, info["comp"]) if key else info["comp"]
                            self.send_packet(CMD_FILE_CHUNK, payload, sq, tid)

                if not progressed:
                    time.sleep(0.01)

                # UI stats based on ACKed bytes (accurate)
                elapsed = max(time.time() - t0, 0.001)
                speed_kbps = ((bytes_acked_local - offset) / 1024.0) / elapsed
                self.set_progress((bytes_acked_local / fsize) * 100)
                self.set_stats(
                    f"Upload: {bytes_acked_local}/{fsize} bytes | {speed_kbps:.1f} KB/s | "
                    f"Retries: {retries_total} | Win: {window} | Limit: {limit_kbps or '∞'}"
                )
        # Sender finish (send SHA256 + stats)
        sender_sha = calculate_sha256(fpath)
        duration = time.time() - t0
        finish_payload = {
            "phase": "SENDER",
            "filename": fname,
            "filesize": fsize,
            "sha256": sender_sha,
            "retries": retries_total,
            "duration_sec": round(duration, 3),
        }
        self.send_packet(CMD_FINISH, finish_payload, seq, tid)
        self.log("Sent FINISH to receiver. Waiting integrity result...")

        # Wait receiver FINISH (Integrity result)
        fin_ev = threading.Event()
        with self.state_lock:
            self.finish_events[tid] = fin_ev
            self.finish_results[tid] = None

        if fin_ev.wait(10):
            with self.state_lock:
                res = self.finish_results.pop(tid, None)
                self.finish_events.pop(tid, None)
                self.active_uploads.pop(tid, None)
            if res:
                integrity = res.get("integrity", "UNKNOWN")
                self.log(f"Integrity Result from receiver: {integrity}")
                self.log(f"Receiver SHA256: {res.get('sha256')}")
                self.set_status("Idle")
                self.info_box("Transfer Result", f"Upload finished. Integrity: {integrity}")
            else:
                self.log("Receiver finish received but payload missing.")
                self.set_status("Idle")
        else:
            with self.state_lock:
                self.finish_events.pop(tid, None)
                self.finish_results.pop(tid, None)
                self.active_uploads.pop(tid, None)
            self.log("No integrity response (timeout).")
            self.set_status("Idle")

    # ------------------ Listener / Receiver ------------------
    def listener(self):
        while True:
            try:
                try:
                    cmd, seq, tid, data = parse_packet(self.sock)
                except ValueError as e:
                    s = str(e)
                    if s.startswith("CRC_FAIL|"):
                        parts = s.split('|')
                        bad_seq, bad_tid = int(parts[1]), int(parts[2])
                        self.log(f"CRC Error detected on Seq {bad_seq}. Sending NACK.")
                        self.send_packet(CMD_NACK, {"reason": "CRC_FAIL"}, bad_seq, bad_tid)
                    continue

                if cmd is None:
                    self.log("Disconnected from server: Connection lost.")
                    break

                if cmd == CMD_OK:
                    msg = data.decode(errors='ignore')
                    if "Login" in msg:
                        self._ui(lambda: self.nb.select(self.f_dash))
                        # Bonus: publish public key for E2E encryption
                        self.send_packet(CMD_PUBKEY, {"pubkey": self.kx_public_b64})
                        self.send_packet(CMD_LIST_USERS, "")
                    elif "Registration" in msg:
                        self.info_box("Success", "Registered! You can now Login.")

                elif cmd == CMD_ERROR:
                    self.log(f"Server/Error: {data.decode(errors='ignore')}")

                elif cmd == CMD_LIST_USERS:
                    users = data.decode(errors='ignore').split(',') if data else []
                    self.update_users(users)

                elif cmd == CMD_PENDING_TRANSFERS:
                    try:
                        payload = json.loads(data.decode()) if data else {}
                        transfers = payload.get('transfers', [])
                        with self.state_lock:
                            self.server_pending = {int(t['tid']): t for t in transfers if 'tid' in t}
                        if transfers: self.log(f"Pending Transfers Loaded: {len(transfers)}")
                    except Exception as e: self.log(f"Pending parse error: {e}")

                elif cmd == CMD_VOICE_CALL_REQ:
                    info = json.loads(data.decode()) if data else {}
                    caller = info.get('caller') or info.get('sender') or "Unknown"
                    sender_pubkey = info.get('sender_pubkey')

                    # Ask user to accept (UI thread)
                    accept_ev = threading.Event()
                    decision = {"ok": False}

                    def _ask():
                        if pyaudio is None:
                            decision["ok"] = False
                        else:
                            decision["ok"] = messagebox.askyesno("Voice Call", f"Accept voice call from {caller}?")
                        accept_ev.set()

                    self._ui(_ask)
                    accept_ev.wait(30)

                    if not decision["ok"]:
                        self.send_packet(CMD_VOICE_CALL_RES, {"status": "REJECT"}, 0, tid)
                        self.log(f"VOICE call rejected from {caller}")
                        continue

                    if not sender_pubkey:
                        self.send_packet(CMD_VOICE_CALL_RES, {"status": "ERROR", "reason": "NO_PUBKEY"}, 0, tid)
                        continue

                    try:
                        key = self._derive_e2e_key(str(sender_pubkey), tid)
                    except Exception as e:
                        self.send_packet(CMD_VOICE_CALL_RES, {"status": "ERROR", "reason": str(e)}, 0, tid)
                        continue

                    # Accept + send our pubkey
                    self.send_packet(CMD_VOICE_CALL_RES, {"status": "OK", "receiver_pubkey": self.kx_public_b64}, 0, tid)
                    self._start_voice_session(tid, key)
                    self.current_voice_tid = tid
                    self._ui(lambda: self.btn_voice_end.configure(state=tk.NORMAL))
                    self.log(f"VOICE call accepted: {caller} (tid={tid})")

                elif cmd == CMD_VOICE_CALL_RES:
                    info = json.loads(data.decode()) if data else {}
                    with self.state_lock:
                        self.ack_status[f"VCRES_{tid}"] = info
                        ev = self.ack_events.get(f"VCRES_{tid}")
                        if ev: ev.set()

                elif cmd == CMD_VOICE_DATA:
                    with self.state_lock:
                        vctx = self.voice_calls.get(tid)
                    if not vctx:
                        continue
                    try:
                        comp = self._decrypt_payload(vctx["key"], tid, seq, data)
                        pcm = zlib.decompress(comp)
                        try:
                            vctx["out_stream"].write(pcm)
                        except Exception:
                            pass
                    except Exception:
                        pass

                elif cmd == CMD_VOICE_END:
                    self.log(f"VOICE ended by peer (tid={tid})")
                    self._cleanup_voice_session(tid)

                elif cmd == CMD_REQ_FILE:
                    info = json.loads(data.decode())
                    fname = info['filename']; fsize = int(info['filesize']); sender = info.get('sender', '?')
                    sender_pubkey = info.get('sender_pubkey')
                    dl_key = None
                    if sender_pubkey:
                        try:
                            dl_key = self._derive_e2e_key(str(sender_pubkey), tid)
                            self.log("E2E Encryption (download): ENABLED (AES-GCM)")
                        except Exception as e:
                            dl_key = None
                            self.log(f"E2E Encryption (download): FAILED ({e}) -> fallback to plain")
                    save_path = f"Recv_{fname}"
                    local_offset = os.path.getsize(save_path) if os.path.exists(save_path) and os.path.getsize(save_path) < fsize else 0
                    server_offset = int(info.get('server_bytes_acked') or 0)
                    with self.state_lock:
                        pend = self.server_pending.get(int(tid))
                        if pend: server_offset = max(server_offset, int(pend.get('bytes_acked') or 0))
                    offset = max(local_offset, server_offset)
                    with self.state_lock:
                        self.active_downloads[tid] = {
                            'f': open(save_path, "ab" if offset > 0 else "wb"), 'total': fsize, 'curr': offset,
                            'name': fname, 'path': save_path, 'expected_seq': int(offset / BUFFER_SIZE) + 1,
                            'start_time': time.time(), 'sender_sha': None, 'retries': 0, 'duplicates': 0,
                            'key': dl_key,
                        }
                    self.set_status("Downloading...")
                    self.log(f"Incoming {fname} from {sender}. Resume: {offset}")
                    self.send_packet(CMD_RES_FILE, {'status': 'OK', 'offset': offset, 'receiver_pubkey': self.kx_public_b64}, 0, tid)

                elif cmd == CMD_RES_FILE:
                    info = json.loads(data.decode())
                    with self.state_lock:
                        self.ack_status[f"RES_{tid}"] = info
                        ev = self.ack_events.get(f"RES_{tid}")
                        if ev: ev.set()

                elif cmd == CMD_FILE_CHUNK:
                    with self.state_lock: ctx = self.active_downloads.get(tid)
                    if not ctx: continue
                    expected = ctx['expected_seq']
                    if seq < expected:
                        ctx['duplicates'] += 1
                        self.send_packet(CMD_ACK, {"bytes": ctx['curr'], "dup": True}, seq, tid)
                        continue
                    if seq > expected:
                        ctx['retries'] += 1
                        self.send_packet(CMD_NACK, {"reason": "ORDER", "expected": expected}, seq, tid)
                        continue
                    try:
                        payload = data
                        k = ctx.get('key')
                        if k:
                            payload = self._decrypt_payload(k, tid, seq, data)
                        raw = zlib.decompress(payload)
                        ctx['f'].write(raw); ctx['f'].flush()
                        ctx['curr'] += len(raw); ctx['expected_seq'] += 1
                        elapsed = max(time.time() - ctx['start_time'], 0.001)
                        self.set_progress((ctx['curr'] / ctx['total']) * 100)
                        self.set_stats(f"DL: {ctx['curr']}/{ctx['total']} B | {ctx['curr']/1024/elapsed:.1f} KB/s | Dup: {ctx['duplicates']}")

                        self.send_packet(CMD_ACK, {"bytes": ctx['curr']}, seq, tid)
                    except Exception:
                        ctx['retries'] += 1
                        self.send_packet(CMD_NACK, {"reason": "ERR"}, seq, tid)

                elif cmd in (CMD_ACK, CMD_NACK):
                    with self.state_lock:
                        ev = self.ack_events.get((tid, seq))
                        if ev:
                            self.ack_status[(tid, seq)] = 'ACK' if cmd == CMD_ACK else 'NACK'
                            ev.set()

                elif cmd == CMD_FINISH:
                    f_obj = json.loads(data.decode()) if data else {}
                    if f_obj.get("phase") == "SENDER":
                        with self.state_lock: ctx = self.active_downloads.get(tid)
                        if not ctx: continue
                        ctx['f'].close()
                        r_sha = calculate_sha256(ctx['path'])
                        integrity = "OK" if r_sha == f_obj.get("sha256") else "FAIL"
                        self.log(f"Finished: {ctx['name']} | Integrity: {integrity}")
                        self.set_status("Idle")
                        self.info_box("Complete", f"Integrity: {integrity}")
                        self.send_packet(CMD_FINISH, {"phase": "RECEIVER", "sha256": r_sha, "integrity": integrity}, seq, tid)
                        with self.state_lock: self.active_downloads.pop(tid, None)
                    elif f_obj.get("phase") == "RECEIVER":
                        with self.state_lock:
                            ev = self.finish_events.get(tid)
                            if ev:
                                self.finish_results[tid] = f_obj
                                ev.set()

            except Exception as e:
                self.log(f"Listener Error: {e}")
                break


if __name__ == "__main__":
    root = tk.Tk()
    app = ClientApp(root)
    root.mainloop()
