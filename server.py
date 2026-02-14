import socket
import threading
import json
import time
import logging
import os
from collections import deque

from consts import *
import database

# ---------------- LOGGING (report.log) ----------------
logging.basicConfig(
    filename="report.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

# --- Dashboard real-time events (minimal) ---
dashboard_events = deque(maxlen=12)

def dash_event(msg: str):
    try:
        dashboard_events.appendleft(f"{time.strftime('%H:%M:%S')} | {msg}")
    except Exception:
        pass

#  { tid: (socket_A, socket_B) }
transfer_routes = {}

#  { tid: {sender, receiver, filename, size} }
transfer_meta = {}

#  { tid: {...} }
transfer_stats = {}
# 
# {
#   'start': t, 'last': t,
#   'chunks':0, 'nacks':0, 'acks':0,
#   'bytes_acked':0,
#   'last_dash_bytes':0, 'last_dash_ts':t,
#   'sender_finish':None, 'receiver_finish':None
# }

# ---------------- Voice call routing (Bonus) ----------------
voice_routes = {}   # { tid: (caller_sock, callee_sock) }
voice_meta = {}     # { tid: {caller, callee} }
voice_lock = threading.Lock()

routes_lock = threading.Lock()

clients = {}         # {username: socket}
clients_addr = {}    # {username: (ip, port)}
clients_pubkeys = {} # {username: base64(pubkey_raw)}
clients_lock = threading.Lock()

total_bytes_completed = 0
total_bytes_lock = threading.Lock()

# ---------------- Bandwidth Throttling (Bonus) ----------------
RATE_LIMITS_FILE = "rate_limits.json"  # admin can edit while server is running
user_rate_limits_kbps = {}             # {username: kilobit_per_sec}  (مثال: 512)
_rate_bucket = {}                      # token bucket per user

def _load_rate_limits():
    global user_rate_limits_kbps
    try:
        if os.path.exists(RATE_LIMITS_FILE):
            with open(RATE_LIMITS_FILE, "r", encoding="utf-8") as f:
                obj = json.load(f)
            if isinstance(obj, dict):
                # accept {user: kbps} (int/float)
                user_rate_limits_kbps = {str(k): float(v) for k, v in obj.items() if v is not None}
    except Exception:
        pass

def _throttle(user: str, nbytes: int):
    try:
        kbps = float(user_rate_limits_kbps.get(user, 0) or 0)
        if kbps <= 0:
            return
        rate_bps = (kbps * 1024.0) / 8.0  # bytes/sec (kbit/s -> B/s)
        now = time.time()
        st = _rate_bucket.get(user)
        if st is None:
            st = {"tokens": rate_bps, "last": now}
            _rate_bucket[user] = st

        dt = max(now - float(st.get("last") or now), 0.0)
        st["last"] = now
        # refill (cap at ~2 seconds of burst)
        st["tokens"] = min(float(st.get("tokens") or 0) + dt * rate_bps, rate_bps * 2.0)

        if st["tokens"] >= nbytes:
            st["tokens"] -= nbytes
            return

        need = nbytes - st["tokens"]
        sleep_s = need / rate_bps if rate_bps > 0 else 0
        time.sleep(min(max(sleep_s, 0.0), 0.5))
        st["tokens"] = 0.0
    except Exception:
        pass


def broadcast_user_list():
    with clients_lock:
        users = ",".join(clients.keys())
        sockets = list(clients.values())

    pkt = create_packet(CMD_LIST_USERS, users)

    for s in sockets:
        try:
            s.sendall(pkt)
        except Exception:
            pass


def _instant_speed_kbps(st: dict, now_ts: float) -> float:
    last_ts = st.get('last_dash_ts', now_ts)
    last_bytes = st.get('last_dash_bytes', 0)
    cur_bytes = st.get('bytes_acked', 0)
    dt = max(now_ts - last_ts, 1e-3)
    return ((cur_bytes - last_bytes) / 1024.0) / dt


def admin_dashboard():
    while True:
        time.sleep(10)
        now = time.time()

        with clients_lock:
            users = list(clients.keys())
            addrs = dict(clients_addr)

        with routes_lock:
            active = []
            active_bytes = 0
            for tid, meta in transfer_meta.items():
                st = transfer_stats.get(tid, {})
                bytes_acked = int(st.get('bytes_acked', 0) or 0)
                active_bytes += bytes_acked

                speed_kbps = _instant_speed_kbps(st, now)

                active.append((
                    tid,
                    meta.get('sender'),
                    meta.get('receiver'),
                    meta.get('filename'),
                    meta.get('size'),
                    bytes_acked,
                    round(speed_kbps, 2),
                    st.get('chunks', 0),
                    st.get('nacks', 0),
                    st.get('acks', 0),
                    # Prefer sender-reported retries (includes timeouts), otherwise NACK-based retries
                    st.get('sender_retries') if st.get('sender_retries') is not None else st.get('retries', 0),
                    # error rate based on NACKs per chunk (server view)
                    (float(st.get('nacks', 0) or 0) / float(st.get('chunks', 0) or 1)) if (st.get('chunks', 0) or 0) else 0.0,
                ))

                # update snapshot for next tick
                st['last_dash_ts'] = now
                st['last_dash_bytes'] = bytes_acked

        with total_bytes_lock:
            total_bytes = total_bytes_completed + active_bytes

        print("\n--- ADMIN DASHBOARD ---")
        print(f"Online Users: {len(users)}")
        for u in users:
            print(f" - {u} @ {addrs.get(u)}")
        print(f"Active Transfers: {len(active)}")
        print(f"Rate Limits (Kbit/s): {user_rate_limits_kbps}")
        print(f"Total Data Transferred (active+completed): {total_bytes} bytes")
        for tid, s, r, fn, sz, b, sp, ch, nk, ak, rt, er in active:
            print(
                f" - TID={tid} | {s} -> {r} | {fn} ({sz} bytes) | "
                f"acked={b}B | speed={sp} KB/s | chunks={ch} acks={ak} nacks={nk} retries={rt} err_rate={er:.4f}"
            )
        if dashboard_events:
            print("\nRecent Events:")
            for ev in list(dashboard_events)[:8]:
                print(f" * {ev}")
        print("-----------------------\n")


def gc_routes():
    while True:
        time.sleep(30)
        now = time.time()
        with routes_lock:
            stale = [tid for tid, st in transfer_stats.items() if now - st.get('last', now) > 120]
            for tid in stale:
                meta = transfer_meta.get(tid, {})
                st = transfer_stats.get(tid, {})

                chunks = int(st.get('chunks') or 0)
                nacks = int(st.get('nacks') or 0)
                # server-side estimate of retransmissions (NACK-based)
                retries_nack = int(st.get('retries', nacks) or 0)

                # Prefer sender-reported retries (includes timeouts), otherwise fallback to NACK-based retries
                sender_retries = meta.get('retries')
                retries_total = int(sender_retries) if sender_retries is not None else retries_nack

                err_rate = (nacks / chunks) if chunks else 0.0

                database.log_transfer(meta.get('sender', '-'),
                                      meta.get('receiver', '-'),
                                      meta.get('filename', '-'),
                                      "ABORTED_TIMEOUT",
                                      meta.get('size', 0),
                                      retries=retries_total,
                                      chunks=chunks,
                                      nacks=nacks)

                logging.warning(
                    f"ABORTED_TIMEOUT tid={tid} {meta.get('sender','-')}->{meta.get('receiver','-')} "
                    f"file={meta.get('filename','-')} size={meta.get('size',0)} "
                    f"retries={retries_total} chunks={chunks} nacks={nacks} err_rate={err_rate:.4f}"
                )
                dash_event(f"ABORTED_TIMEOUT tid={tid} retries={retries_total} err_rate={err_rate:.4f}")
                transfer_routes.pop(tid, None)
                transfer_meta.pop(tid, None)
                transfer_stats.pop(tid, None)

    with voice_lock:
        v_to_del = [vtid for vtid, pair in voice_routes.items() if sock in pair]
        for vtid in v_to_del:
            voice_routes.pop(vtid, None)
            voice_meta.pop(vtid, None)
            dash_event(f"VOICE_ABORT tid={vtid}")


def _cleanup_routes_for_socket(sock):
    with routes_lock:
        to_del = [tid for tid, pair in transfer_routes.items() if sock in pair]
        for tid in to_del:
            meta = transfer_meta.get(tid, {})
            st = transfer_stats.get(tid, {})

            chunks = int(st.get('chunks') or 0)
            nacks = int(st.get('nacks') or 0)
            retries_nack = int(st.get('retries', nacks) or 0)

            sender_retries = meta.get('retries')
            retries_total = int(sender_retries) if sender_retries is not None else retries_nack

            err_rate = (nacks / chunks) if chunks else 0.0

            database.log_transfer(meta.get('sender', '-'),
                                  meta.get('receiver', '-'),
                                  meta.get('filename', '-'),
                                  "ABORTED_DISCONNECT",
                                  meta.get('size', 0),
                                  retries=retries_total,
                                  chunks=chunks,
                                  nacks=nacks)

            logging.warning(
                f"ABORTED_DISCONNECT tid={tid} {meta.get('sender','-')}->{meta.get('receiver','-')} "
                f"file={meta.get('filename','-')} size={meta.get('size',0)} "
                f"retries={retries_total} chunks={chunks} nacks={nacks} err_rate={err_rate:.4f}"
            )
            dash_event(f"ABORTED_DISCONNECT tid={tid} retries={retries_total} err_rate={err_rate:.4f}")
            transfer_routes.pop(tid, None)
            transfer_meta.pop(tid, None)
            transfer_stats.pop(tid, None)

    with voice_lock:
        v_to_del = [vtid for vtid, pair in voice_routes.items() if sock in pair]
        for vtid in v_to_del:
            voice_routes.pop(vtid, None)
            voice_meta.pop(vtid, None)
            dash_event(f"VOICE_ABORT tid={vtid}")


def _touch(tid):
    st = transfer_stats.get(tid)
    if st:
        st['last'] = time.time()


def _json_or_none(b: bytes):
    try:
        return json.loads(b.decode())
    except Exception:
        return None


def _update_progress(tid: int, seq: int, data: bytes, is_ack: bool):
    info = _json_or_none(data) if data else None
    bytes_acked = None
    if isinstance(info, dict) and 'bytes' in info:
        try:
            bytes_acked = int(info.get('bytes') or 0)
        except Exception:
            bytes_acked = None

    with routes_lock:
        st = transfer_stats.get(tid)
        meta = transfer_meta.get(tid)

        if not meta:
            return

        if st is None:
            return

        # Fallback estimate if client did not send bytes
        if bytes_acked is None and is_ack:
            # estimate by seq-1 blocks (coarse)
            bytes_acked = max(int(st.get('bytes_acked', 0) or 0), max(seq - 1, 0) * BUFFER_SIZE)

        if bytes_acked is not None and is_ack:
            st['bytes_acked'] = max(int(st.get('bytes_acked', 0) or 0), bytes_acked)

        # Update DB transfer_state
        try:
            if is_ack and bytes_acked is not None:
                database.update_transfer_progress(tid, bytes_acked=st.get('bytes_acked', 0), last_seq=seq)
            else:
                database.update_transfer_progress(tid, last_seq=seq)
        except Exception:
            pass


def handle_client(sock, addr):
    print(f"[NEW CONNECTION] {addr}")
    user = None

    try:
        while True:
            try:
                cmd, seq, tid, data = parse_packet(sock)
            except ValueError as e:
                err_msg = str(e)
                if err_msg.startswith("CRC_FAIL|"):
                    parts = err_msg.split('|')
                    bad_seq, bad_tid = int(parts[1]), int(parts[2])
                    try:
                        sock.sendall(create_packet(CMD_NACK, {"reason": "SERVER_CRC_ERR"}, bad_seq, bad_tid))
                    except Exception:
                        pass
                continue

            if cmd is None:
                break

            # ---------------- AUTH ----------------
            if cmd == CMD_LOGIN:
                cred = data.decode(errors='ignore').split(',')
                if len(cred) == 2 and database.login_user(cred[0], cred[1]):
                    user = cred[0]
                    with clients_lock:
                        clients[user] = sock
                        clients_addr[user] = addr
                    database.update_last_login(user)
                    database.set_user_status(user, "ONLINE")
                    sock.sendall(create_packet(CMD_OK, "Login Successful"))
                    broadcast_user_list()
                    pend = database.get_pending_transfers_for_user(user)
                    sock.sendall(create_packet(CMD_PENDING_TRANSFERS, {"transfers": pend}))
                    database.log_transfer(user, "-", "-", "LOGIN")
                    logging.info(f"LOGIN user={user} addr={addr}")
                    dash_event(f"LOGIN {user} {addr}")
                else:
                    sock.sendall(create_packet(CMD_ERROR, "Invalid Credentials"))

            elif cmd == CMD_REGISTER:
                cred = data.decode(errors='ignore').split(',')
                if len(cred) == 2 and database.register_user(cred[0], cred[1]):
                    sock.sendall(create_packet(CMD_OK, "Registration Successful"))
                    database.log_transfer(cred[0], "-", "-", "REGISTER")
                    logging.info(f"REGISTER user={cred[0]} addr={addr}")
                    dash_event(f"REGISTER {cred[0]} {addr}")
                else:
                    sock.sendall(create_packet(CMD_ERROR, "Username Taken"))

            
            # ---------------- KEY EXCHANGE (Bonus: E2E Encryption) ----------------
            elif cmd == CMD_PUBKEY:
                if not user:
                    sock.sendall(create_packet(CMD_ERROR, "Login Required"))
                    continue
                obj = _json_or_none(data) if data else None
                if isinstance(obj, dict) and obj.get("pubkey"):
                    with clients_lock:
                        clients_pubkeys[user] = str(obj.get("pubkey"))
                    logging.info(f"PUBKEY user={user} len={len(str(obj.get('pubkey')))}")
                    dash_event(f"PUBKEY {user}")
                else:
                    sock.sendall(create_packet(CMD_ERROR, "Bad PubKey Payload"))

# ---------------- TRANSFER START ----------------
            elif cmd == CMD_REQ_FILE:
                if not user:
                    sock.sendall(create_packet(CMD_ERROR, "Login Required", 0, tid))
                    continue
                try:
                    info = json.loads(data.decode())
                    target = info['target']
                    filename = info['filename']
                    filesize = int(info['filesize'])
                    info['sender'] = user
                    # Bonus: attach sender public key (for E2E encryption)
                    if 'sender_pubkey' not in info or not info.get('sender_pubkey'):
                        with clients_lock:
                            pk = clients_pubkeys.get(user)
                        if pk:
                            info['sender_pubkey'] = pk
                    with clients_lock:
                        target_sock = clients.get(target)
                    if target_sock:
                        state = database.get_transfer_state(tid)
                        if not state or state.get('status') != 'IN_PROGRESS':
                            alt = database.find_inprogress_transfer(user, target, filename, filesize)
                            if alt:
                                try:
                                    if int(alt.get('tid') or 0) != int(tid):
                                        database.mark_transfer_superseded(int(alt.get('tid') or 0))
                                except Exception: pass
                                state = alt
                        if state and state.get('bytes_acked'):
                            info['server_bytes_acked'] = int(state.get('bytes_acked') or 0)
                        with routes_lock:
                            transfer_routes[tid] = (sock, target_sock)
                            transfer_meta[tid] = {'sender': user, 'receiver': target, 'filename': filename, 'size': filesize, 'retries': None}
                            transfer_stats[tid] = {
                                'start': time.time(), 'last': time.time(), 'chunks': 0, 'nacks': 0, 'acks': 0,
                                'retries': 0, 'sender_retries': None, 'bytes_acked': int(state.get('bytes_acked') or 0) if state else 0,
                                'last_dash_bytes': int(state.get('bytes_acked') or 0) if state else 0, 'last_dash_ts': time.time(),
                                'sender_finish': None, 'receiver_finish': None,
                            }
                        database.upsert_transfer_state(tid, user, target, filename, filesize,
                                                       bytes_acked=int(state.get('bytes_acked') or 0) if state else 0,
                                                       last_seq=int(state.get('last_seq') or 0) if state else 0, status="IN_PROGRESS")
                        target_sock.sendall(create_packet(CMD_REQ_FILE, info, seq, tid))
                        database.log_transfer(user, target, filename, "START_TRANSFER", filesize)
                        logging.info(f"START_TRANSFER tid={tid} {user}->{target} file={filename}")
                        dash_event(f"START_TRANSFER tid={tid} {user}->{target}")
                    else:
                        sock.sendall(create_packet(CMD_ERROR, "User Offline", 0, tid))
                except Exception as e:
                    sock.sendall(create_packet(CMD_ERROR, "Bad Request", 0, tid))

            
            # ---------------- VOICE CALL (Bonus) ----------------
            elif cmd == CMD_VOICE_CALL_REQ:
                if not user:
                    sock.sendall(create_packet(CMD_ERROR, "Login Required", 0, tid))
                    continue
                try:
                    info = json.loads(data.decode()) if data else {}
                    target = info.get('target')
                    if not target:
                        sock.sendall(create_packet(CMD_ERROR, "Bad Voice Request", 0, tid))
                        continue

                    with clients_lock:
                        target_sock = clients.get(target)
                        spk = clients_pubkeys.get(user)

                    if not target_sock:
                        sock.sendall(create_packet(CMD_ERROR, "User Offline", 0, tid))
                        continue

                    # attach caller identity + pubkey
                    info['caller'] = user
                    if (not info.get('sender_pubkey')) and spk:
                        info['sender_pubkey'] = spk

                    with voice_lock:
                        voice_routes[tid] = (sock, target_sock)
                        voice_meta[tid] = {'caller': user, 'callee': target}

                    target_sock.sendall(create_packet(CMD_VOICE_CALL_REQ, info, seq, tid))
                    logging.info(f"VOICE_REQ tid={tid} {user}->{target}")
                    dash_event(f"VOICE_REQ tid={tid} {user}->{target}")
                except Exception:
                    sock.sendall(create_packet(CMD_ERROR, "Bad Voice Request", 0, tid))

            elif cmd in (CMD_VOICE_CALL_RES, CMD_VOICE_DATA, CMD_VOICE_END):
                with voice_lock:
                    pair = voice_routes.get(tid)
                    meta = voice_meta.get(tid)
                if not pair:
                    if cmd != CMD_VOICE_END:
                        sock.sendall(create_packet(CMD_ERROR, "Voice Route Invalid", seq, tid))
                    continue

                target_s = pair[1] if sock == pair[0] else pair[0]

                out_data = data
                if cmd == CMD_VOICE_CALL_RES:
                    obj = _json_or_none(data) if data else None
                    if isinstance(obj, dict):
                        # attach receiver pubkey if missing
                        if 'receiver_pubkey' not in obj or not obj.get('receiver_pubkey'):
                            with clients_lock:
                                rpk = clients_pubkeys.get(user)
                            if rpk:
                                obj['receiver_pubkey'] = rpk
                        out_data = obj

                try:
                    target_s.sendall(create_packet(cmd, out_data, seq, tid))
                except Exception:
                    pass

                # cleanup on end or reject
                if cmd == CMD_VOICE_END:
                    with voice_lock:
                        voice_routes.pop(tid, None)
                        voice_meta.pop(tid, None)
                    dash_event(f"VOICE_END tid={tid}")
                elif cmd == CMD_VOICE_CALL_RES:
                    try:
                        obj = _json_or_none(data) if data else {}
                        if isinstance(obj, dict) and obj.get('status') != 'OK':
                            with voice_lock:
                                voice_routes.pop(tid, None)
                                voice_meta.pop(tid, None)
                    except Exception:
                        pass

# ---------------- ROUTING ----------------
            elif cmd in [CMD_RES_FILE, CMD_FILE_CHUNK, CMD_ACK, CMD_NACK, CMD_FINISH]:
                target_s = None
                with routes_lock:
                    pair = transfer_routes.get(tid)
                    if pair: target_s = pair[1] if sock == pair[0] else pair[0]
                if not target_s:
                    if cmd != CMD_FINISH: sock.sendall(create_packet(CMD_ERROR, "Route Invalid", seq, tid))
                    continue

                if cmd == CMD_FILE_CHUNK:
                    with routes_lock: 
                        if tid in transfer_stats: transfer_stats[tid]['chunks'] += 1
                    _touch(tid)
                elif cmd == CMD_NACK:
                    with routes_lock:
                        if tid in transfer_stats:
                            transfer_stats[tid]['nacks'] += 1
                            transfer_stats[tid]['retries'] += 1
                    _touch(tid)
                    _update_progress(tid, seq, data, is_ack=False)
                elif cmd == CMD_ACK:
                    with routes_lock:
                        if tid in transfer_stats: transfer_stats[tid]['acks'] += 1
                    _touch(tid)
                    _update_progress(tid, seq, data, is_ack=True)
                elif cmd == CMD_RES_FILE:
                    obj = _json_or_none(data) if data else None
                    if isinstance(obj, dict) and 'offset' in obj:
                        recv_offset = int(obj.get('offset') or 0)
                        state = database.get_transfer_state(tid) or {}
                        final_offset = max(recv_offset, int(state.get('bytes_acked') or 0))
                        database.update_transfer_progress(tid, bytes_acked=final_offset)
                        
                        out_payload = obj.copy()
                        out_payload['offset'] = final_offset
                        # Bonus: attach receiver public key if missing
                        if 'receiver_pubkey' not in out_payload or not out_payload.get('receiver_pubkey'):
                            with clients_lock:
                                rpk = clients_pubkeys.get(user)
                            if rpk:
                                out_payload['receiver_pubkey'] = rpk
                        try:
                            target_s.sendall(create_packet(CMD_RES_FILE, out_payload, seq, tid))
                        except Exception: pass
                        _touch(tid)
                        continue

                if cmd == CMD_FINISH and data:
                    try:
                        f_obj = json.loads(data.decode())
                        if tid in transfer_stats:
                            if f_obj.get("phase") == "SENDER":
                                transfer_stats[tid]['sender_finish'] = f_obj
                                if tid in transfer_meta: transfer_meta[tid]['retries'] = f_obj.get('retries')
                                transfer_stats[tid]['sender_retries'] = f_obj.get('retries')
                            elif f_obj.get("phase") == "RECEIVER":
                                transfer_stats[tid]['receiver_finish'] = f_obj
                        _touch(tid)
                    except Exception: pass

                try:
                    target_s.sendall(create_packet(cmd, data, seq, tid))
                except Exception:
                    _cleanup_routes_for_socket(target_s)

                if cmd == CMD_FINISH:
                    meta = transfer_meta.get(tid); st = transfer_stats.get(tid)
                    if meta and st and st.get('receiver_finish') and st.get('sender_finish'):
                        dur = time.time() - st['start']
                        database.log_transfer(meta['sender'], meta['receiver'], meta['filename'], "COMPLETED", meta['size'],
                                              retries=st['sender_finish'].get('retries'), chunks=st['chunks'], nacks=st['nacks'],
                                              duration_sec=dur, sha_sender=st['sender_finish'].get('sha256'),
                                              sha_receiver=st['receiver_finish'].get('sha256'), integrity=st['receiver_finish'].get('integrity'))
                        database.increment_files_transferred(meta['sender'], 1)
                        database.increment_files_transferred(meta['receiver'], 1)
                        database.mark_transfer_completed(tid)
                        with total_bytes_lock:
                            global total_bytes_completed
                            total_bytes_completed += int(meta.get('size', 0) or 0)
                        dash_event(f"COMPLETED tid={tid} {meta['sender']}->{meta['receiver']}")
                        with routes_lock:
                            for d in [transfer_routes, transfer_meta, transfer_stats]: d.pop(tid, None)

    except Exception as e: logging.error(f"CLIENT ERROR addr={addr} err={e}")
    finally:
        if user:
            with clients_lock:
                for d in [clients, clients_addr, clients_pubkeys]: d.pop(user, None)
            broadcast_user_list()
            database.set_user_status(user, "OFFLINE")
            database.log_transfer(user, "-", "-", "LOGOUT")
            dash_event(f"LOGOUT {user}")
        _cleanup_routes_for_socket(sock)
        sock.close()


def start_server():
    database.init_db()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(10)
    print(f"[LISTENING] Server running on {HOST}:{PORT}")

    threading.Thread(target=admin_dashboard, daemon=True).start()
    threading.Thread(target=gc_routes, daemon=True).start()

    while True:
        client_sock, addr = server.accept()
        threading.Thread(target=handle_client, args=(client_sock, addr), daemon=True).start()


if __name__ == "__main__":
    start_server()
