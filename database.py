import sqlite3
from datetime import datetime

DB_NAME = "filesharex_final.db"

# -------------------- Schema: transfer_logs (history) --------------------
REQUIRED_COLUMNS = {
    "sender": "TEXT",
    "receiver": "TEXT",
    "filename": "TEXT",
    "status": "TEXT",
    "timestamp": "TEXT",
    "size": "INTEGER",
    "retries": "INTEGER",
    "chunks": "INTEGER",
    "nacks": "INTEGER",
    "duration_sec": "REAL",
    "sha_sender": "TEXT",
    "sha_receiver": "TEXT",
    "integrity": "TEXT",
}

# -------------------- Schema: users (required by project) --------------------
# username, password, last_login, status (Online/Offline), files_transferred
REQUIRED_USER_COLUMNS = {
    "username": "TEXT PRIMARY KEY",
    "password": "TEXT",
    "last_login": "TEXT",
    "status": "TEXT",
    "files_transferred": "INTEGER DEFAULT 0",
}

# -------------------- Schema: transfer_state (resume, server-side) --------------------
REQUIRED_STATE_COLUMNS = {
    "tid": "INTEGER PRIMARY KEY",
    "sender": "TEXT",
    "receiver": "TEXT",
    "filename": "TEXT",
    "size": "INTEGER",
    "bytes_acked": "INTEGER DEFAULT 0",
    "last_seq": "INTEGER DEFAULT 0",
    "status": "TEXT",
    "updated_ts": "TEXT",
}

def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()

        # Users table (project-required fields)
        c.execute(
            """CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password TEXT,
                last_login TEXT,
                status TEXT,
                files_transferred INTEGER DEFAULT 0
            )"""
        )

        # Historical transfer logs (append-only)
        c.execute("""CREATE TABLE IF NOT EXISTS transfer_logs (id INTEGER PRIMARY KEY)""")
        conn.commit()
        _ensure_columns(conn)

        # Transfer state for server-side resume
        c.execute(
            """CREATE TABLE IF NOT EXISTS transfer_state (tid INTEGER PRIMARY KEY)"""
        )
        conn.commit()
        _ensure_state_columns(conn)

def _ensure_columns(conn: sqlite3.Connection):
    """Ensure columns exist on transfer_logs and users."""
    c = conn.cursor()

    # transfer_logs columns
    c.execute("PRAGMA table_info(transfer_logs)")
    existing = {row[1] for row in c.fetchall()}
    for col, col_type in REQUIRED_COLUMNS.items():
        if col not in existing:
            try:
                c.execute(f"ALTER TABLE transfer_logs ADD COLUMN {col} {col_type}")
            except Exception:
                pass

    # users columns (for migration from old templates)
    c.execute("PRAGMA table_info(users)")
    u_existing = {row[1] for row in c.fetchall()}
    for col, col_type in REQUIRED_USER_COLUMNS.items():
        if col not in u_existing and col not in ("username",):
            try:
                c.execute(f"ALTER TABLE users ADD COLUMN {col} {col_type}")
            except Exception:
                pass

    # Normalize existing rows (for older DBs)
    try:
        c.execute("UPDATE users SET status = COALESCE(status, 'OFFLINE')")
        c.execute("UPDATE users SET files_transferred = COALESCE(files_transferred, 0)")
    except Exception:
        pass

    conn.commit()

def _ensure_state_columns(conn: sqlite3.Connection):
    c = conn.cursor()
    c.execute("PRAGMA table_info(transfer_state)")
    existing = {row[1] for row in c.fetchall()}
    for col, col_type in REQUIRED_STATE_COLUMNS.items():
        if col not in existing and col != "tid":
            try:
                c.execute(f"ALTER TABLE transfer_state ADD COLUMN {col} {col_type}")
            except Exception:
                pass
    conn.commit()

def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# -------------------- History logging --------------------
def log_transfer(sender, receiver, filename, status, size=0,
                 retries=None, chunks=None, nacks=None,
                 duration_sec=None, sha_sender=None, sha_receiver=None,
                 integrity=None):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_columns(conn)
            c = conn.cursor()
            c.execute(
                """INSERT INTO transfer_logs
                    (sender, receiver, filename, status, timestamp, size, retries, chunks, nacks,
                     duration_sec, sha_sender, sha_receiver, integrity)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (sender, receiver, filename, status, _now(), int(size) if size else 0,
                 retries, chunks, nacks, duration_sec, sha_sender, sha_receiver, integrity)
            )
            conn.commit()
    except Exception as e:
        print(f"DB Log Error: {e}")

# -------------------- Users (project-required fields) --------------------
def register_user(u, p):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_columns(conn)
            c = conn.cursor()
            c.execute(
                """INSERT INTO users (username, password, last_login, status, files_transferred)
                   VALUES (?, ?, ?, ?, ?)""",
                (u, p, None, "OFFLINE", 0),
            )
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False
    except Exception:
        return False

def login_user(u, p):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_columns(conn)
            c = conn.cursor()
            c.execute("SELECT 1 FROM users WHERE username=? AND password=?", (u, p))
            return c.fetchone() is not None
    except Exception:
        return False

def set_user_status(u: str, status: str):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_columns(conn)
            c = conn.cursor()
            c.execute("UPDATE users SET status=? WHERE username=?", (status, u))
            conn.commit()
    except Exception:
        pass

def update_last_login(u: str):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_columns(conn)
            c = conn.cursor()
            c.execute("UPDATE users SET last_login=? WHERE username=?", (_now(), u))
            conn.commit()
    except Exception:
        pass

def increment_files_transferred(u: str, inc: int = 1):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_columns(conn)
            c = conn.cursor()
            c.execute("UPDATE users SET files_transferred = COALESCE(files_transferred,0) + ? WHERE username=?", (inc, u))
            conn.commit()
    except Exception:
        pass

# -------------------- Transfer state (server-side resume) --------------------
def upsert_transfer_state(tid: int, sender: str, receiver: str, filename: str, size: int,
                          bytes_acked: int = 0, last_seq: int = 0, status: str = "IN_PROGRESS"):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_state_columns(conn)
            c = conn.cursor()
            c.execute(
                """INSERT INTO transfer_state (tid, sender, receiver, filename, size, bytes_acked, last_seq, status, updated_ts)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(tid) DO UPDATE SET
                     sender=excluded.sender,
                     receiver=excluded.receiver,
                     filename=excluded.filename,
                     size=excluded.size,
                     bytes_acked=excluded.bytes_acked,
                     last_seq=excluded.last_seq,
                     status=excluded.status,
                     updated_ts=excluded.updated_ts""",
                (int(tid), sender, receiver, filename, int(size), int(bytes_acked or 0), int(last_seq or 0), status, _now())
            )
            conn.commit()
    except Exception as e:
        print(f"DB State Error: {e}")

def update_transfer_progress(tid: int, bytes_acked: int = None, last_seq: int = None):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_state_columns(conn)
            c = conn.cursor()
            sets = ["updated_ts=?"]
            vals = [_now()]
            if bytes_acked is not None:
                sets.append("bytes_acked=?")
                vals.append(int(bytes_acked))
            if last_seq is not None:
                sets.append("last_seq=?")
                vals.append(int(last_seq))
            vals.append(int(tid))
            c.execute(f"UPDATE transfer_state SET {', '.join(sets)} WHERE tid=?", vals)
            conn.commit()
    except Exception:
        pass

def mark_transfer_completed(tid: int):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_state_columns(conn)
            c = conn.cursor()
            c.execute("UPDATE transfer_state SET status=?, updated_ts=? WHERE tid=?", ("COMPLETED", _now(), int(tid)))
            conn.commit()
    except Exception:
        pass


def find_inprogress_transfer(sender: str, receiver: str, filename: str, size: int):
    """Find an existing IN_PROGRESS transfer for same (sender, receiver, filename, size)."""
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_state_columns(conn)
            c = conn.cursor()
            c.execute(
                """SELECT tid, sender, receiver, filename, size, bytes_acked, last_seq, status, updated_ts
                   FROM transfer_state
                   WHERE status='IN_PROGRESS' AND sender=? AND receiver=? AND filename=? AND size=?
                   ORDER BY updated_ts DESC LIMIT 1""",
                (sender, receiver, filename, int(size)),
            )
            row = c.fetchone()
            if not row:
                return None
            keys = ["tid","sender","receiver","filename","size","bytes_acked","last_seq","status","updated_ts"]
            return dict(zip(keys, row))
    except Exception:
        return None

def mark_transfer_superseded(tid: int):
    """Mark older in-progress transfer rows as SUPERSEDED to avoid duplicate pending entries."""
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_state_columns(conn)
            c = conn.cursor()
            c.execute("UPDATE transfer_state SET status=?, updated_ts=? WHERE tid=?", ("SUPERSEDED", _now(), int(tid)))
            conn.commit()
    except Exception:
        pass

def get_transfer_state(tid: int):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_state_columns(conn)
            c = conn.cursor()
            c.execute("SELECT tid, sender, receiver, filename, size, bytes_acked, last_seq, status, updated_ts FROM transfer_state WHERE tid=?", (int(tid),))
            row = c.fetchone()
            if not row:
                return None
            keys = ["tid","sender","receiver","filename","size","bytes_acked","last_seq","status","updated_ts"]
            return dict(zip(keys, row))
    except Exception:
        return None

def get_pending_transfers_for_user(username: str):
    """Return IN_PROGRESS transfers where user is sender or receiver."""
    try:
        with sqlite3.connect(DB_NAME) as conn:
            _ensure_state_columns(conn)
            c = conn.cursor()
            c.execute(
                """SELECT tid, sender, receiver, filename, size, bytes_acked, last_seq, status, updated_ts
                   FROM transfer_state
                   WHERE status='IN_PROGRESS' AND (sender=? OR receiver=?)""",
                (username, username)
            )
            rows = c.fetchall()
            keys = ["tid","sender","receiver","filename","size","bytes_acked","last_seq","status","updated_ts"]
            return [dict(zip(keys, r)) for r in rows]
    except Exception:
        return []

if __name__ == "__main__":
    init_db()
    print("Database Initialized Successfully.")
