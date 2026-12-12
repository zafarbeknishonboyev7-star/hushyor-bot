"""SQLite: natijalar keshi, tarix, foydalanuvchi tili, VT kunlik hisobi."""
import json
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone

from .config import DB_PATH

_lock = threading.Lock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row
_conn.executescript("""
CREATE TABLE IF NOT EXISTS reports(
  id TEXT PRIMARY KEY, kind TEXT, target TEXT, name TEXT,
  data TEXT, created REAL);
CREATE INDEX IF NOT EXISTS reports_target ON reports(kind, target);
CREATE TABLE IF NOT EXISTS history(
  user_id INTEGER, report_id TEXT, created REAL);
CREATE INDEX IF NOT EXISTS history_user ON history(user_id, created);
CREATE TABLE IF NOT EXISTS users(user_id INTEGER PRIMARY KEY, lang TEXT);
CREATE TABLE IF NOT EXISTS usage(day TEXT PRIMARY KEY, n INTEGER);
""")
_conn.commit()

CACHE_TTL = 24 * 3600  # bir xil fayl/havola 24 soat ichida qayta so'ralmaydi


def save_report(kind: str, target: str, name: str, data: dict) -> str:
    rid = secrets.token_urlsafe(9)
    with _lock:
        _conn.execute("INSERT INTO reports VALUES(?,?,?,?,?,?)",
                      (rid, kind, target, name, json.dumps(data, ensure_ascii=False), time.time()))
        _conn.commit()
    return rid


def get_report(rid: str):
    with _lock:
        r = _conn.execute("SELECT * FROM reports WHERE id=?", (rid,)).fetchone()
    return _row(r)


def cached(kind: str, target: str):
    """Yaqinda tugallangan tekshiruv bo'lsa, qaytaradi."""
    with _lock:
        r = _conn.execute(
            "SELECT * FROM reports WHERE kind=? AND target=? AND created>? ORDER BY created DESC LIMIT 1",
            (kind, target, time.time() - CACHE_TTL)).fetchone()
    rep = _row(r)
    if rep and rep["data"].get("status") == "done":
        return rep
    return None


def add_history(user_id: int, rid: str):
    with _lock:
        _conn.execute("INSERT INTO history VALUES(?,?,?)", (user_id, rid, time.time()))
        _conn.commit()


def history(user_id: int, limit: int = 30):
    with _lock:
        rows = _conn.execute(
            "SELECT r.* FROM history h JOIN reports r ON r.id=h.report_id "
            "WHERE h.user_id=? ORDER BY h.created DESC LIMIT ?", (user_id, limit)).fetchall()
    return [_row(r) for r in rows]


def get_lang(user_id: int):
    with _lock:
        r = _conn.execute("SELECT lang FROM users WHERE user_id=?", (user_id,)).fetchone()
    return r["lang"] if r else None


def set_lang(user_id: int, lang: str):
    with _lock:
        _conn.execute("INSERT INTO users VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET lang=excluded.lang",
                      (user_id, lang))
        _conn.commit()


def vt_count_today(add: int = 0) -> int:
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")  # VT kvotasi UTC bo'yicha yangilanadi
    with _lock:
        if add:
            _conn.execute("INSERT INTO usage VALUES(?,?) ON CONFLICT(day) DO UPDATE SET n=n+?", (day, add, add))
            _conn.commit()
        r = _conn.execute("SELECT n FROM usage WHERE day=?", (day,)).fetchone()
    return r["n"] if r else 0


def _row(r):
    if not r:
        return None
    d = dict(r)
    d["data"] = json.loads(d["data"])
    return d


def update_report(rid: str, data: dict):
    with _lock:
        _conn.execute("UPDATE reports SET data=? WHERE id=?", (json.dumps(data, ensure_ascii=False), rid))
        _conn.commit()
