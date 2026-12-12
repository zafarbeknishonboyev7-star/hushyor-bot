"""SQLite: natijalar keshi, tarix, foydalanuvchilar, guruhlar, statistika."""
import json
import os
import secrets
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

from config import DB_PATH

TZ = timezone(timedelta(hours=5))  # Toshkent vaqti (statistika kunlari uchun)
_lock = threading.RLock()
_conn: sqlite3.Connection = None  # type: ignore

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports(
  id TEXT PRIMARY KEY, kind TEXT, target TEXT, name TEXT,
  data TEXT, created REAL);
CREATE INDEX IF NOT EXISTS reports_target ON reports(kind, target);
CREATE INDEX IF NOT EXISTS reports_created ON reports(created);
CREATE TABLE IF NOT EXISTS history(
  user_id INTEGER, report_id TEXT, created REAL);
CREATE INDEX IF NOT EXISTS history_user ON history(user_id, created);
CREATE INDEX IF NOT EXISTS history_created ON history(created);
CREATE TABLE IF NOT EXISTS users(user_id INTEGER PRIMARY KEY, lang TEXT);
CREATE TABLE IF NOT EXISTS groups(
  chat_id INTEGER PRIMARY KEY, title TEXT, username TEXT, added REAL, last_seen REAL,
  active INTEGER DEFAULT 1, members INTEGER);
CREATE TABLE IF NOT EXISTS usage(day TEXT PRIMARY KEY, n INTEGER);
"""
USER_COLS = {"first_name": "TEXT", "last_name": "TEXT", "username": "TEXT", "tg_lang": "TEXT",
             "first_seen": "REAL", "last_seen": "REAL", "blocked": "INTEGER DEFAULT 0", "is_premium": "INTEGER"}


def _open():
    global _conn
    c = sqlite3.connect(DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.executescript(SCHEMA)
    have = {r["name"] for r in c.execute("PRAGMA table_info(users)")}
    for col, typ in USER_COLS.items():  # eski bazani yangilash
        if col not in have:
            c.execute(f"ALTER TABLE users ADD COLUMN {col} {typ}")
    c.commit()
    _conn = c


_open()


# ------------------------------------------------------------------ zaxira nusxa
def changes() -> int:
    with _lock:
        return _conn.total_changes


def snapshot(path: str):
    """Ishlayotgan bazaning izchil nusxasi (zaxira uchun)."""
    with _lock:
        dst = sqlite3.connect(path)
        _conn.backup(dst)
        dst.close()


def restore_from(path: str) -> bool:
    """Zaxira faylidan tiklash (faqat fayl haqiqiy SQLite bo'lsa)."""
    try:
        t = sqlite3.connect(path)
        t.execute("SELECT count(*) FROM reports").fetchone()
        t.close()
    except sqlite3.Error:
        return False
    with _lock:
        _conn.close()
        shutil.copyfile(path, DB_PATH)
        _open()
    return True


def is_empty() -> bool:
    with _lock:
        return _conn.execute("SELECT (SELECT count(*) FROM users)+(SELECT count(*) FROM reports)").fetchone()[0] == 0


# ------------------------------------------------------------------ tekshiruvlar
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
    # VirusTotal natijasi bilan tugagan tekshiruvlargina keshdan qaytariladi
    # (kalit yo'q / limit tugagan paytdagi chala natija qayta ishlatilmaydi)
    if rep and rep["data"].get("status") == "done" and rep["data"].get("vt_status") in ("found", "uploaded"):
        return rep
    return None


CACHE_TTL = 24 * 3600  # bir xil fayl/havola 24 soat ichida qayta so'ralmaydi


def add_history(user_id: int, rid: str):
    """user_id manfiy bo'lsa — bu guruh."""
    with _lock:
        _conn.execute("INSERT INTO history VALUES(?,?,?)", (user_id, rid, time.time()))
        _conn.commit()


def history(user_id: int, limit: int = 30):
    with _lock:
        rows = _conn.execute(
            "SELECT r.* FROM history h JOIN reports r ON r.id=h.report_id "
            "WHERE h.user_id=? ORDER BY h.created DESC LIMIT ?", (user_id, limit)).fetchall()
    return [_row(r) for r in rows]


def update_report(rid: str, data: dict):
    with _lock:
        _conn.execute("UPDATE reports SET data=? WHERE id=?", (json.dumps(data, ensure_ascii=False), rid))
        _conn.commit()


# ------------------------------------------------------------------ foydalanuvchilar
def touch_user(u):
    """Har bir xabarda: foydalanuvchini qo'shadi yoki ma'lumotini yangilaydi."""
    if not u or getattr(u, "is_bot", False):
        return
    now = time.time()
    with _lock:
        _conn.execute(
            "INSERT INTO users(user_id, first_name, last_name, username, tg_lang, first_seen, last_seen, blocked, is_premium) "
            "VALUES(?,?,?,?,?,?,?,0,?) ON CONFLICT(user_id) DO UPDATE SET first_name=excluded.first_name, "
            "last_name=excluded.last_name, username=excluded.username, tg_lang=excluded.tg_lang, "
            "last_seen=excluded.last_seen, blocked=0, is_premium=excluded.is_premium, "
            "first_seen=COALESCE(users.first_seen, excluded.first_seen)",
            (u.id, u.first_name, u.last_name, u.username, u.language_code, now, now, int(bool(u.is_premium))))
        _conn.commit()


def set_blocked(user_id: int, blocked: bool):
    with _lock:
        _conn.execute("UPDATE users SET blocked=? WHERE user_id=?", (int(blocked), user_id))
        _conn.commit()


def get_lang(user_id: int):
    with _lock:
        r = _conn.execute("SELECT lang FROM users WHERE user_id=?", (user_id,)).fetchone()
    return r["lang"] if r else None


def set_lang(user_id: int, lang: str):
    with _lock:
        _conn.execute("INSERT INTO users(user_id, lang, first_seen, last_seen) VALUES(?,?,?,?) "
                      "ON CONFLICT(user_id) DO UPDATE SET lang=excluded.lang", (user_id, lang, time.time(), time.time()))
        _conn.commit()


def touch_group(chat, active: bool = True, members: int | None = None):
    now = time.time()
    with _lock:
        _conn.execute(
            "INSERT INTO groups(chat_id, title, username, added, last_seen, active, members) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(chat_id) DO UPDATE SET title=excluded.title, username=excluded.username, "
            "last_seen=excluded.last_seen, active=excluded.active, members=COALESCE(excluded.members, groups.members)",
            (chat.id, chat.title, chat.username, now, now, int(active), members))
        _conn.commit()


def broadcast_targets() -> list[int]:
    with _lock:
        return [r[0] for r in _conn.execute("SELECT user_id FROM users WHERE blocked=0 AND first_seen IS NOT NULL")]


def vt_count_today(add: int = 0) -> int:
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")  # VT kvotasi UTC bo'yicha yangilanadi
    with _lock:
        if add:
            _conn.execute("INSERT INTO usage VALUES(?,?) ON CONFLICT(day) DO UPDATE SET n=n+?", (day, add, add))
            _conn.commit()
        r = _conn.execute("SELECT n FROM usage WHERE day=?", (day,)).fetchone()
    return r["n"] if r else 0


# ------------------------------------------------------------------ admin statistikasi
def _day_start(days_ago: int = 0) -> float:
    d = datetime.now(TZ).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days_ago)
    return d.timestamp()


def admin_stats(days: int = 14) -> dict:
    today, week, month = _day_start(0), _day_start(6), _day_start(29)
    q = lambda sql, *a: _conn.execute(sql, a).fetchone()[0]
    with _lock:
        tot = {
            "users": q("SELECT count(*) FROM users WHERE first_seen IS NOT NULL"),
            "new_today": q("SELECT count(*) FROM users WHERE first_seen>=?", today),
            "new_week": q("SELECT count(*) FROM users WHERE first_seen>=?", week),
            "active_today": q("SELECT count(*) FROM users WHERE last_seen>=?", today),
            "active_week": q("SELECT count(*) FROM users WHERE last_seen>=?", week),
            "active_month": q("SELECT count(*) FROM users WHERE last_seen>=?", month),
            "blocked": q("SELECT count(*) FROM users WHERE blocked=1"),
            "groups": q("SELECT count(*) FROM groups WHERE active=1"),
            "scans": q("SELECT count(*) FROM history"),
            "scans_today": q("SELECT count(*) FROM history WHERE created>=?", today),
            "vt_today": vt_count_today(),
        }
        series = []
        for i in range(days - 1, -1, -1):
            a, b = _day_start(i), _day_start(i - 1)
            series.append({
                "day": datetime.fromtimestamp(a, TZ).strftime("%d.%m"),
                "new": q("SELECT count(*) FROM users WHERE first_seen>=? AND first_seen<?", a, b),
                "active": q("SELECT count(*) FROM users WHERE last_seen>=? AND last_seen<?", a, b),
                "scans": q("SELECT count(*) FROM history WHERE created>=? AND created<?", a, b),
            })
        verdicts = {}
        kinds = {"file": 0, "url": 0}
        for r in _conn.execute("SELECT r.kind, r.data FROM history h JOIN reports r ON r.id=h.report_id"):
            lv = (json.loads(r["data"]).get("verdict") or {}).get("level", "unknown")
            verdicts[lv] = verdicts.get(lv, 0) + 1
            kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
        langs = {}
        for r in _conn.execute("SELECT COALESCE(lang, tg_lang, '?') l, count(*) n FROM users "
                               "WHERE first_seen IS NOT NULL GROUP BY l ORDER BY n DESC LIMIT 8"):
            langs[r["l"]] = r["n"]
    return {"totals": tot, "series": series, "verdicts": verdicts, "kinds": kinds, "langs": langs}


def admin_users(limit: int = 300, search: str = "") -> list[dict]:
    like = f"%{search.strip().lstrip('@')}%"
    with _lock:
        rows = _conn.execute(
            "SELECT u.*, (SELECT count(*) FROM history h WHERE h.user_id=u.user_id) scans FROM users u "
            "WHERE u.first_seen IS NOT NULL AND (?='%%' OR u.first_name LIKE ? OR u.username LIKE ? "
            "OR CAST(u.user_id AS TEXT) LIKE ?) ORDER BY u.last_seen DESC LIMIT ?",
            (like, like, like, like, limit)).fetchall()
    return [dict(r) for r in rows]


def admin_recent_scans(limit: int = 40) -> list[dict]:
    with _lock:
        rows = _conn.execute(
            "SELECT h.user_id, h.created, r.id, r.kind, r.name, r.data, u.first_name, u.username, g.title "
            "FROM history h JOIN reports r ON r.id=h.report_id "
            "LEFT JOIN users u ON u.user_id=h.user_id LEFT JOIN groups g ON g.chat_id=h.user_id "
            "ORDER BY h.created DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        d = json.loads(r["data"])
        out.append({"id": r["id"], "kind": r["kind"], "name": r["name"], "created": r["created"],
                    "level": (d.get("verdict") or {}).get("level", "unknown"),
                    "user_id": r["user_id"], "who": r["title"] or r["first_name"] or str(r["user_id"]),
                    "username": r["username"], "group": r["user_id"] < 0})
    return out


def admin_groups() -> list[dict]:
    with _lock:
        rows = _conn.execute(
            "SELECT g.*, (SELECT count(*) FROM history h WHERE h.user_id=g.chat_id) scans FROM groups g "
            "ORDER BY g.active DESC, g.last_seen DESC").fetchall()
    return [dict(r) for r in rows]


def _row(r):
    if not r:
        return None
    d = dict(r)
    d["data"] = json.loads(d["data"])
    return d
