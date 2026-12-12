"""Tekshiruvni boshqaradi: kesh -> mahalliy tahlil -> VirusTotal -> xulosa."""
import ipaddress
import logging
import re
import time
from urllib.parse import urlsplit

from . import db
from .analyze import ARCHIVE_EXT, DANGEROUS_EXT, MACRO_EXT, hashes, local_scan, verdict
from .config import VT_MAX_UPLOAD
from .vt import VTError, vt

log = logging.getLogger("hushyor.scan")

# Rozilik kutilayotgan fayllar (xotirada 30 daqiqa)
_pending: dict[str, tuple[str, bytes, float]] = {}


def _gc():
    now = time.time()
    for k in [k for k, v in _pending.items() if now - v[2] > 1800]:
        _pending.pop(k, None)


def needs_consent(name: str, local: dict) -> bool:
    """Shaxsiy hujjat bo'lishi mumkin bo'lgan fayllarni VT'ga so'ramasdan yuklamaymiz:
    VT'ga yuklangan fayl uning hamjamiyati va hamkorlariga ko'rinadi."""
    ext = local["ext"]
    if local["real_type"] in ("apk", "apk_bundle", "pe", "elf", "jar", "dex"):
        return False
    if ext in DANGEROUS_EXT or ext in MACRO_EXT or ext in ARCHIVE_EXT:
        return False
    return True


def new_file_report(name: str, data: bytes, user_id: int | None) -> str:
    h = hashes(data)
    hit = db.cached("file", h["sha256"])
    if hit:
        if user_id:
            db.add_history(user_id, hit["id"])
        return hit["id"]
    rid = db.save_report("file", h["sha256"], name, {"status": "pending", "name": name, "hashes": h})
    if user_id:
        db.add_history(user_id, rid)
    return rid


async def run_file_scan(rid: str, name: str, data: bytes | None, consent: bool = False) -> dict:
    rep = db.get_report(rid)
    d = rep["data"]
    if d.get("status") == "done":
        return d
    if data is None:
        p = _pending.pop(rid, None)
        if not p:
            d.update(status="done", vt_status="expired")
            d["verdict"] = verdict(d.get("local"), None)
            db.update_report(rid, d)
            return d
        name, data, _ = p

    local = d.get("local") or local_scan(name, data)
    d.update(local=local, size=len(data), name=name)
    sha = d["hashes"]["sha256"]
    vt_res, vt_status = None, "found"
    try:
        vt_res = await vt.file_report(sha)
        if vt_res is None:
            if needs_consent(name, local) and not consent:
                _gc()
                _pending[rid] = (name, data, time.time())
                d.update(status="need_consent", vt_status="unknown_to_vt")
                d["verdict"] = verdict(local, None)
                db.update_report(rid, d)
                return d
            if len(data) > VT_MAX_UPLOAD:
                vt_status = "too_big"
            else:
                d.update(status="pending", vt_status="uploading")
                db.update_report(rid, d)
                aid = await vt.upload_file(name, data)
                vt_res = await vt.wait_analysis(aid)
                vt_status = "uploaded" if vt_res else "queued"
    except VTError as e:
        vt_status = e.code
    except Exception:
        log.exception("VT failure")
        vt_status = "http"

    d.update(status="done", vt=vt_res, vt_status=vt_status,
             verdict=verdict(local, vt_res),
             vt_link=f"https://www.virustotal.com/gui/file/{sha}")
    db.update_report(rid, d)
    return d


# ---------------- havolalar ----------------
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd", "clck.ru", "shorturl.at",
              "rb.gy", "tiny.cc", "u.to", "v.gd", "ow.ly"}
BAD_TLD = {"xyz", "top", "click", "site", "online", "icu", "live", "buzz", "rest", "monster", "cfd",
           "sbs", "cyou", "zip", "mov", "lol", "gq", "tk", "ml", "cf", "ga"}
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:"
                    + "|".join(sorted(BAD_TLD | {"uz", "com", "ru", "net", "org", "me", "io", "info"}))
                    + r")/[^\s<>\"']*", re.I)


def extract_urls(text: str) -> list[str]:
    out = []
    for u in URL_RE.findall(text or ""):
        u = u.rstrip(".,;:!?)»\"'")
        if not u.lower().startswith("http"):
            u = "http://" + u
        if u not in out:
            out.append(u)
    return out[:3]


def normalize_url(u: str) -> str:
    u = u.strip()
    if not re.match(r"^https?://", u, re.I):
        u = "http://" + u
    return u


def url_local(url: str) -> dict:
    f = []
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        f.append(("url_ip", "medium", {}))
    except ValueError:
        pass
    if host in SHORTENERS:
        f.append(("url_short", "medium", {}))
    if "xn--" in host:
        f.append(("url_puny", "high", {}))
    if host.rsplit(".", 1)[-1] in BAD_TLD:
        f.append(("url_tld", "medium", {"tld": host.rsplit(".", 1)[-1]}))
    if "@" in (p.netloc or ""):
        f.append(("url_at", "high", {}))
    if p.scheme == "http":
        f.append(("url_http", "low", {}))
    path = (p.path or "").lower()
    if any(path.endswith("." + e) for e in ("apk", "exe", "scr", "msi", "jar", "bat")):
        f.append(("url_file", "high", {"ext": path.rsplit(".", 1)[-1]}))
    brands = ("click", "payme", "uzcard", "humo", "kapital", "ipak", "uzum", "paynet", "olx", "gov", "my.gov")
    if any(b in host for b in brands) and host.count("-") >= 1:
        f.append(("url_brand", "high", {}))
    return {"findings": [{"code": c, "level": l, "args": a} for c, l, a in f], "host": host}


def new_url_report(url: str, user_id: int | None) -> str:
    url = normalize_url(url)
    hit = db.cached("url", url)
    if hit:
        if user_id:
            db.add_history(user_id, hit["id"])
        return hit["id"]
    rid = db.save_report("url", url, url, {"status": "pending", "url": url})
    if user_id:
        db.add_history(user_id, rid)
    return rid


async def run_url_scan(rid: str) -> dict:
    d = db.get_report(rid)["data"]
    if d.get("status") == "done":
        return d
    url = d["url"]
    local = url_local(url)
    vt_res, vt_status = None, "found"
    try:
        vt_res = await vt.url_report(url)
        if vt_res is None:
            aid = await vt.submit_url(url)
            vt_res = await vt.wait_analysis(aid, tries=6)
            vt_status = "uploaded" if vt_res else "queued"
    except VTError as e:
        vt_status = e.code
    except Exception:
        log.exception("VT url failure")
        vt_status = "http"
    import base64
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    d.update(status="done", local=local, vt=vt_res, vt_status=vt_status,
             verdict=verdict(local, vt_res, is_url=True),
             vt_link=f"https://www.virustotal.com/gui/url/{uid}")
    db.update_report(rid, d)
    return d
