"""Hushyor: FastAPI server — bot webhook, Mini App, sayt va API."""
import asyncio
import hashlib
import hmac
import json
import logging
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import parse_qsl

from aiogram.types import BotCommand, MenuButtonWebApp, Update, WebAppInfo
from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse

import backup
import db, scanner
from bot import bot, dp
from config import ADMIN_IDS, BASE_URL, BOT_TOKEN, VT_MAX_UPLOAD, WEBHOOK_SECRET
from i18n import LANGS, T, lang_from_code
from render import localize

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("hushyor")
ROOT = Path(__file__).resolve().parent
BOT_USERNAME = ""


@asynccontextmanager
async def lifespan(app: FastAPI):
    global BOT_USERNAME
    polling = None
    tasks = []
    if BOT_TOKEN:
        me = await bot.me()
        BOT_USERNAME = me.username
        await backup.restore(bot)  # bepul serverda baza o'chgan bo'lsa, zaxiradan tiklaymiz
        tasks.append(asyncio.create_task(backup.loop(bot)))
        await bot.set_my_commands([BotCommand(command="start", description="Start / Boshlash"),
                                   BotCommand(command="lang", description="Til / Язык / Language"),
                                   BotCommand(command="help", description="Yordam / Help")])
        if BASE_URL.startswith("https://"):
            await bot.set_chat_menu_button(menu_button=MenuButtonWebApp(
                text="Hushyor", web_app=WebAppInfo(url=f"{BASE_URL}/app")))
            await bot.set_webhook(f"{BASE_URL}/webhook/{WEBHOOK_SECRET}", drop_pending_updates=False,
                                  allowed_updates=["message", "callback_query", "my_chat_member"], secret_token=WEBHOOK_SECRET)
            log.info("Webhook: %s/webhook/***", BASE_URL)
        else:  # mahalliy sinov: polling
            await bot.delete_webhook()
            polling = asyncio.create_task(dp.start_polling(bot, handle_signals=False))
            log.info("Polling mode (BASE_URL https emas)")
    yield
    if BOT_TOKEN:
        await backup.backup_now(bot)  # o'chishdan oldin oxirgi zaxira
    for t in tasks + ([polling] if polling else []):
        t.cancel()
    await bot.session.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None)


def _page(name: str) -> str:
    html = (ROOT / name).read_text(encoding="utf-8")
    return html.replace("{{BOT}}", BOT_USERNAME or "").replace("{{BASE}}", BASE_URL)


@app.get("/", response_class=HTMLResponse)
async def site():
    return _page("site.html")


@app.get("/app", response_class=HTMLResponse)
async def webapp():
    return _page("app.html")


@app.get("/admin", response_class=HTMLResponse)
async def admin_page():
    return _page("admin.html")


@app.get("/health")
async def health():
    return {"ok": True, "vt_today": db.vt_count_today()}


@app.post(f"/webhook/{WEBHOOK_SECRET}")
async def webhook(request: Request, x_telegram_bot_api_secret_token: str | None = Header(None)):
    if x_telegram_bot_api_secret_token != WEBHOOK_SECRET:
        raise HTTPException(403)
    update = Update.model_validate(await request.json(), context={"bot": bot})
    asyncio.create_task(dp.feed_update(bot, update))  # Telegram'ga darhol javob qaytaramiz
    return {"ok": True}


# ------------------------------------------------------------------ Mini App API
def check_init_data(init_data: str | None) -> dict | None:
    """Telegram WebApp initData imzosini tekshiradi."""
    if not init_data or not BOT_TOKEN:
        return None
    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received = pairs.pop("hash", "")
    check = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calc = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calc, received):
        return None
    if time.time() - int(pairs.get("auth_date", "0")) > 86400:
        return None
    try:
        return json.loads(pairs.get("user", "{}"))
    except json.JSONDecodeError:
        return None


_rate: dict[int, deque] = defaultdict(deque)


def require_user(init_data: str | None) -> dict:
    user = check_init_data(init_data)
    if not user or "id" not in user:
        raise HTTPException(401, "open_in_telegram")
    q = _rate[user["id"]]
    now = time.time()
    while q and now - q[0] > 3600:
        q.popleft()
    if len(q) >= 20:  # bir foydalanuvchiga soatiga 20 ta tekshiruv
        raise HTTPException(429, "rate")
    q.append(now)
    return user


def user_lang(user: dict | None, lang: str | None) -> str:
    if lang in LANGS:
        return lang
    if user:
        return db.get_lang(user["id"]) or lang_from_code(user.get("language_code"))
    return "uz"


@app.get("/api/i18n")
async def i18n(lang: str = "", x_init_data: str | None = Header(None)):
    user = check_init_data(x_init_data)
    lg = user_lang(user, lang if lang in LANGS else None)
    return {"lang": lg, "langs": LANGS, "t": {k: v for k, v in T[lg].items() if k.startswith("ui_")},
            "bot": BOT_USERNAME, "base": BASE_URL}


@app.post("/api/lang")
async def set_lang(request: Request, x_init_data: str | None = Header(None)):
    user = check_init_data(x_init_data)
    body = await request.json()
    if user and body.get("lang") in LANGS:
        db.set_lang(user["id"], body["lang"])
    return {"ok": True}


@app.post("/api/scan/file")
async def scan_file(file: UploadFile = File(...), consent: bool = Form(False),
                    x_init_data: str | None = Header(None)):
    user = require_user(x_init_data)
    data = await file.read(VT_MAX_UPLOAD + 1)
    if len(data) > VT_MAX_UPLOAD:
        raise HTTPException(413, "too_big")
    name = file.filename or "file"
    rid = scanner.new_file_report(name, data, user["id"])
    asyncio.create_task(scanner.run_file_scan(rid, name, data, consent))
    return {"id": rid}


@app.post("/api/scan/url")
async def scan_url(request: Request, x_init_data: str | None = Header(None)):
    user = require_user(x_init_data)
    url = str((await request.json()).get("url", "")).strip()
    if not url or len(url) > 2000 or " " in url or "." not in url:
        raise HTTPException(400, "bad_url")
    rid = scanner.new_url_report(url, user["id"])
    asyncio.create_task(scanner.run_url_scan(rid))
    return {"id": rid}


@app.post("/api/consent/{rid}")
async def consent(rid: str, x_init_data: str | None = Header(None)):
    require_user(x_init_data)
    if not db.get_report(rid):
        raise HTTPException(404)
    asyncio.create_task(scanner.run_file_scan(rid, "", None, consent=True))
    return {"ok": True}


@app.get("/api/report/{rid}")
async def report(rid: str, lang: str = "uz"):
    rep = db.get_report(rid)
    if not rep:
        raise HTTPException(404)
    return localize(rep["data"], lang if lang in LANGS else "uz") | {"id": rid, "kind": rep["kind"],
                                                                     "created": rep["created"]}


@app.get("/api/history")
async def history(lang: str = "uz", x_init_data: str | None = Header(None)):
    user = check_init_data(x_init_data)
    if not user:
        return JSONResponse({"items": []})
    items = []
    for rep in db.history(user["id"]):
        d = rep["data"]
        v = (d.get("verdict") or {}).get("level", "unknown")
        items.append({"id": rep["id"], "kind": rep["kind"], "name": rep["name"], "level": v,
                      "status": d.get("status"), "created": rep["created"]})
    return {"items": items}


# ------------------------------------------------------------------ Admin panel API
def require_admin(init_data: str | None) -> dict:
    user = check_init_data(init_data)
    if not user or user.get("id") not in ADMIN_IDS:
        raise HTTPException(403, "not_admin")
    return user


@app.get("/api/admin/stats")
async def admin_stats(x_init_data: str | None = Header(None)):
    require_admin(x_init_data)
    return db.admin_stats() | {"users": db.admin_users(), "recent": db.admin_recent_scans(),
                               "groups": db.admin_groups(), "backup": backup.info(),
                               "broadcast": _bc}


@app.get("/api/admin/users")
async def admin_users(q: str = "", x_init_data: str | None = Header(None)):
    require_admin(x_init_data)
    return {"users": db.admin_users(search=q)}


_bc = {"running": False, "sent": 0, "failed": 0, "total": 0, "started": None}


async def _broadcast(text: str):
    from aiogram.exceptions import TelegramForbiddenError, TelegramRetryAfter
    ids = db.broadcast_targets()
    _bc.update(running=True, sent=0, failed=0, total=len(ids), started=time.time())
    for uid in ids:
        try:
            await bot.send_message(uid, text, parse_mode=None, disable_web_page_preview=True)
            _bc["sent"] += 1
        except TelegramRetryAfter as e:
            await asyncio.sleep(e.retry_after + 1)
            try:
                await bot.send_message(uid, text, parse_mode=None)
                _bc["sent"] += 1
            except Exception:
                _bc["failed"] += 1
        except TelegramForbiddenError:  # botni bloklagan
            db.set_blocked(uid, True)
            _bc["failed"] += 1
        except Exception:
            _bc["failed"] += 1
        await asyncio.sleep(0.05)  # Telegram limiti: sekundiga ~30 xabar
    _bc["running"] = False


@app.post("/api/admin/broadcast")
async def admin_broadcast(request: Request, x_init_data: str | None = Header(None)):
    require_admin(x_init_data)
    text = str((await request.json()).get("text", "")).strip()
    if not text or len(text) > 4000:
        raise HTTPException(400, "bad_text")
    if _bc["running"]:
        raise HTTPException(409, "busy")
    asyncio.create_task(_broadcast(text))
    return {"ok": True, "total": len(db.broadcast_targets())}


@app.get("/api/admin/broadcast")
async def admin_broadcast_status(x_init_data: str | None = Header(None)):
    require_admin(x_init_data)
    return _bc


@app.post("/api/admin/backup")
async def admin_backup(x_init_data: str | None = Header(None)):
    require_admin(x_init_data)
    return {"ok": await backup.backup_now(bot, force=True)}
