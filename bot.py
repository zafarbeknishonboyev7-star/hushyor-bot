"""Telegram bot (aiogram 3)."""
import asyncio
import logging
import re
from html import escape

from aiogram import Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ChatMemberStatus, ChatType, ParseMode
from aiogram.types import ChatMemberUpdated
from aiogram.filters import Command, CommandStart
from aiogram.types import (CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message,
                           WebAppInfo)

import db, scanner
from analyze import ARCHIVE_EXT, DANGEROUS_EXT, MACRO_EXT, ext_of, verdict
from config import ADMIN_IDS, BASE_URL, BOT_TOKEN, TG_MAX_DOWNLOAD
from i18n import LANGS, lang_from_code, t
from render import bot_text
from vt import VTError, vt

log = logging.getLogger("hushyor.bot")
bot = Bot(BOT_TOKEN or "0:dummy", default=DefaultBotProperties(parse_mode=ParseMode.HTML))
dp = Dispatcher()
r = Router()
dp.include_router(r)

PRIVATE = F.chat.type == ChatType.PRIVATE
GROUP = F.chat.type.in_({ChatType.GROUP, ChatType.SUPERGROUP})
HTTPS = BASE_URL.startswith("https://")


# ---------------------------------------------------------------- foydalanuvchilarni hisobga olish
@dp.update.outer_middleware()
async def track(handler, event, data):
    try:
        ev = event.message or event.callback_query
        if ev is not None:
            chat = ev.chat if hasattr(ev, "chat") else (ev.message.chat if ev.message else None)
            if chat and chat.type == ChatType.PRIVATE:
                db.touch_user(ev.from_user)
            elif chat and chat.type in (ChatType.GROUP, ChatType.SUPERGROUP):
                db.touch_group(chat)
    except Exception:
        log.exception("track failed")
    return await handler(event, data)


@r.my_chat_member()
async def on_my_member(u: ChatMemberUpdated):
    st = u.new_chat_member.status
    if u.chat.type == ChatType.PRIVATE:  # foydalanuvchi botni bloklasa / qayta ochsa
        db.set_blocked(u.chat.id, st == ChatMemberStatus.KICKED)
    else:  # bot guruhga qo'shildi yoki chiqarildi
        active = st in (ChatMemberStatus.MEMBER, ChatMemberStatus.ADMINISTRATOR)
        members = None
        if active:
            try:
                members = await bot.get_chat_member_count(u.chat.id)
            except Exception:
                pass
        db.touch_group(u.chat, active=active, members=members)


def is_admin(user) -> bool:
    return bool(user) and user.id in ADMIN_IDS


@r.message(Command("myid"))
async def myid(m: Message):
    await m.answer(f"🆔 Sizning Telegram ID: <code>{m.from_user.id}</code>")


@r.message(Command("admin"), PRIVATE)
async def admin_cmd(m: Message):
    if not is_admin(m.from_user):
        return await m.answer(f"⛔ Bu buyruq faqat admin uchun.\nSizning ID: <code>{m.from_user.id}</code>")
    s = db.admin_stats(days=1)["totals"]
    text = (f"<b>📊 Hushyor statistikasi</b>\n\n"
            f"👥 Jami foydalanuvchi: <b>{s['users']}</b>\n"
            f"🆕 Bugun yangi: <b>{s['new_today']}</b> · 7 kunda: <b>{s['new_week']}</b>\n"
            f"🔥 Bugun faol: <b>{s['active_today']}</b> · 7 kunda: <b>{s['active_week']}</b>\n"
            f"🚫 Botni bloklagan: <b>{s['blocked']}</b>\n"
            f"👥 Guruhlar: <b>{s['groups']}</b>\n"
            f"🔍 Tekshiruvlar: <b>{s['scans']}</b> · bugun: <b>{s['scans_today']}</b>\n"
            f"🔬 VirusTotal bugun: <b>{s['vt_today']}</b>/500")
    kb = None
    if HTTPS:
        kb = InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(
            text="🛠 Admin panelni ochish", web_app=WebAppInfo(url=f"{BASE_URL}/admin"))]])
    await m.answer(text, reply_markup=kb)


def L(user) -> str:
    if not user:
        return "uz"
    return db.get_lang(user.id) or lang_from_code(user.language_code)


def kb_start(lang):
    rows = []
    if HTTPS:
        rows.append([InlineKeyboardButton(text=t(lang, "btn_app"), web_app=WebAppInfo(url=f"{BASE_URL}/app"))])
        rows.append([InlineKeyboardButton(text=t(lang, "btn_site"), url=f"{BASE_URL}/")])
    rows.append([InlineKeyboardButton(text=t(lang, "btn_lang"), callback_data="langmenu")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def kb_result(lang, rid, d, private=True):
    row = []
    if HTTPS:
        url = f"{BASE_URL}/app?r={rid}"
        row.append(InlineKeyboardButton(text=t(lang, "btn_details"), web_app=WebAppInfo(url=url))
                   if private else InlineKeyboardButton(text=t(lang, "btn_details"), url=url))
    if d.get("vt") and d.get("vt_link"):
        row.append(InlineKeyboardButton(text=t(lang, "btn_vt"), url=d["vt_link"]))
    return InlineKeyboardMarkup(inline_keyboard=[row]) if row else None


# ---------------------------------------------------------------- buyruqlar
@r.message(CommandStart(), PRIVATE)
async def start(m: Message):
    lang = L(m.from_user)
    await m.answer(t(lang, "start", name=escape(m.from_user.first_name or "")), reply_markup=kb_start(lang))


@r.message(Command("help"))
async def help_(m: Message):
    await m.answer(t(L(m.from_user), "help"))


@r.message(Command("lang"))
@r.callback_query(F.data == "langmenu")
async def lang_menu(ev):
    user = ev.from_user
    kb = InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text=v, callback_data=f"lang:{k}")]
                                               for k, v in LANGS.items()])
    msg = ev.message if isinstance(ev, CallbackQuery) else ev
    await msg.answer(t(L(user), "lang_choose"), reply_markup=kb)
    if isinstance(ev, CallbackQuery):
        await ev.answer()


@r.callback_query(F.data.startswith("lang:"))
async def lang_set(c: CallbackQuery):
    lang = c.data.split(":", 1)[1]
    if lang in LANGS:
        db.set_lang(c.from_user.id, lang)
    await c.message.edit_text(t(lang, "lang_set"))
    await c.message.answer(t(lang, "start", name=escape(c.from_user.first_name or "")), reply_markup=kb_start(lang))
    await c.answer()


# ---------------------------------------------------------------- fayllar (shaxsiy chat)
async def _scan_with_progress(status_msg: Message, lang: str, rid: str, name: str, data, consent=False):
    task = asyncio.create_task(scanner.run_file_scan(rid, name, data, consent))
    try:
        return await asyncio.wait_for(asyncio.shield(task), 8)
    except asyncio.TimeoutError:
        try:
            await status_msg.edit_text(t(lang, "uploading"))
        except Exception:
            pass
        return await task


@r.message(PRIVATE, F.document)
async def on_doc(m: Message):
    lang = L(m.from_user)
    doc = m.document
    name = doc.file_name or "file"
    if doc.file_size and doc.file_size > TG_MAX_DOWNLOAD:
        return await m.reply(t(lang, "too_big_tg"))
    st = await m.reply(t(lang, "scanning_file", name=escape(name)))
    try:
        buf = await bot.download(doc)
        data = buf.read()
        rid = scanner.new_file_report(name, data, m.from_user.id)
        d = await _scan_with_progress(st, lang, rid, name, data)
        await _show(st, lang, rid, d)
    except Exception:
        log.exception("doc scan failed")
        await st.edit_text(t(lang, "error"))


async def _show(st: Message, lang: str, rid: str, d: dict):
    if d.get("status") == "need_consent":
        kb = InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text=t(lang, "btn_upload"), callback_data=f"up:{rid}")],
            [InlineKeyboardButton(text=t(lang, "btn_skip"), callback_data=f"skip:{rid}")]])
        return await st.edit_text(bot_text(d, lang) + "\n\n" + t(lang, "consent_ask"), reply_markup=kb)
    await st.edit_text(bot_text(d, lang), reply_markup=kb_result(lang, rid, d), disable_web_page_preview=True)


@r.callback_query(F.data.startswith("up:"))
async def on_upload(c: CallbackQuery):
    lang = L(c.from_user)
    rid = c.data[3:]
    await c.answer()
    await c.message.edit_text(t(lang, "uploading"))
    d = await scanner.run_file_scan(rid, "", None, consent=True)
    await _show(c.message, lang, rid, d)


@r.callback_query(F.data.startswith("skip:"))
async def on_skip(c: CallbackQuery):
    lang = L(c.from_user)
    rid = c.data[5:]
    rep = db.get_report(rid)
    scanner._pending.pop(rid, None)
    if rep:
        d = rep["data"]
        d.update(status="done", verdict=verdict(d.get("local"), None))
        db.update_report(rid, d)
        await c.message.edit_text(bot_text(d, lang), reply_markup=kb_result(lang, rid, d))
    await c.answer()


@r.message(PRIVATE, F.photo)
async def on_photo(m: Message):
    await m.reply(t(L(m.from_user), "photo_hint"))


SHA256_RE = re.compile(r"^\s*([a-fA-F0-9]{64})\s*$")


@r.message(PRIVATE, F.text)
async def on_text(m: Message):
    lang = L(m.from_user)
    hm = SHA256_RE.match(m.text)
    if hm:  # hash bo'yicha qidirish (katta fayllar uchun)
        sha = hm.group(1).lower()
        st = await m.reply("🔍 …")
        try:
            res = await vt.file_report(sha)
        except VTError as e:
            return await st.edit_text("ℹ️ " + t(lang, "vt_" + e.code))
        d = {"status": "done", "name": sha, "hashes": {"sha256": sha}, "vt": res,
             "vt_status": "found" if res else "unknown_to_vt",
             "vt_link": f"https://www.virustotal.com/gui/file/{sha}"}
        d["verdict"] = verdict(None, res)
        rid = db.save_report("file", sha, sha, d)
        db.add_history(m.from_user.id, rid)
        return await _show(st, lang, rid, d)

    urls = scanner.extract_urls(m.text)
    if not urls:
        return await m.answer(t(lang, "send_prompt"), reply_markup=kb_start(lang))
    for u in urls:
        st = await m.reply(t(lang, "scanning_url"))
        try:
            rid = scanner.new_url_report(u, m.from_user.id)
            d = await scanner.run_url_scan(rid)
            await st.edit_text(bot_text(d, lang), reply_markup=kb_result(lang, rid, d), disable_web_page_preview=True)
        except Exception:
            log.exception("url scan failed")
            await st.edit_text(t(lang, "error"))


# ---------------------------------------------------------------- guruh rejimi
GROUP_EXT = DANGEROUS_EXT | ARCHIVE_EXT | MACRO_EXT | {"xapk", "apks"}


@r.message(GROUP, F.document)
async def on_group_doc(m: Message):
    doc = m.document
    name = doc.file_name or "file"
    risky = ext_of(name) in GROUP_EXT or (doc.mime_type or "").endswith("android.package-archive") \
        or "x-msdownload" in (doc.mime_type or "")
    if not risky or (doc.file_size or 0) > TG_MAX_DOWNLOAD:
        return  # oddiy rasmlar va hujjatlar uchun VT limitini sarflamaymiz
    lang = lang_from_code(m.from_user.language_code if m.from_user else None)
    try:
        data = (await bot.download(doc)).read()
        rid = scanner.new_file_report(name, data, m.chat.id)
        d = await scanner.run_file_scan(rid, name, data, consent=False)
    except Exception:
        log.exception("group scan failed")
        return
    level = (d.get("verdict") or {}).get("level")
    if level not in ("danger", "suspicious", "caution"):
        return
    who = escape(m.from_user.full_name) if m.from_user else "?"
    vtitle = t(lang, "v_" + level)
    if level == "danger":
        try:
            me = await bot.get_chat_member(m.chat.id, (await bot.me()).id)
            if me.status == ChatMemberStatus.ADMINISTRATOR and getattr(me, "can_delete_messages", False):
                await m.delete()
                return await bot.send_message(m.chat.id, t(lang, "group_deleted", user=who, name=escape(name), verdict=vtitle),
                                              reply_markup=kb_result(lang, rid, d, private=False))
        except Exception:
            log.info("cannot delete in %s", m.chat.id)
    text = t(lang, "group_warn", user=who, name=escape(name), verdict=vtitle) + "\n" + t(lang, "a_" + level)
    await m.reply(text, reply_markup=kb_result(lang, rid, d, private=False))
