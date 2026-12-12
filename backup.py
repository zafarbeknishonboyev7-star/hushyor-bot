"""Bazani admin'ning Telegram chatiga zaxiralash va qayta ishga tushganda tiklash.

Render'ning bepul serverida disk vaqtinchalik: qayta ishga tushganda baza o'chadi.
Shuning uchun bot bazani adminga fayl qilib yuboradi va xabarni qadab (pin) qo'yadi.
Server qayta yonganda qadalgan fayldan bazani tiklaydi.
"""
import asyncio
import logging
import os
import tempfile
import time

from aiogram.types import FSInputFile

import db
from config import ADMIN_IDS, BACKUP_EVERY

log = logging.getLogger("hushyor.backup")
PREFIX = "hushyor-backup"
_state = {"last_changes": -1, "msg_id": None, "last_time": 0.0}
_lock = asyncio.Lock()


def _admin():
    return min(ADMIN_IDS) if ADMIN_IDS else None


async def restore(bot) -> bool:
    admin = _admin()
    if not admin or not db.is_empty():
        return False
    try:
        chat = await bot.get_chat(admin)
        pm = chat.pinned_message
        if not pm or not pm.document or not (pm.document.file_name or "").startswith(PREFIX):
            log.info("Zaxira topilmadi")
            return False
        path = os.path.join(tempfile.gettempdir(), "restore.db")
        await bot.download(pm.document, destination=path)
        ok = db.restore_from(path)
        if ok:
            _state["msg_id"] = pm.message_id
            _state["last_changes"] = db.changes()
            log.info("Baza zaxiradan tiklandi (%s)", pm.document.file_name)
        return ok
    except Exception:
        log.exception("Tiklashda xato")
        return False


async def backup_now(bot, force: bool = False) -> bool:
    admin = _admin()
    if not admin:
        return False
    async with _lock:
        ch = db.changes()
        if not force and ch == _state["last_changes"]:
            return False
        path = os.path.join(tempfile.gettempdir(), f"{PREFIX}.db")
        db.snapshot(path)
        stamp = time.strftime("%Y-%m-%d_%H-%M", time.gmtime(time.time() + 5 * 3600))
        try:
            msg = await bot.send_document(
                admin, FSInputFile(path, filename=f"{PREFIX}_{stamp}.db"),
                caption="🗄 Hushyor zaxira nusxasi. Bu xabarni o'chirmang va qadalganini (pin) olib tashlamang.",
                disable_notification=True)
            await bot.pin_chat_message(admin, msg.message_id, disable_notification=True)
            old = _state["msg_id"]
            _state.update(msg_id=msg.message_id, last_changes=ch, last_time=time.time())
            if old and old != msg.message_id:
                try:
                    await bot.delete_message(admin, old)
                except Exception:
                    pass
            return True
        except Exception:
            log.exception("Zaxiralashda xato (admin botga /start yozganmi?)")
            return False


async def loop(bot):
    while True:
        await asyncio.sleep(BACKUP_EVERY)
        await backup_now(bot)


def info() -> dict:
    return {"enabled": bool(_admin()), "last_time": _state["last_time"] or None}
