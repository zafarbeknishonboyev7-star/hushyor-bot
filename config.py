import hashlib
import os

BOT_TOKEN = os.getenv("BOT_TOKEN", "")
VT_API_KEY = os.getenv("VT_API_KEY", "")
# Render bu o'zgaruvchini o'zi beradi. Boshqa hostingda qo'lda yozing: https://sizning-domen.uz
BASE_URL = (os.getenv("BASE_URL") or os.getenv("RENDER_EXTERNAL_URL") or "").rstrip("/")
# Webhook manzili va Telegram imzosi uchun maxfiy so'z (faqat harf va raqam)
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET") or hashlib.sha256(("wh" + BOT_TOKEN).encode()).hexdigest()[:40]
DB_PATH = os.getenv("DB_PATH", "hushyor.db")

# VirusTotal bepul kaliti: daqiqasiga 4 ta, kuniga 500 ta so'rov
VT_MIN_INTERVAL = float(os.getenv("VT_MIN_INTERVAL", "15.5"))
VT_DAILY_LIMIT = int(os.getenv("VT_DAILY_LIMIT", "500"))

TG_MAX_DOWNLOAD = 20 * 1024 * 1024   # Telegram Bot API cheklovi
VT_MAX_UPLOAD = 32 * 1024 * 1024     # VirusTotal oddiy yuklash cheklovi

# Admin(lar)ning Telegram ID raqami, vergul bilan: 123456789,987654321
# O'z ID'ingizni bilish uchun botga /myid yozing.
ADMIN_IDS = {int(x) for x in os.getenv("ADMIN_IDS", "").replace(" ", "").split(",") if x.lstrip("-").isdigit()}
BACKUP_EVERY = int(os.getenv("BACKUP_EVERY", "600"))  # zaxira nusxa har 10 daqiqada (o'zgarish bo'lsa)
