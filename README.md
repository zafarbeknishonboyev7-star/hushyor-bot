# Hushyor — zararli APK va fayllardan himoya qiluvchi Telegram bot + Mini App

## Nima qiladi

- **Fayl tekshiruvi.** APK, EXE, ZIP, PDF, DOCX va boshqa fayllar 70+ antivirus (VirusTotal) orqali tekshiriladi. Avval faylning SHA-256 hash'i bo'yicha qidiriladi: fayl bazada bo'lsa, javob 1–2 soniyada keladi va faylning o'zi hech qayerga yuklanmaydi.
- **APK ichki tahlili.** Bot APK'ning xavfli ruxsatlarini topadi: SMS o'qish, Accessibility, qurilma admini, overlay va boshqalar. Ruxsatlar birikmasiga qarab bank troyaniga xos belgilarni aniqlaydi. Imzo (debug yoki imzosiz) ham tekshiriladi.
- **Niqoblangan fayllar.** Quyidagi hiylalar aniqlanadi:
  - `rasm.jpg.apk` kabi ikki kengaytma;
  - yashirin RTL belgi;
  - kengaytmasi `.jpg`, lekin aslida EXE bo'lgan fayl;
  - ichida dastur bor arxiv;
  - parolli arxiv;
  - makrosli Office hujjat.
- **Havolalar.** VirusTotal tekshiruvi bilan birga quyidagilar aniqlanadi: qisqartirilgan havola, punycode, IP manzil, shubhali domen zonalari (.top, .xyz…), bank nomiga o'xshatilgan domenlar.
- **Shaxsiy hujjatlar himoyasi.** PDF, rasm yoki DOCX VirusTotal bazasida bo'lmasa, bot uni foydalanuvchining roziligisiz yuklamaydi. Sababi: VirusTotal'ga yuklangan fayl uning hamjamiyatiga ko'rinadi.
- **Guruh rejimi.** Guruhga tashlangan APK, EXE va arxivlarni bot avtomatik tekshiradi. Xavfli bo'lsa, ogohlantiradi. Bot admin bo'lsa, xavfli faylni o'chirib ham tashlaydi.
- **4 til.** O'zbek (lotin), Ўзбек (кирилл), Русский, English.
- **Mini App.** Fayl yuklash, havola tekshirish, batafsil natija, tarix, "APK orqali qanday aldashadi" qo'llanmasi va "O'rnatib qo'ygan bo'lsangiz" yo'riqnomasi. Saytga o'tish tugmasi ham bor.
- **Sayt.** `/` manzilida ochiladi. Unda xabar tekshiruvchi, firibgarlik sxemalari, test va botga havola bor.

## Ranglarni o'zgartirish (60 / 30 / 10)

Rang faqat 3 ta o'zgaruvchidan olinadi:

- **Mini App:** `webapp/index.html` faylining boshida;
- **Sayt:** `site/index.html` faylining boshida.

```css
--c60:#F3F5F4;   /* 60% asosiy rang: fon, kartalar */
--c30:#14233A;   /* 30% ikkinchi rang: sarlavha, navigatsiya, natija bloki */
--c10:#FF5B3A;   /* 10% urg'u: tugmalar, faol holat */
```

Natija ranglari (qizil = xavfli, yashil = xavfsiz) ataylab alohida qoldirilgan: ular ma'no bildiradi.

## 1-qadam: kalitlarni olish

1. **Bot tokeni.** Telegram'da @BotFather → `/newbot` → nom va username bering → tokenni nusxalang.
2. **Guruh rejimi uchun.** @BotFather → `/mybots` → botingiz → Bot Settings → Group Privacy → **Turn off**. Busiz bot guruhdagi fayllarni ko'rmaydi.
3. **VirusTotal kaliti.**
   - virustotal.com saytida bepul ro'yxatdan o'ting.
   - Profil (o'ng yuqori burchak) → **API key** → kalitni nusxalang.
   - Bepul kalit cheklovlari: daqiqasiga 4 ta, kuniga 500 ta so'rov. Uni tijorat maqsadida ishlatish mumkin emas. Loyiha pullik bo'lsa, VirusTotal Premium kerak.

## 2-qadam: GitHub'ga joylash

1. github.com saytida yangi **private** repository oching.
2. Shu papkadagi barcha fayllarni yuklang: "Add file → Upload files".

## 3-qadam: Render'da bepul ishga tushirish

1. render.com saytiga GitHub orqali kiring.
2. **New → Blueprint** → repository'ni tanlang. `render.yaml` o'zi topiladi.
3. So'ralganda quyidagilarni yozing:
   - `BOT_TOKEN` — BotFather bergan token;
   - `VT_API_KEY` — VirusTotal kaliti.
4. **Apply** tugmasini bosing. Build 2–4 daqiqa davom etadi.

Shundan keyin server o'zi:

- webhook'ni ulaydi;
- botga "Hushyor" menyu tugmasini (Mini App) qo'yadi;
- buyruqlarni sozlaydi.

Botga `/start` yozib sinab ko'ring.

**Render'ning bepul tarifi haqida bilish kerak:**

- **15 daqiqa so'rov bo'lmasa, server "uxlaydi".** Keyingi xabarga javob taxminan 1 daqiqada keladi. Doim tez ishlashi uchun cron-job.org saytida har 10 daqiqada `https://SIZNING-MANZIL.onrender.com/health` manzilini chaqiradigan bepul vazifa qo'ying. Bepul limit (oyiga 750 soat) bitta servis uchun yetadi. Yana bir yo'l — Render'ning pullik Starter tarifi (oyiga 7$), unda server uxlamaydi.
- **Qayta ishga tushganda SQLite bazasi (tarix, kesh) tozalanadi.** Botning ishlashiga bu xalaqit bermaydi. Tarix doimiy saqlanishi kerak bo'lsa, keyin PostgreSQL'ga o'tkazish mumkin.

## Kompyuterda sinash

```bash
pip install -r requirements.txt
export BOT_TOKEN=...  VT_API_KEY=...
uvicorn app.main:app --port 8000
```

`BASE_URL` https bo'lmasa, bot polling rejimida ishlaydi. Bu rejimda Mini App tugmasi chiqmaydi, chunki Telegram faqat https manzilni qabul qiladi.

## Fayllar

| Fayl | Vazifasi |
|---|---|
| `app/main.py` | Server: webhook, Mini App API, sahifalar |
| `app/bot.py` | Bot buyruqlari, fayl va havola tekshiruvi, guruh rejimi |
| `app/analyze.py` | Mahalliy tahlil: APK ruxsatlari, niqoblangan fayllar, yakuniy xulosa |
| `app/scanner.py` | Kesh → mahalliy tahlil → VirusTotal ketma-ketligi, havola tahlili |
| `app/vt.py` | VirusTotal API v3, daqiqasiga 4 ta so'rov cheklovi bilan |
| `app/i18n.py` | Barcha matnlar, 4 tilda |
| `webapp/index.html` | Mini App |
| `site/index.html` | Sayt |

## Cheklovlar

- **100% kafolat bermaydi.** Bunday kafolatni hech qaysi antivirus bera olmaydi. Mutlaqo yangi troyanni antiviruslar birinchi kunlari tanimasligi mumkin. Shuning uchun Telegram orqali kelgan har qanday APK'ga kamida "Ehtiyot bo'ling" bahosi beriladi.
- **Telegram botlar 20 MB dan katta faylni yuklab ololmaydi.** Bunday fayl uchun foydalanuvchi uning SHA-256 hash'ini botga yuborishi mumkin.
- **Mini App orqali 32 MB gacha fayl yuklash mumkin.**
