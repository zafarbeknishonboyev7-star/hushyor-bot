"""Faylni mahalliy tahlil qilish (VirusTotal'dan oldin) va yakuniy xulosa."""
import hashlib
import io
import logging
import re
import unicodedata
import zipfile

logging.getLogger("pyaxmlparser").setLevel(logging.CRITICAL)

log = logging.getLogger("hushyor.analyze")

# Ishga tushadigan / o'rnatiladigan fayl turlari
DANGEROUS_EXT = {
    "apk", "xapk", "apks", "apkm", "aab", "exe", "scr", "com", "pif", "msi", "msix", "bat", "cmd",
    "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "jar", "dll", "lnk", "reg", "cpl", "sh", "dmg",
    "pkg", "app", "ipa", "iso", "img",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm"}
ARCHIVE_EXT = {"zip", "rar", "7z", "tar", "gz"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif",
           "webp", "mp4", "mp3", "heic", "csv", "odt", "rtf"}

# APK ruxsatlari: daraja va izoh kaliti (i18n.py dagi "perm_*")
APK_PERMS = {
    "RECEIVE_SMS": "high", "READ_SMS": "high", "SEND_SMS": "high",
    "BIND_ACCESSIBILITY_SERVICE": "high", "BIND_DEVICE_ADMIN": "high",
    "BIND_NOTIFICATION_LISTENER_SERVICE": "high", "SYSTEM_ALERT_WINDOW": "medium",
    "REQUEST_INSTALL_PACKAGES": "medium", "READ_CALL_LOG": "medium", "CALL_PHONE": "medium",
    "PROCESS_OUTGOING_CALLS": "medium", "ANSWER_PHONE_CALLS": "medium", "READ_CONTACTS": "medium",
    "QUERY_ALL_PACKAGES": "medium", "RECORD_AUDIO": "medium", "CAMERA": "low",
    "MANAGE_EXTERNAL_STORAGE": "medium", "READ_PHONE_STATE": "low", "ACCESS_FINE_LOCATION": "low",
    "RECEIVE_BOOT_COMPLETED": "low", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": "low",
}


def sniff(data: bytes) -> str:
    h = data[:8]
    if h.startswith(b"PK\x03\x04"):
        return "zip"
    if h.startswith(b"MZ"):
        return "pe"
    if h.startswith(b"\x7fELF"):
        return "elf"
    if h.startswith(b"%PDF"):
        return "pdf"
    if h.startswith(b"\x89PNG"):
        return "png"
    if h.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if h.startswith(b"GIF8"):
        return "gif"
    if h.startswith(b"Rar!"):
        return "rar"
    if h.startswith(b"7z\xbc\xaf"):
        return "7z"
    if h.startswith(b"dex\n"):
        return "dex"
    if h.startswith(b"\xd0\xcf\x11\xe0"):
        return "ole"  # eski Office (doc/xls) — makros bo'lishi mumkin
    return "other"


def ext_of(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def hashes(data: bytes) -> dict:
    return {"sha256": hashlib.sha256(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "md5": hashlib.md5(data).hexdigest()}


def local_scan(name: str, data: bytes) -> dict:
    """Natija: findings ro'yxati, aniqlangan tur, APK ma'lumotlari."""
    f = []
    name = name or "file"
    ext = ext_of(name)
    kind = sniff(data)
    real = kind
    apk = None
    inner = []

    # 1) Nomdagi hiylalar
    if any(unicodedata.category(c) == "Cf" for c in name):  # masalan U+202E — matnni teskari ko'rsatadi
        f.append(("rtl_trick", "high", {}))
    parts = [p.lower() for p in name.split(".")]
    if len(parts) >= 3 and parts[-2] in DOC_EXT and parts[-1] in DANGEROUS_EXT:
        f.append(("double_ext", "high", {"fake": parts[-2], "real": parts[-1]}))
    if re.search(r"\s{5,}\.", name):
        f.append(("hidden_ext", "high", {}))

    # 2) ZIP ichini ko'rish (APK, JAR, Office, arxiv)
    if kind == "zip":
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
            names = z.namelist()
            low = [n.lower() for n in names]
            if "androidmanifest.xml" in low and any(n.endswith(".dex") for n in low):
                real = "apk"
            elif "meta-inf/manifest.mf" in low and any(n.endswith(".class") for n in low):
                real = "jar"
            elif "[content_types].xml" in low:
                real = "office"
                if any(n.endswith("vbaproject.bin") for n in low):
                    f.append(("macro", "high", {}))
            elif any(n.endswith(".apk") for n in low) and ext in ("xapk", "apks", "apkm"):
                real = "apk_bundle"
            else:
                real = "archive"
                inner = [n for n in names if ext_of(n) in DANGEROUS_EXT][:10]
                if inner:
                    f.append(("archive_danger", "high", {"files": ", ".join(inner)}))
            if any(i.flag_bits & 0x1 for i in z.infolist()):
                f.append(("encrypted_archive", "medium", {}))
        except zipfile.BadZipFile:
            pass

    # 3) Kengaytma va haqiqiy tur mos kelmasligi
    exe_like = {"apk": "apk", "pe": "exe", "elf": "elf", "jar": "jar", "dex": "dex", "apk_bundle": "apk"}
    if real in exe_like and ext in DOC_EXT:
        f.append(("disguised", "high", {"ext": ext, "real": exe_like[real]}))
    elif real in exe_like or ext in DANGEROUS_EXT:
        f.append(("executable", "medium", {"ext": exe_like.get(real, ext)}))
    if ext in MACRO_EXT or (real == "ole" and ext in ("doc", "xls", "ppt")):
        f.append(("macro_possible", "medium", {}))

    # 4) APK chuqur tahlili
    if real == "apk":
        apk = apk_scan(data, f)

    return {"findings": [{"code": c, "level": l, "args": a} for c, l, a in f],
            "real_type": real, "ext": ext, "apk": apk, "size": len(data)}


def apk_scan(data: bytes, f: list):
    try:
        from pyaxmlparser import APK
        a = APK(data, raw=True)
    except Exception as e:  # buzilgan yoki ataylab chalkashtirilgan APK
        log.warning("APK parse failed: %s", e)
        f.append(("apk_broken", "medium", {}))
        return None

    perms = set()
    try:
        plist = a.get_permissions() or []
    except Exception:
        plist = []
    for p in plist:
        perms.add(p.rsplit(".", 1)[-1])
    try:  # xizmatlarga berilgan ruxsatlar (Accessibility, qurilma admini)
        xml = a.get_android_manifest_xml()
        for el in xml.iter():
            for k, v in el.attrib.items():
                if k.endswith("}permission") and isinstance(v, str):
                    perms.add(v.rsplit(".", 1)[-1])
    except Exception:
        pass

    found = [{"name": p, "level": APK_PERMS[p]} for p in perms if p in APK_PERMS]
    order = {"high": 0, "medium": 1, "low": 2}
    found.sort(key=lambda x: order[x["level"]])

    sms = perms & {"RECEIVE_SMS", "READ_SMS"}
    if sms and "INTERNET" in perms:
        f.append(("sms_stealer", "high", {}))
    if "BIND_ACCESSIBILITY_SERVICE" in perms and ("SYSTEM_ALERT_WINDOW" in perms or sms):
        f.append(("banker", "high", {}))
    if "BIND_DEVICE_ADMIN" in perms:
        f.append(("device_admin", "high", {}))
    if "BIND_NOTIFICATION_LISTENER_SERVICE" in perms:
        f.append(("notif_reader", "medium", {}))

    debug_cert = False
    try:
        for c in a.get_certificates():
            if "android debug" in c.issuer.human_friendly.lower():
                debug_cert = True
        if debug_cert:
            f.append(("debug_cert", "medium", {}))
        if not a.is_signed():
            f.append(("unsigned", "medium", {}))
    except Exception:
        pass

    def safe(fn):
        try:
            return fn()
        except Exception:
            return None

    pkg = safe(a.get_package)
    if not pkg and not perms:
        f.append(("apk_broken", "medium", {}))
    return {"package": pkg, "label": safe(a.get_app_name), "version": safe(a.get_androidversion_name),
            "min_sdk": safe(a.get_min_sdk_version), "perms": found, "perm_count": len(perms)}


def verdict(local: dict | None, vt: dict | None, is_url: bool = False) -> dict:
    """Mahalliy tahlil + VirusTotal => yakuniy daraja va ball (0–100)."""
    score = 0
    findings = (local or {}).get("findings", [])
    highs = sum(1 for x in findings if x["level"] == "high")
    meds = sum(1 for x in findings if x["level"] == "medium")
    score += highs * 30 + meds * 10

    m = s = 0
    if vt:
        m, s = vt.get("malicious", 0), vt.get("suspicious", 0)
        score += m * 15 + s * 5

    codes = {x["code"] for x in findings}
    deceptive = codes & {"rtl_trick", "double_ext", "disguised", "hidden_ext"}  # aldash niyati aniq
    strong = codes & {"sms_stealer", "banker", "archive_danger", "device_admin"}
    if m >= 3 or highs >= 2 or deceptive or (strong and m >= 1):
        level = "danger"
    elif m >= 1 or s >= 2 or highs >= 1:
        level = "suspicious"
    elif not is_url and local and local.get("real_type") in ("apk", "apk_bundle", "pe", "jar", "elf", "dex"):
        level = "caution"  # aniq zarar topilmadi, lekin noma'lum manbadan o'rnatiladigan fayl
    elif vt is None:
        level = "unknown"
    else:
        level = "clean"

    score = min(100, score)
    floor = {"danger": 75, "suspicious": 45, "caution": 25, "unknown": 15, "clean": 0}[level]
    return {"level": level, "score": max(score, floor)}
