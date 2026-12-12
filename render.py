"""Natijani foydalanuvchi tiliga o'girish (bot xabari va Mini App uchun)."""
from html import escape

from .i18n import t

LEVEL_ICON = {"high": "🔴", "medium": "🟠", "low": "🟡"}


def localize(d: dict, lang: str) -> dict:
    """Mini App uchun: belgilar va ruxsatlar matnini qo'shadi."""
    out = dict(d)
    v = (d.get("verdict") or {}).get("level", "unknown")
    out["verdict_title"] = t(lang, "v_" + v)
    out["verdict_advice"] = t(lang, "a_" + v)
    loc = dict(d.get("local") or {})
    loc["findings"] = [dict(f, text=t(lang, "f_" + f["code"], **f.get("args", {}))) for f in loc.get("findings", [])]
    if loc.get("apk"):
        apk = dict(loc["apk"])
        apk["perms"] = [dict(p, text=t(lang, "perm_" + p["name"])) for p in apk.get("perms", [])]
        loc["apk"] = apk
    out["local"] = loc
    st = d.get("vt_status")
    out["vt_note"] = t(lang, "vt_" + st) if st and st not in ("found", "uploaded") else None
    return out


def bot_text(d: dict, lang: str) -> str:
    v = (d.get("verdict") or {}).get("level", "unknown")
    lines = [f"<b>{t(lang, 'v_' + v)}</b>"]
    title = d.get("name") if "hashes" in d else d.get("url")
    if title:
        lines.append(f"<code>{escape(title[:120])}</code>")
    lines.append("")
    lines.append(t(lang, "a_" + v))

    vt = d.get("vt")
    if vt and vt.get("total"):
        lines.append("")
        lines.append(t(lang, "vt_line", m=vt["malicious"], s=vt["suspicious"], total=vt["total"]))
        if vt.get("threat"):
            lines.append(t(lang, "vt_threat", t=escape(vt["threat"])))
    elif d.get("vt_status") not in (None, "found", "uploaded"):
        lines.append("")
        lines.append("ℹ️ " + t(lang, "vt_" + d["vt_status"]))

    loc = d.get("local") or {}
    apk = loc.get("apk")
    if apk:
        lines.append("")
        lines.append(t(lang, "apk_info", label=escape(str(apk.get("label") or "?")),
                       package=escape(str(apk.get("package") or "?"))))
        bad = [p for p in apk.get("perms", []) if p["level"] in ("high", "medium")]
        if bad:
            lines.append(t(lang, "apk_perms"))
            for p in bad[:8]:
                lines.append(f"{LEVEL_ICON[p['level']]} {t(lang, 'perm_' + p['name'])}")

    fs = [f for f in loc.get("findings", []) if f["level"] in ("high", "medium")]
    if fs:
        lines.append("")
        lines.append(f"<b>{t(lang, 'findings')}</b>")
        for f in fs[:6]:
            lines.append(f"{LEVEL_ICON[f['level']]} {escape(t(lang, 'f_' + f['code'], **f.get('args', {})))}")
    return "\n".join(lines)
