"""VirusTotal API v3 mijozi: tezlik cheklovi (4/daqiqa) va kunlik hisob bilan."""
import asyncio
import base64
import time

import httpx

from . import db
from .config import VT_API_KEY, VT_DAILY_LIMIT, VT_MIN_INTERVAL

BASE = "https://www.virustotal.com/api/v3"


class VTError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code  # "no_key" | "quota" | "too_big" | "http"


class VirusTotal:
    def __init__(self):
        self._lock = asyncio.Lock()
        self._last = 0.0
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(60, connect=15))

    async def _req(self, method: str, path: str, **kw):
        if not VT_API_KEY:
            raise VTError("no_key")
        if db.vt_count_today() >= VT_DAILY_LIMIT:
            raise VTError("quota")
        async with self._lock:  # so'rovlar orasida kamida 15 soniya
            wait = self._last + VT_MIN_INTERVAL - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()
            db.vt_count_today(add=1)
            for attempt in range(3):
                try:
                    r = await self._client.request(method, BASE + path,
                                                   headers={"x-apikey": VT_API_KEY}, **kw)
                except httpx.HTTPError:
                    if attempt == 2:
                        raise VTError("http")
                    await asyncio.sleep(3)
                    continue
                if r.status_code == 429:
                    raise VTError("quota")
                if r.status_code == 404:
                    return None
                if r.status_code >= 400:
                    raise VTError("http")
                return r.json()

    # ---------- fayllar ----------
    async def file_report(self, sha256: str):
        j = await self._req("GET", f"/files/{sha256}")
        if not j:
            return None
        a = j["data"]["attributes"]
        if not a.get("last_analysis_results"):
            return None  # hali tahlil qilinmoqda
        return summarize(a.get("last_analysis_stats", {}), a.get("last_analysis_results", {}),
                         extra={"type": a.get("type_description"),
                                "names": (a.get("names") or [])[:5],
                                "threat": (a.get("popular_threat_classification") or {}).get("suggested_threat_label")})

    async def upload_file(self, name: str, content: bytes) -> str:
        j = await self._req("POST", "/files", files={"file": (name or "file", content)})
        return j["data"]["id"]

    async def wait_analysis(self, analysis_id: str, tries: int = 8):
        """Tahlil tugashini kutadi (har urinish ~16 soniya)."""
        for _ in range(tries):
            j = await self._req("GET", f"/analyses/{analysis_id}")
            if j and j["data"]["attributes"].get("status") == "completed":
                a = j["data"]["attributes"]
                return summarize(a.get("stats", {}), a.get("results", {}))
        return None

    # ---------- havolalar ----------
    async def url_report(self, url: str):
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        j = await self._req("GET", f"/urls/{uid}")
        if not j:
            return None
        a = j["data"]["attributes"]
        if not a.get("last_analysis_results"):
            return None
        return summarize(a.get("last_analysis_stats", {}), a.get("last_analysis_results", {}),
                         extra={"title": a.get("title"), "final_url": a.get("last_final_url")})

    async def submit_url(self, url: str) -> str:
        j = await self._req("POST", "/urls", data={"url": url})
        return j["data"]["id"]


def summarize(stats: dict, results: dict, extra: dict | None = None) -> dict:
    detections = [
        {"engine": eng, "category": r.get("category"), "result": r.get("result")}
        for eng, r in results.items() if r.get("category") in ("malicious", "suspicious")
    ]
    detections.sort(key=lambda d: d["category"] != "malicious")
    out = {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "total": sum(v for k, v in stats.items() if k in ("malicious", "suspicious", "harmless", "undetected")),
        "detections": detections[:25],
    }
    if extra:
        out.update({k: v for k, v in extra.items() if v})
    return out


vt = VirusTotal()
