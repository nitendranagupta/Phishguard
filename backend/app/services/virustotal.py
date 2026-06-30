import hashlib
import urllib.parse
import httpx
import base64
from app.core.config import get_settings

settings = get_settings()


async def check_virustotal(url: str) -> dict:
    if not settings.VIRUSTOTAL_API_KEY:
        return {"available": False, "error": "VirusTotal API key not configured"}

    vt_url = f"https://www.virustotal.com/api/v3/urls/{base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')}"

    headers = {
        "x-apikey": settings.VIRUSTOTAL_API_KEY,
        "accept": "application/json",
    }

    async with httpx.AsyncClient(timeout=30) as client:
        try:
            response = await client.get(vt_url, headers=headers)
            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "available": True,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "total": sum(stats.values()),
                    "flagged": stats.get("malicious", 0) > 0,
                }
            return {"available": False, "error": f"API returned {response.status_code}"}
        except Exception as e:
            return {"available": False, "error": str(e)}
