import httpx
from app.core.config import get_settings

settings = get_settings()
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


async def check_safe_browsing(url: str) -> dict:
    if not settings.GOOGLE_SAFE_BROWSING_API_KEY:
        return {"available": False, "error": "API key not configured"}

    payload = {
        "client": {"clientId": "phishing-detection", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    params = {"key": settings.GOOGLE_SAFE_BROWSING_API_KEY}

    async with httpx.AsyncClient(timeout=15) as client:
        try:
            response = await client.post(SAFE_BROWSING_URL, json=payload, params=params)
            if response.status_code == 200:
                data = response.json()
                matches = data.get("matches", [])
                threats = [m.get("threatType", "UNKNOWN") for m in matches]

                threat_map = {
                    "SOCIAL_ENGINEERING": "Phishing/Social Engineering",
                    "MALWARE": "Malware Distribution",
                    "UNWANTED_SOFTWARE": "Unwanted Software",
                    "POTENTIALLY_HARMFUL_APPLICATION": "Harmful Application",
                }

                return {
                    "available": True,
                    "threats_found": len(matches) > 0,
                    "threat_count": len(matches),
                    "threat_types": threats,
                    "threat_names": [threat_map.get(t, t) for t in threats],
                }
            return {"available": False, "error": f"API returned {response.status_code}"}
        except Exception as e:
            return {"available": False, "error": str(e)}
