import httpx
import json
import asyncio
import logging
from app.core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent"

MAX_RETRIES = 3
RETRY_DELAY_BASE = 2

RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "classification": {"type": "STRING"},
        "confidence": {"type": "STRING"},
        "explanation": {"type": "STRING"},
    },
    "required": ["classification", "confidence", "explanation"],
}

URL_ANALYSIS_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "classification": {"type": "STRING"},
        "confidence": {"type": "STRING"},
        "explanation": {"type": "STRING"},
        "techniques": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
    },
    "required": ["classification", "confidence", "explanation", "techniques"],
}


async def _make_gemini_request(client: httpx.AsyncClient, payload: dict) -> dict:
    for attempt in range(MAX_RETRIES):
        try:
            response = await client.post(
                f"{GEMINI_URL}?key={settings.GEMINI_API_KEY}",
                json=payload,
            )
            if response.status_code == 200:
                data = response.json()
                text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "{}")
                )
                text = text.strip()
                if text.startswith("```"):
                    text = text.strip("`").strip()
                    if text.lower().startswith("json"):
                        text = text[4:].strip()
                return json.loads(text)

            if response.status_code == 429:
                try:
                    error_body = response.json()
                    error_msg = error_body.get("error", {}).get("message", "")
                    retry_info = error_body.get("error", {}).get("details", [])
                    retry_delay = None
                    for detail in retry_info:
                        if detail.get("@type", "").endswith("RetryInfo"):
                            retry_delay = detail.get("retryDelay", "")
                    if retry_delay:
                        logger.warning(f"Gemini rate limited (429): {retry_delay} - {error_msg[:200]}")
                    else:
                        logger.warning(f"Gemini rate limited (429): {error_msg[:200]}")
                except Exception:
                    logger.warning(f"Gemini rate limited (429), attempt {attempt + 1}/{MAX_RETRIES}")
                if attempt < MAX_RETRIES - 1:
                    delay = RETRY_DELAY_BASE ** (attempt + 1)
                    await asyncio.sleep(delay)
                    continue
                return None

            logger.warning(f"Gemini API returned status {response.status_code}: {response.text[:200]}")
            return None

        except json.JSONDecodeError:
            logger.warning("Failed to parse Gemini response as JSON")
            return None
        except Exception as e:
            logger.warning(f"Gemini request failed: {e}")
            if attempt < MAX_RETRIES - 1:
                delay = RETRY_DELAY_BASE ** (attempt + 1)
                await asyncio.sleep(delay)
                continue
            return None

    logger.warning("Gemini API rate limited after all retries")
    return None


async def analyze_email_with_ai(email_content: str) -> dict:
    if not settings.GEMINI_API_KEY:
        return {
            "available": False,
            "classification": "UNKNOWN",
            "confidence": "N/A",
            "explanation": "Gemini API key not configured. Using rule-based analysis only.",
        }

    prompt = f"""Analyze the following email content for phishing indicators.

Email Content:
---
{email_content}
---

Classify this email into exactly one category:
- SAFE: Legitimate email
- SUSPICIOUS: Has some red flags but not definitively phishing
- PHISHING: Clearly a phishing/scam attempt

Provide a confidence percentage and brief explanation for your classification."""

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 2048,
            "responseMimeType": "application/json",
            "responseSchema": RESPONSE_SCHEMA,
        },
    }

    async with httpx.AsyncClient(timeout=30) as client:
        result = await _make_gemini_request(client, payload)
        if result:
            return {"available": True, **result}

    return {
        "available": False,
        "classification": "UNKNOWN",
        "confidence": "N/A",
        "explanation": "AI quota exhausted (20 req/day free tier). Resets midnight PT. Rule-based analysis was used.",
    }


async def analyze_url_with_ai(url: str) -> dict:
    if not settings.GEMINI_API_KEY:
        return {
            "available": False,
            "classification": "UNKNOWN",
            "confidence": "N/A",
            "explanation": "Gemini API key not configured.",
            "techniques": [],
        }

    prompt = f"""Analyze the following URL for phishing indicators.

URL: {url}

Examine these phishing techniques:
1. Domain impersonation (typosquatting, homograph attacks, brand spoofing)
2. Suspicious URL structure (excessive subdomains, IP addresses, encoded characters)
3. Use of URL shorteners to hide the real destination
4. Suspicious TLDs (.xyz, .tk, .top, etc.)
5. Data URIs, javascript: or other dangerous schemes
6. Excessive use of @ symbols, redirects, or encoded characters
7. Lookalike domains (character substitutions like g00gle, paypa1)
8. Punycode/IDN homograph attacks

Classify into exactly one category:
- SAFE: Legitimate URL
- SUSPICIOUS: Has some red flags but not definitively phishing
- PHISHING: Clearly a phishing/malicious URL

List the specific phishing techniques observed and provide a confidence percentage."""

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 2048,
            "responseMimeType": "application/json",
            "responseSchema": URL_ANALYSIS_SCHEMA,
        },
    }

    async with httpx.AsyncClient(timeout=30) as client:
        result = await _make_gemini_request(client, payload)
        if result:
            return {"available": True, **result}

    return {
        "available": False,
        "classification": "UNKNOWN",
        "confidence": "N/A",
        "explanation": "AI quota exhausted (20 req/day free tier). Resets midnight PT. Rule-based analysis was used.",
        "techniques": [],
    }
