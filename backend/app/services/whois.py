import re
import math
from collections import Counter
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
import ssl
import socket
import whois
from functools import lru_cache
import logging

logger = logging.getLogger(__name__)

SUSPICIOUS_TLDS = {
    "xyz", "tk", "ml", "ga", "cf", "gq", "top", "club", "work", "click",
    "link", "win", "review", "country", "stream", "download", "xin",
    "loan", "racing", "accountant", "science", "party", "date", "faith",
    "example", "invalid", "local", "buzz", "icu", "wang", "vip",
    "pro", "store", "shop", "site", "website", "space", "fun",
    "online", "tech", "support", "cloud", "digital", "pages",
}

IP_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
URL_IN_PARAM = re.compile(r"(https?://)", re.IGNORECASE)

PHISHING_BRANDS = {
    "google", "apple", "microsoft", "amazon", "netflix", "meta",
    "facebook", "instagram", "twitter", "paypal", "bankofamerica",
    "wellsfargo", "chase", "citi", "uber", "airbnb", "dropbox",
    "linkedin", "github", "steam", "discord", "slack", "zoom",
    "adobe", "dhl", "fedex", "usps", "ups", "crypto",
    "coinbase", "binance", "robinhood", "venmo", "zelle",
    "samsung", "sony", "nvidia", "intel", "amd",
    "visa", "mastercard", "amex", "discover", "schwab",
    "fidelity", "vanguard", "tdameritrade", "etrade",
    "irs", "ssa", "gov", "treasury",
}

BASIC_HOMOGRAPH_CHARS = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "@": "a", "$": "s", "!": "i",
}

EXTENDED_HOMOGRAPH_CHARS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "у": "y", "х": "x", "ᴀ": "a", "ʙ": "b", "ᴄ": "c",
    "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p",
    "０": "0", "１": "1", "２": "2", "３": "3", "４": "4",
    "５": "5", "６": "6", "７": "7", "８": "8", "９": "9",
}

BRAND_RISK_WEIGHTS = {
    "paypal": 25, "microsoft": 25, "apple": 25, "amazon": 25,
    "google": 25, "facebook": 25, "netflix": 25, "meta": 25,
    "instagram": 20, "twitter": 20, "linkedin": 20, "dropbox": 20,
    "chase": 20, "wellsfargo": 20, "bankofamerica": 20, "citi": 20,
    "uber": 15, "airbnb": 15, "github": 15, "steam": 15,
    "discord": 15, "slack": 15, "zoom": 15, "adobe": 15,
    "dhl": 10, "fedex": 10, "usps": 10, "ups": 10,
    "coinbase": 20, "binance": 20, "robinhood": 15, "venmo": 15, "zelle": 15,
    "visa": 20, "mastercard": 20, "amex": 20, "discover": 15,
    "samsung": 15, "sony": 15, "nvidia": 15, "intel": 15,
    "irs": 25, "ssa": 25, "treasury": 25,
}

PHISHING_PATH_KEYWORDS = {
    "verify": 15, "login": 15, "signin": 15, "secure": 12,
    "account": 12, "update": 12, "confirm": 12, "auth": 10,
    "banking": 15, "password": 15, "credential": 15, "unlock": 12,
    "recover": 12, "validate": 12, "billing": 12, "payment": 10,
    "checkout": 10, "wallet": 12, "transfer": 12, "limited": 12,
    "activate": 12, "authorize": 12, "restore": 12, "access": 10,
    "security": 10, "alert": 10, "warning": 10, "suspended": 12,
    "locked": 12, "blocked": 12, "review": 10, "identity": 12,
    "kyc": 12, "otp": 12, "2fa": 12, "mfa": 12,
}


def get_brand_risk_weight(brand: str) -> int:
    return BRAND_RISK_WEIGHTS.get(brand.lower(), 10)


def check_brand_impersonation(hostname: str) -> dict:
    try:
        from Levenshtein import distance as levenshtein_distance
    except ImportError:
        hostname_lower = hostname.lower()
        parts = hostname_lower.split(".")
        sld = parts[0] if parts else hostname_lower
        is_impersonation = any(
            brand in hostname_lower and brand not in sld
            for brand in PHISHING_BRANDS
        )
        return {"is_impersonation": is_impersonation, "matches": []}

    hostname_lower = hostname.lower()
    parts = hostname_lower.split(".")
    sld = parts[0] if parts else hostname_lower
    matches = []

    for brand in PHISHING_BRANDS:
        if sld == brand:
            continue

        distance = levenshtein_distance(sld, brand)
        max_dist = 2 if len(brand) < 6 else 3

        if 0 < distance <= max_dist:
            similarity = 1 - (distance / max(len(sld), len(brand)))
            matches.append({
                "brand": brand,
                "distance": distance,
                "similarity": round(similarity, 3),
                "domain": sld,
                "type": "typosquatting",
            })

    normalized = sld
    for char, replacement in BASIC_HOMOGRAPH_CHARS.items():
        normalized = normalized.replace(char, replacement)

    for brand in PHISHING_BRANDS:
        if sld != brand and normalized == brand:
            matches.append({
                "brand": brand,
                "distance": 0,
                "similarity": 1.0,
                "domain": sld,
                "type": "homograph_attack",
            })

    extended_normalized = hostname_lower
    for char, replacement in EXTENDED_HOMOGRAPH_CHARS.items():
        extended_normalized = extended_normalized.replace(char, replacement)

    for brand in PHISHING_BRANDS:
        if hostname_lower != brand and extended_normalized.endswith(f".{brand}") or extended_normalized == brand:
            if not any(m["brand"] == brand for m in matches):
                matches.append({
                    "brand": brand,
                    "type": "extended_homograph",
                    "original": hostname,
                    "normalized": extended_normalized,
                })

    has_cyrillic = bool(re.search(r"[\u0400-\u04FF]", hostname))
    has_latin = bool(re.search(r"[a-zA-Z]", hostname))
    mixed_script = has_cyrillic and has_latin
    if mixed_script and not matches:
        matches.append({
            "brand": "unknown",
            "type": "mixed_script",
            "original": hostname,
        })

    for brand in PHISHING_BRANDS:
        if brand in sld and sld != brand:
            if not any(m["brand"] == brand and m["type"] == "embedded_brand" for m in matches):
                matches.append({
                    "brand": brand,
                    "type": "embedded_brand",
                    "domain": sld,
                })

    for brand in PHISHING_BRANDS:
        for part in parts[:-1]:
            if part == sld:
                continue
            if brand in part.lower():
                if not any(m["brand"] == brand and m.get("subdomain") == part for m in matches):
                    matches.append({
                        "brand": brand,
                        "type": "subdomain_hiding",
                        "subdomain": part,
                    })

    return {
        "is_impersonation": len(matches) > 0,
        "matches": matches,
    }


def detect_mixed_case(hostname: str) -> dict:
    if not hostname:
        return {"mixed_case": False, "score": 0}

    parts = hostname.split(".")
    domain_part = parts[0] if parts else hostname

    uppercase_count = sum(1 for c in domain_part if c.isupper())
    total_alpha = sum(1 for c in domain_part if c.isalpha())

    if total_alpha == 0:
        return {"mixed_case": False, "score": 0}

    mixed_ratio = uppercase_count / total_alpha
    is_mixed = 0.1 < mixed_ratio < 0.9 and uppercase_count >= 2

    alternating = False
    for i in range(2, len(domain_part)):
        if (domain_part[i].isupper() != domain_part[i-1].isupper() and
            domain_part[i].isalpha() and domain_part[i-1].isalpha()):
            alternating = True
            break

    score = 0
    if is_mixed:
        score = 15
    if alternating:
        score = 20

    return {
        "mixed_case": is_mixed,
        "alternating_case": alternating,
        "uppercase_count": uppercase_count,
        "mixed_ratio": round(mixed_ratio, 3),
        "score": score,
    }


def calculate_url_entropy(url: str) -> dict:
    if not url:
        return {"entropy": 0, "score": 0}

    counter = Counter(url)
    length = len(url)

    entropy = -sum(
        (count/length) * math.log2(count/length)
        for count in counter.values()
    )

    score = 0
    if entropy > 5.5:
        score = 20
    elif entropy > 5.0:
        score = 15
    elif entropy > 4.5:
        score = 10
    elif entropy > 4.0:
        score = 5

    return {
        "entropy": round(entropy, 3),
        "score": score,
        "classification": "high" if entropy > 5.0 else ("medium" if entropy > 4.0 else "low"),
    }


def analyze_path_keywords(path: str) -> dict:
    path_lower = path.lower()
    segments = [s for s in path.split("/") if s]

    matches = []
    total_score = 0
    for segment in segments:
        for keyword, weight in PHISHING_PATH_KEYWORDS.items():
            if keyword in segment:
                matches.append({"keyword": keyword, "segment": segment, "weight": weight})
                total_score += weight

    density_bonus = min(len(matches) * 3, 15) if len(matches) > 1 else 0

    return {
        "path_keyword_matches": matches,
        "path_keyword_score": min(total_score + density_bonus, 40),
        "has_multiple_path_keywords": len(matches) > 1,
    }


def extract_url_features(url: str) -> dict:
    features = {}

    features["length"] = len(url)
    features["suspicious_length"] = len(url) > 75

    try:
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse("")

    features["has_https"] = parsed.scheme == "https"
    features["scheme"] = parsed.scheme
    features["hostname"] = parsed.hostname or ""

    hostname = parsed.hostname or url
    num_dots = hostname.count(".")
    features["num_dots"] = num_dots
    features["suspicious_dots"] = num_dots > 3

    num_hyphens = hostname.count("-")
    features["num_hyphens"] = num_hyphens
    features["suspicious_hyphens"] = num_hyphens > 2

    special_chars = len(re.findall(r"[@_=~#%&]", url))
    features["special_chars"] = special_chars
    features["has_special_chars"] = special_chars > 0
    features["has_at_symbol"] = "@" in url

    features["is_ip_address"] = bool(IP_PATTERN.match(hostname))

    tld = hostname.split(".")[-1].lower() if "." in hostname else ""
    features["tld"] = tld
    features["suspicious_tld"] = tld in SUSPICIOUS_TLDS

    features["num_subdomains"] = max(0, hostname.count(".") - 1)

    phishing_keywords = [
        "login", "signin", "verify", "secure", "account", "update", "confirm",
        "banking", "password", "credential", "paypal", "billing", "auth",
        "webscr", "checkout", "recover", "unlock", "limited", "alert",
        "activate", "authorize", "restore", "suspended", "locked", "blocked",
        "security", "warning", "identity", "kyc", "otp", "2fa", "mfa",
        "access", "signin", "sign-in", "log-in", "my-account",
    ]
    url_lower = url.lower()
    found_keywords = [kw for kw in phishing_keywords if kw in url_lower]
    features["phishing_keywords"] = found_keywords
    features["has_phishing_keywords"] = len(found_keywords) > 0

    features["has_redirect_param"] = bool(URL_IN_PARAM.search(parsed.query))
    features["query_length"] = len(parsed.query)
    features["suspicious_query"] = len(parsed.query) > 100
    features["path_length"] = len(parsed.path)
    features["has_executable"] = bool(
        re.search(r"\.(exe|scr|bat|cmd|js|vbs|ps1)$", url_lower)
    )

    brand_result = check_brand_impersonation(hostname)
    features["brand_impersonation"] = brand_result["is_impersonation"]
    features["brand_matches"] = brand_result["matches"]

    mixed_case_result = detect_mixed_case(hostname)
    features["mixed_case"] = mixed_case_result["mixed_case"]
    features["alternating_case"] = mixed_case_result.get("alternating_case", False)
    features["mixed_case_score"] = mixed_case_result["score"]

    entropy_result = calculate_url_entropy(url)
    features["entropy"] = entropy_result["entropy"]
    features["entropy_score"] = entropy_result["score"]
    features["entropy_classification"] = entropy_result["classification"]

    path_result = analyze_path_keywords(parsed.path)
    features["path_keyword_matches"] = path_result["path_keyword_matches"]
    features["path_keyword_score"] = path_result["path_keyword_score"]
    features["has_multiple_path_keywords"] = path_result["has_multiple_path_keywords"]

    features["has_punycode"] = "xn--" in url.lower()
    features["has_non_ascii"] = any(ord(c) > 127 for c in url)

    hex_encoded = re.findall(r"%[0-9a-fA-F]{2}", url)
    features["hex_encoded_chars"] = len(hex_encoded)
    features["has_hex_encoding"] = len(hex_encoded) > 0
    features["excessive_hex_encoding"] = len(hex_encoded) > 3

    features["has_data_uri"] = url.lower().startswith("data:")
    features["url_encoded_count"] = url.count("%")
    features["has_port"] = parsed.port is not None and parsed.port not in (80, 443)
    features["port"] = parsed.port

    features["has_fragment"] = bool(parsed.fragment)
    features["fragment_length"] = len(parsed.fragment)
    features["suspicious_fragment"] = any(
        kw in parsed.fragment.lower()
        for kw in ["login", "verify", "update", "secure", "account"]
    ) if parsed.fragment else False

    features["has_double_encoding"] = "%25" in url
    features["has_null_bytes"] = "\x00" in url or "%00" in url.lower()

    path_segments = [s for s in parsed.path.split("/") if s]
    features["path_depth"] = len(path_segments)
    features["excessive_path_depth"] = len(path_segments) > 5

    features["has_decimal_ip"] = bool(re.match(
        r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url
    ))

    features["has_dangerous_scheme"] = parsed.scheme.lower() in ("javascript", "data", "vbscript", "file")

    return features


def check_ssl_certificate(hostname: str) -> dict:
    if not hostname:
        return {"available": False, "error": "No hostname"}

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))

                cn = subject.get("commonName", "")

                san_list = []
                for ext in cert.get("subjectAltName", []):
                    if ext[0] == "DNS":
                        san_list.append(ext[1])

                domain_match = (
                    cn == hostname or
                    hostname in san_list or
                    any(hostname.endswith(f".{san}") for san in san_list) or
                    any(san.endswith(f".{hostname}") for san in san_list)
                )

                wildcard_match = any(
                    hostname.endswith(san.replace("*.", ""))
                    for san in san_list if san.startswith("*.")
                )

                not_after = cert.get("notAfter")
                expiring_soon = False
                if not_after:
                    try:
                        expire_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        expiring_soon = (expire_date - datetime.now(timezone.utc)).days < 30
                    except ValueError:
                        pass

                cert_mismatch = not (domain_match or wildcard_match)

                return {
                    "available": True,
                    "valid": True,
                    "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                    "subject": cn,
                    "san_list": san_list,
                    "expiring_soon": expiring_soon,
                    "not_after": not_after,
                    "domain_match": domain_match or wildcard_match,
                    "cert_mismatch": cert_mismatch,
                    "cert_mismatch_score": 20 if cert_mismatch else 0,
                }
    except ssl.SSLError:
        return {
            "available": True,
            "valid": False,
            "error": "SSL certificate invalid or self-signed",
        }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return {
            "available": True,
            "valid": False,
            "error": "Connection failed or no SSL support",
        }
    except Exception as e:
        return {"available": False, "error": str(e)}


check_domain_age_cache = {}


def check_domain_age(hostname: str) -> dict:
    if not hostname or IP_PATTERN.match(hostname):
        return {"available": False, "error": "Not a domain name"}

    if hostname in check_domain_age_cache:
        return check_domain_age_cache[hostname]

    try:
        domain_info = whois.whois(hostname)
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date is None:
            result = {"available": True, "age_days": None, "is_new": True, "registrar": domain_info.registrar or "Unknown"}
        else:
            age = (datetime.now(timezone.utc) - creation_date).days
            result = {
                "available": True,
                "age_days": age,
                "is_new": age < 30,
                "creation_date": creation_date.isoformat(),
                "registrar": domain_info.registrar or "Unknown",
                "country": domain_info.country or "Unknown",
            }

        check_domain_age_cache[hostname] = result
        return result
    except Exception as e:
        return {"available": False, "error": str(e)}
