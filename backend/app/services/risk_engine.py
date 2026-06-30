import re
import asyncio
from app.services.virustotal import check_virustotal
from app.services.safe_browsing import check_safe_browsing
from app.services.whois import (
    extract_url_features, check_domain_age, check_ssl_certificate,
    get_brand_risk_weight, analyze_path_keywords,
)
from app.services.url_shortener import resolve_short_url, analyze_redirect_chain
from app.services.gemini import analyze_url_with_ai

VIRUSTOTAL_WEIGHT = 40
SAFE_BROWSING_WEIGHT = 30
DOMAIN_AGE_WEIGHT = 15
SUSPICIOUS_TLD_WEIGHT = 10
NO_HTTPS_WEIGHT = 10
SUSPICIOUS_LENGTH_WEIGHT = 5
SPECIAL_CHARS_WEIGHT = 5
PHISHING_KEYWORDS_WEIGHT = 15
IP_ADDRESS_WEIGHT = 10
SUSPICIOUS_DOTS_WEIGHT = 5
SSL_ISSUES_WEIGHT = 15
BRAND_IMPERSONATION_WEIGHT = 20
EMBEDDED_BRAND_WEIGHT = 20

AI_URL_WEIGHT = 25
URL_SHORTENER_WEIGHT = 15
DOMAIN_CHANGE_WEIGHT = 5
REDIRECT_CHAIN_WEIGHT = 10
PUNYCODE_WEIGHT = 20
HEX_ENCODING_WEIGHT = 10
DATA_URI_WEIGHT = 25
PORT_WEIGHT = 10
FRAGMENT_WEIGHT = 10
DOUBLE_ENCODING_WEIGHT = 15
NULL_BYTES_WEIGHT = 20
DANGEROUS_SCHEME_WEIGHT = 30
MIXED_CASE_WEIGHT = 15
ALTERNATING_CASE_WEIGHT = 20
ENTROPY_WEIGHT = 10
PATH_KEYWORD_WEIGHT = 15
CERT_MISMATCH_WEIGHT = 20
DOMAIN_AGE_BRAND_WEIGHT = 25

RISK_LEVELS = [
    (0, 20, "SAFE"),
    (21, 50, "SUSPICIOUS"),
    (51, 100, "PHISHING"),
]


def determine_risk_level(score: int) -> str:
    for low, high, level in RISK_LEVELS:
        if low <= score <= high:
            return level
    return "PHISHING" if score > 60 else "SAFE"


async def calculate_url_risk(url: str) -> dict:
    features = extract_url_features(url)
    reasons = []
    score = 0

    if not features["has_https"]:
        score += NO_HTTPS_WEIGHT
        reasons.append("No HTTPS encryption")

    if features["suspicious_length"]:
        score += SUSPICIOUS_LENGTH_WEIGHT
        reasons.append("Suspiciously long URL")

    if features["has_special_chars"]:
        score += SPECIAL_CHARS_WEIGHT
        reasons.append("Contains special characters (@, =, etc.)")

    if features["has_at_symbol"]:
        score += 10
        reasons.append("Contains @ symbol indicating potential redirect")

    if features["suspicious_tld"]:
        score += SUSPICIOUS_TLD_WEIGHT
        reasons.append(f"Suspicious TLD (.{features['tld']})")

    if features["is_ip_address"]:
        score += IP_ADDRESS_WEIGHT
        reasons.append("Uses IP address instead of domain name")

    if features["suspicious_dots"]:
        score += SUSPICIOUS_DOTS_WEIGHT
        reasons.append("Excessive subdomains")

    if features["has_phishing_keywords"]:
        score += PHISHING_KEYWORDS_WEIGHT
        reasons.append(f"Contains phishing keywords: {', '.join(features['phishing_keywords'][:5])}")

    if features["has_executable"]:
        score += 10
        reasons.append("URL points to executable file")

    if features["has_redirect_param"]:
        score += 10
        reasons.append("Contains redirect parameters")

    if features.get("mixed_case"):
        mc_score = features.get("mixed_case_score", MIXED_CASE_WEIGHT)
        score += mc_score
        if features.get("alternating_case"):
            reasons.append(f"Alternating case in domain (e.g., FaCebook) [+{ALTERNATING_CASE_WEIGHT}]")
        else:
            reasons.append(f"Mixed case in domain [+{mc_score}]")

    if features.get("entropy_score", 0) > 0:
        score += features["entropy_score"]
        reasons.append(f"High URL entropy ({features['entropy']}) — random-looking [+{features['entropy_score']}]")

    if features.get("path_keyword_score", 0) > 0:
        kw_score = features["path_keyword_score"]
        score += kw_score
        kw_names = [m["keyword"] for m in features["path_keyword_matches"][:3]]
        reasons.append(f"Path contains phishing keywords: {', '.join(kw_names)} [+{kw_score}]")

    if features.get("brand_impersonation"):
        brand_matches = features.get("brand_matches", [])
        if brand_matches:
            primary = brand_matches[0]
            brand_name = primary.get("brand", "unknown")
            brand_weight = get_brand_risk_weight(brand_name)

            if primary.get("type") == "homograph_attack":
                score += 25
                reasons.append(f"Homograph attack: '{primary['domain']}' mimics '{brand_name}'")
            elif primary.get("type") == "extended_homograph":
                score += 25
                reasons.append(f"Extended homograph attack: '{primary.get('original', '')}' mimics '{brand_name}'")
            elif primary.get("type") == "mixed_script":
                score += 15
                reasons.append(f"Mixed script detected (Cyrillic + Latin)")
            elif primary.get("type") == "embedded_brand":
                score += EMBEDDED_BRAND_WEIGHT
                reasons.append(f"Brand name embedded in domain: '{primary['domain']}' contains '{brand_name}' [+{EMBEDDED_BRAND_WEIGHT}]")
            elif primary.get("type") == "subdomain_hiding":
                score += 20
                reasons.append(f"Brand hidden in subdomain: '{primary['subdomain']}' contains '{brand_name}'")
            else:
                score += brand_weight
                reasons.append(f"Brand impersonation: '{primary['domain']}' similar to '{brand_name}' (distance={primary.get('distance', '?')}) [+{brand_weight}]")
        else:
            score += BRAND_IMPERSONATION_WEIGHT
            reasons.append("Potential brand impersonation detected")

    if features.get("has_punycode"):
        score += PUNYCODE_WEIGHT
        reasons.append("Contains punycode/IDN (potential homograph attack)")

    if features.get("has_data_uri"):
        score += DATA_URI_WEIGHT
        reasons.append("Uses data: URI scheme (potential XSS)")

    if features.get("has_dangerous_scheme"):
        score += DANGEROUS_SCHEME_WEIGHT
        reasons.append(f"Uses dangerous scheme: {features.get('scheme', 'unknown')}")

    if features.get("excessive_hex_encoding"):
        score += HEX_ENCODING_WEIGHT
        reasons.append(f"Excessive URL encoding ({features['hex_encoded_chars']} encoded chars)")

    if features.get("has_port"):
        score += PORT_WEIGHT
        reasons.append(f"Non-standard port number: {features['port']}")

    if features.get("suspicious_fragment"):
        score += FRAGMENT_WEIGHT
        reasons.append("Fragment contains phishing keywords")

    if features.get("has_double_encoding"):
        score += DOUBLE_ENCODING_WEIGHT
        reasons.append("Double URL encoding detected")

    if features.get("has_null_bytes"):
        score += NULL_BYTES_WEIGHT
        reasons.append("Null bytes detected in URL")

    hostname = features.get("hostname", "")

    shortener_result = await resolve_short_url(url)
    if shortener_result.get("is_shortener"):
        score += URL_SHORTENER_WEIGHT
        resolved = shortener_result.get("resolved_url", url)
        reasons.append(f"URL shortener detected (resolves to: {resolved[:80]})")
        if shortener_result.get("domain_changes"):
            score += DOMAIN_CHANGE_WEIGHT
            reasons.append("Redirect crosses domain boundaries")
        resolved_features = extract_url_features(resolved)
        if resolved_features.get("brand_impersonation"):
            score += BRAND_IMPERSONATION_WEIGHT
            reasons.append("Resolved URL has brand impersonation")
        if resolved_features.get("suspicious_tld"):
            score += SUSPICIOUS_TLD_WEIGHT
            reasons.append("Resolved URL has suspicious TLD")

    if shortener_result.get("redirect_chain"):
        chain_analysis = analyze_redirect_chain(shortener_result["redirect_chain"])
        if chain_analysis["suspicious"]:
            score += REDIRECT_CHAIN_WEIGHT
            reasons.extend([f"Redirect: {issue}" for issue in chain_analysis["issues"][:3]])

    vt_result = await check_virustotal(url)
    if vt_result.get("available") and vt_result.get("flagged"):
        score += VIRUSTOTAL_WEIGHT
        reasons.append(f"Detected by {vt_result['malicious']} VirusTotal vendors")

    sb_result = await check_safe_browsing(url)
    if sb_result.get("available") and sb_result.get("threats_found"):
        score += SAFE_BROWSING_WEIGHT
        reasons.append(f"Google Safe Browsing: {', '.join(sb_result.get('threat_names', []))}")

    loop = asyncio.get_running_loop()
    whois_result = await loop.run_in_executor(None, check_domain_age, hostname)
    if whois_result.get("available") and whois_result.get("is_new") is True:
        score += DOMAIN_AGE_WEIGHT
        age = whois_result.get("age_days")
        reasons.append(f"Domain registered {age} days ago (less than 30)")

        if features.get("brand_impersonation") and features.get("brand_matches"):
            brand_name = features["brand_matches"][0].get("brand", "unknown")
            age_bonus = DOMAIN_AGE_BRAND_WEIGHT
            if age is not None and age < 7:
                age_bonus = 30
            elif age is not None and age < 14:
                age_bonus = 25
            score += age_bonus
            reasons.append(f"Brand '{brand_name}' on very new domain ({age} days old) [+{age_bonus}]")

    ssl_result = {}
    if features["has_https"]:
        ssl_result = await loop.run_in_executor(None, check_ssl_certificate, hostname)
    else:
        ssl_result = {"available": False}

    if ssl_result.get("available") and not ssl_result.get("valid"):
        score += SSL_ISSUES_WEIGHT
        reasons.append(f"SSL issue: {ssl_result.get('error', 'Invalid certificate')}")

    if ssl_result.get("cert_mismatch"):
        score += CERT_MISMATCH_WEIGHT
        reasons.append(f"SSL certificate mismatch: cert issued for '{ssl_result.get('subject', 'unknown')}' but accessed via '{hostname}' [+{CERT_MISMATCH_WEIGHT}]")

    ai_result = await analyze_url_with_ai(url)
    if ai_result.get("available"):
        if ai_result.get("classification") == "PHISHING":
            score += AI_URL_WEIGHT
            reasons.append(f"AI analysis: phishing detected ({ai_result.get('confidence', 'N/A')} confidence)")
        elif ai_result.get("classification") == "SUSPICIOUS":
            score += 10
            reasons.append(f"AI analysis: suspicious ({ai_result.get('confidence', 'N/A')} confidence)")
        if ai_result.get("techniques"):
            reasons.append(f"AI techniques: {', '.join(ai_result['techniques'][:3])}")

    score = min(score, 100)
    risk_level = determine_risk_level(score)

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "status": risk_level,
        "reasons": reasons,
        "features": features,
        "virustotal": vt_result,
        "safe_browsing": sb_result,
        "whois": whois_result,
        "ssl": ssl_result,
        "ai_analysis": ai_result if ai_result.get("available") else None,
        "shortener_info": shortener_result if shortener_result.get("is_shortener") else None,
    }


PHISHING_PATTERNS = {
    "credential_theft": [
        r"(?i)(verify|confirm|validate|update|recover).{0,30}(account|password|credential|login)",
        r"(?i)(your.{0,10}(account|password).{0,20}(has been|is about to|will be))",
        r"(?i)(sign\s*in\s*immediately|login\s*now|click\s*here\s*to\s*login)",
        r"(?i)(unusual\s*(activity|login|sign.?in)|suspicious\s*(activity|login))",
    ],
    "banking_scam": [
        r"(?i)(bank.{0,10}(account|statement|transfer|verification))",
        r"(?i)(your\s*(bank|account|card|payment))",
        r"(?i)(unauthorized\s*(transaction|charge|access))",
        r"(?i)(IRS|tax\s*refund|stimulus|government\s*grant)",
    ],
    "crypto_scam": [
        r"(?i)(bitcoin|btc|ethereum|eth|crypto|wallet|blockchain)",
        r"(?i)(send\s*(crypto|btc|bitcoin|payment))",
        r"(?i)(investment\s*opportunity|double\s*your|guaranteed\s*return)",
    ],
    "urgency": [
        r"(?i)(urgent|immediately|act\s*now|limited\s*time|24\s*hours)",
        r"(?i)(your\s*account\s*(will\s*be|has\s*been)\s*(suspended|closed|locked|limited))",
        r"(?i)(final\s*warning|last\s*chance|action\s*required)",
    ],
    "fake_login": [
        r"(?i)(log\s*in\s*below|click\s*the\s*link\s*below|follow\s*this\s*link)",
        r"(?i)(to\s*(verify|confirm|secure|restore)\s*your\s*(account|access))",
        r"(?i)(we\s*detected|security\s*alert|security\s*team)",
    ],
    "tech_support_scam": [
        r"(?i)(your\s*computer.{0,20}(infected|compromised|has\s*a\s*virus))",
        r"(?i)(call\s*(this\s*)?number|phone\s*support|technical\s*support)",
        r"(?i)(microsoft\s*(support|team|security)|apple\s*(support|team|security))",
        r"(?i)(remote\s*(access|control|desktop)|teamviewer|anydesk)",
        r"(?i)(virus\s*(detected|alert|warning)|malware\s*(detected|found))",
    ],
    "lottery_scam": [
        r"(?i)(you\s*have\s*(won|been\s*selected)|congratulations.*winner)",
        r"(?i)(claim\s*(your\s*)?(prize|reward|award|money))",
        r"(?i)(lottery|sweepstakes|raffle|draw\s*winner)",
        r"(?i)(million\s*(dollar|pound|euro)|cash\s*prize|luxury\s*prize)",
    ],
    "romance_scam": [
        r"(?i)(dear\s*(beloved|friend|darling|love))",
        r"(?i)(i\s*need\s*your\s*(help|assistance|support))",
        r"(?i)(transfer\s*funds|receive\s*funds|inheritance\s*funds)",
        r"(?i)(lonely|widow|orphan|sick\s*relative)",
    ],
    "job_scam": [
        r"(?i)(work\s*from\s*home|easy\s*money|quick\s*cash)",
        r"(?i)(no\s*experience\s*(required|needed)|entry\s*level.*\$\d{3,})",
        r"(?i)(wire\s*transfer|western\s*union|money\s*gram)",
        r"(?i)(job\s*offer|hiring\s*immediately|start\s*today)",
    ],
    "impersonation": [
        r"(?i)(from\s*(your\s*)?(boss|ceo|manager|director|executive))",
        r"(?i)(ceo\s*request|urgent\s*wire|wire\s*transfer\s*request)",
        r"(?i)(invoice\s*attached|payment\s*overdue|update\s*payment)",
        r"(?i)(confidential\s*(document|request|matter))",
    ],
    "data_harvesting": [
        r"(?i)(confirm\s*your\s*(details|information|identity))",
        r"(?i)(update\s*your\s*(information|details|profile))",
        r"(?i)(verify\s*your\s*identity|identity\s*verification)",
        r"(?i)(social\s*security\s*(number|card)|national\s*id|passport)",
    ],
}

PHISHING_KEYWORDS_LIST = [
    ("urgent", 5), ("verify account", 5), ("click here", 5), ("reset password", 5),
    ("bank account", 5), ("suspended", 5), ("limited", 5), ("confirm identity", 5),
    ("security alert", 5), ("unusual activity", 5), ("login attempt", 5),
    ("update your", 5), ("validate your", 5), ("reactivate", 5), ("authorize", 5),
    ("payment required", 5), ("account locked", 5), ("verify now", 5),
    ("dear customer", 5), ("dear user", 5), ("dear valued", 5),
    ("tax refund", 10), ("government grant", 10), ("lottery winner", 15),
    ("claim your prize", 15), ("inheritance funds", 15), ("nigerian prince", 15),
    ("wire transfer", 15), ("remote access", 15), ("virus detected", 15),
    ("congratulations", 10), ("you have been selected", 10), ("dear friend", 10),
    ("work from home", 10), ("easy money", 10), ("no experience required", 10),
    ("million dollars", 15), ("bank details", 10), ("social security number", 15),
    ("credit card number", 15), ("call this number", 10), ("microsoft support", 10),
    ("apple support", 10), ("tech support", 10), ("computer infected", 10),
    ("account will be deleted", 10), ("final warning", 10), ("act immediately", 10),
    ("dear beloved", 10), ("help me transfer", 15), ("business proposal", 10),
    ("confidential matter", 10), ("highly confidential", 10), ("secret funds", 15),
    ("atm card", 10), ("next of kin", 10), ("urgent assistance", 10),
    ("confirm your details", 10), ("update your information", 10),
    ("verify your identity", 10), ("security department", 10),
    ("account notification", 5), ("dear valued customer", 5),
    ("prize claim", 15), ("lucky winner", 15), ("selected for reward", 15),
]


def extract_urls_from_text(text: str) -> list[str]:
    url_pattern = re.compile(
        r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[/\w\.\-?=&%+#]*",
        re.IGNORECASE,
    )
    return url_pattern.findall(text)


def detect_formatting_signals(email_content: str) -> dict:
    score = 0
    signals = []

    exclamation_runs = re.findall(r"!{3,}", email_content)
    if exclamation_runs:
        score += min(len(exclamation_runs) * 3, 10)
        signals.append(f"Excessive exclamation marks ({len(exclamation_runs)} instances)")

    caps_sentences = re.findall(r"(?:^|\.\s+)([A-Z][A-Z\s]{5,}(?:\.|$))", email_content)
    if caps_sentences:
        score += min(len(caps_sentences) * 5, 15)
        signals.append(f"ALL CAPS sentences ({len(caps_sentences)} found)")

    mixed_case_words = re.findall(r"\b[a-z]{1,2}[A-Z][a-z]{1,2}[A-Z][a-z]{1,2}\b", email_content)
    if mixed_case_words:
        score += min(len(mixed_case_words) * 3, 10)
        signals.append(f"Suspicious mixed-case words: {', '.join(mixed_case_words[:3])}")

    dollar_amounts = re.findall(r"\$[\d,]+(?:\.\d{2})?", email_content)
    if dollar_amounts:
        score += 5
        signals.append(f"Contains monetary amounts: {', '.join(dollar_amounts[:3])}")

    return {"score": min(score, 25), "signals": signals}


def detect_sender_spoofing(email_content: str) -> dict:
    score = 0
    signals = []

    sender_pattern = re.compile(
        r"(?:from|sent by|sender|<)[^>]*@[^>]*>",
        re.IGNORECASE,
    )
    if sender_pattern.search(email_content):
        domains = re.findall(r"@([\w.-]+)", email_content)
        suspicious_domains = [
            d for d in domains
            if d.lower() not in ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com")
            and not d.endswith((".edu", ".gov", ".mil"))
        ]
        if suspicious_domains:
            score += 10
            signals.append(f"Suspicious sender domain(s): {', '.join(suspicious_domains[:3])}")

    reply_to_pattern = re.compile(
        r"(?:reply.?to|return.?path|envelope.?from)\s*[:=]\s*\S+@\S+",
        re.IGNORECASE,
    )
    if reply_to_pattern.search(email_content):
        reply_domains = re.findall(r"(?:reply.?to|return.?path|envelope.?from)\s*[:=]\s*\S+@([\w.-]+)", email_content, re.IGNORECASE)
        from_domains = re.findall(r"from\s+(\S+@\S+)", email_content, re.IGNORECASE)
        if reply_domains and from_domains:
            from_domain = re.findall(r"@([\w.-]+)", from_domains[0], re.IGNORECASE)
            if from_domain and reply_domains[0].lower() != from_domain[0].lower():
                score += 15
                signals.append(f"Reply-to domain mismatch: from {from_domain[0]} but reply-to {reply_domains[0]}")

    brand_impersonation_pattern = re.compile(
        r"(?:from|sender|signed)\s*[:=]?\s*.{0,20}((?:paypal|microsoft|apple|amazon|google|facebook|netflix|bank|irs|usps|fedex|dhl).{0,20})@",
        re.IGNORECASE,
    )
    matches = brand_impersonation_pattern.findall(email_content)
    if matches:
        score += 20
        signals.append(f"Brand name in suspicious context: {', '.join(matches[:3])}")

    return {"score": min(score, 25), "signals": signals}


def calculate_email_risk(email_content: str) -> dict:
    content_lower = email_content.lower()
    score = 0
    reasons = []
    keywords_found = []
    patterns_matched = []

    for keyword, weight in PHISHING_KEYWORDS_LIST:
        if keyword.lower() in content_lower:
            keywords_found.append(keyword)
            score += weight

    for category, pattern_list in PHISHING_PATTERNS.items():
        category_matches = 0
        for pattern in pattern_list:
            if re.search(pattern, email_content):
                category_matches += 1
                if category_matches == 1:
                    if category == "urgency":
                        score += 15
                    elif category == "credential_theft":
                        score += 20
                    elif category == "banking_scam":
                        score += 20
                    elif category == "crypto_scam":
                        score += 15
                    elif category == "fake_login":
                        score += 15
                    elif category == "tech_support_scam":
                        score += 15
                    elif category == "lottery_scam":
                        score += 20
                    elif category == "romance_scam":
                        score += 15
                    elif category == "job_scam":
                        score += 15
                    elif category == "impersonation":
                        score += 20
                    elif category == "data_harvesting":
                        score += 15
                else:
                    score += 7
        if category_matches > 0:
            patterns_matched.append(category)

    extracted_urls = extract_urls_from_text(email_content)
    if extracted_urls:
        score += min(len(extracted_urls) * 5, 15)
        reasons.append(f"Contains {len(extracted_urls)} URL(s)")

    formatting_result = detect_formatting_signals(email_content)
    if formatting_result["score"] > 0:
        score += formatting_result["score"]
        reasons.extend(formatting_result["signals"])

    sender_result = detect_sender_spoofing(email_content)
    if sender_result["score"] > 0:
        score += sender_result["score"]
        reasons.extend(sender_result["signals"])

    score = min(score, 100)
    risk_level = determine_risk_level(score)

    if not keywords_found and not patterns_matched and formatting_result["score"] == 0 and sender_result["score"] == 0:
        classification = "SAFE"
    elif risk_level == "SAFE":
        classification = "SUSPICIOUS" if score > 10 else "SAFE"
    else:
        classification = risk_level

    if keywords_found:
        reasons.append(f"Found phishing keywords: {', '.join(keywords_found[:8])}")
    if patterns_matched:
        unique_patterns = list(set(patterns_matched))
        reasons.append(f"Matched threat patterns: {', '.join(unique_patterns)}")

    return {
        "classification": classification,
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons,
        "keywords_found": list(set(keywords_found)),
        "urls_found": extracted_urls,
        "pattern_matches": list(set(patterns_matched)),
    }
