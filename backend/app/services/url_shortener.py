import httpx
from urllib.parse import urlparse

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "g.co",
    "ow.ly", "is.gd", "buff.ly", "adf.ly", "tiny.cc",
    "lnkd.in", "rb.gy", "cutt.ly", "shorturl.at",
    "dwz.cn", "t.cn", "x.co", "u.to", "tny.im",
    "qr.ae", "v.gd", "bc.vc", "soo.gd", "suo.im",
    "tiny.one", "clck.ru", "lc.cx", "bl.ink",
    "rebrand.ly", "cort.as", "db.tt", "qr.net",
    "vurl.com", "zi.ma", "wp.me", "snipurl.com",
}


async def resolve_short_url(url: str) -> dict:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    is_shortener = hostname in SHORTENER_DOMAINS

    if not is_shortener:
        return {
            "is_shortener": False,
            "original_url": url,
            "resolved_url": url,
            "redirect_chain": [],
        }

    redirect_chain = []
    current_url = url

    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=False) as client:
            hops = 0
            max_hops = 10

            while hops < max_hops:
                try:
                    resp = await client.head(current_url, follow_redirects=False)
                    redirect_chain.append({
                        "url": current_url,
                        "status_code": resp.status_code,
                    })

                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location", "")
                        if not location:
                            break
                        if location.startswith("/"):
                            parsed_current = urlparse(current_url)
                            location = f"{parsed_current.scheme}://{parsed_current.netloc}{location}"
                        current_url = location
                        hops += 1
                    else:
                        break
                except Exception:
                    break

        final_url = current_url
        domains = [urlparse(h["url"]).hostname for h in redirect_chain]
        unique_domains = list(dict.fromkeys(domains))

        return {
            "is_shortener": True,
            "original_url": url,
            "resolved_url": final_url,
            "redirect_chain": redirect_chain,
            "redirect_count": len(redirect_chain),
            "domain_changes": len(unique_domains) > 1,
            "unique_domains": unique_domains,
        }
    except Exception as e:
        return {
            "is_shortener": True,
            "original_url": url,
            "resolved_url": url,
            "redirect_chain": redirect_chain,
            "error": str(e),
        }


SUSPICIOUS_TLDS = {
    "xyz", "tk", "ml", "ga", "cf", "gq", "top", "club", "work", "click",
    "link", "win", "review", "country", "stream", "download", "xin",
    "loan", "racing", "accountant", "science", "party", "date", "faith",
}


def analyze_redirect_chain(chain: list) -> dict:
    issues = []

    if len(chain) > 3:
        issues.append(f"Excessive redirects ({len(chain)} hops)")

    for hop in chain:
        if hop["url"].startswith("http://"):
            issues.append(f"HTTP downgrade detected: {hop['url'][:60]}")
            break

    domains = [urlparse(h["url"]).hostname for h in chain]
    unique_domains = list(dict.fromkeys(domains))
    if len(unique_domains) > 2:
        issues.append(f"Multiple domain hops: {' -> '.join(unique_domains[:4])}")

    if chain:
        final = urlparse(chain[-1]["url"])
        final_domain = (final.hostname or "").lower()
        tld = final_domain.split(".")[-1] if "." in final_domain else ""
        if tld in SUSPICIOUS_TLDS:
            issues.append(f"Final destination uses suspicious TLD: .{tld}")

    return {
        "hop_count": len(chain),
        "unique_domains": unique_domains,
        "issues": issues,
        "suspicious": len(issues) > 0,
    }
