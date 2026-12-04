import math
import ipaddress
import re
from urllib.parse import urlsplit

SUSPICIOUS_TOKENS = {
    "login", "verify", "account", "secure", "update", "password",
    "signin", "banking", "wallet", "confirm", "support", "billing",
    "unlock", "webscr", "credential", "authenticate"
}

def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {c: value.count(c) for c in set(value)}
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())

def extract_features(url: str) -> dict:
    """Extract lexical URL features only. This function never makes a network request."""
    candidate = url.strip()
    if not re.match(r"^https?://", candidate, re.I):
        candidate = "http://" + candidate
    parts = urlsplit(candidate)
    host = (parts.hostname or "").lower()
    path_query = (parts.path + "?" + parts.query).lower()
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    labels = [x for x in host.split(".") if x]
    tokens = set(re.findall(r"[a-z]+", (host + " " + path_query).lower()))
    return {
        "url_length": len(candidate),
        "host_length": len(host),
        "dot_count": candidate.count("."),
        "hyphen_count": candidate.count("-"),
        "digit_ratio": sum(ch.isdigit() for ch in candidate) / max(len(candidate), 1),
        "has_at": int("@" in candidate),
        "has_ip": is_ip,
        "has_punycode": int("xn--" in host),
        "uses_https": int(parts.scheme.lower() == "https"),
        "suspicious_token_count": len(tokens & SUSPICIOUS_TOKENS),
        "subdomain_count": max(len(labels) - 2, 0),
        "host_entropy": _entropy(host),
        "path_length": len(parts.path),
        "query_length": len(parts.query),
    }

def explain_features(url: str) -> list[str]:
    f = extract_features(url)
    reasons = []
    if f["has_ip"]:
        reasons.append("The hostname is an IP address rather than a normal domain name.")
    if f["has_punycode"]:
        reasons.append("The hostname contains punycode, which can be used to imitate other characters.")
    if f["has_at"]:
        reasons.append("The URL contains an @ symbol, which can disguise the destination.")
    if f["suspicious_token_count"]:
        reasons.append("The URL contains suspicious words often used in credential or account lures.")
    if f["url_length"] > 90:
        reasons.append("The URL is unusually long and may hide its true destination.")
    if f["subdomain_count"] >= 3:
        reasons.append("The hostname has several subdomain levels, which can make the real domain harder to spot.")
    if f["digit_ratio"] > 0.25:
        reasons.append("The URL contains an unusually high proportion of digits.")
    if f["uses_https"] == 0:
        reasons.append("The URL does not use HTTPS.")
    if not reasons:
        reasons.append("No high-risk lexical pattern was found by the baseline URL checks.")
    return reasons[:5]
