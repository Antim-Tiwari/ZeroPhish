"""
url_features.py
----------------
Extracts the 23 classical URL-based phishing detection features
(matching the Kaggle dataset) plus rich lexical & domain heuristics
for explainability and enhanced detection.

Fixed order for the 23 ML features:
[
    NumDots, SubdomainLevel, PathLevel, UrlLength, NumDash,
    NumDashInHostname, AtSymbol, TildeSymbol, NumUnderscore,
    NumPercent, NumQueryComponents, NumAmpersand, NumHash,
    NumNumericChars, NoHttps, IpAddress, DomainInSubdomains,
    DomainInPaths, HttpsInHostname, HostnameLength, PathLength,
    QueryLength, DoubleSlashInPath
]
"""

import math
import re
from collections import Counter
from urllib.parse import urlparse

import tldextract

FEATURE_NAMES = [
    "NumDots",
    "SubdomainLevel",
    "PathLevel",
    "UrlLength",
    "NumDash",
    "NumDashInHostname",
    "AtSymbol",
    "TildeSymbol",
    "NumUnderscore",
    "NumPercent",
    "NumQueryComponents",
    "NumAmpersand",
    "NumHash",
    "NumNumericChars",
    "NoHttps",
    "IpAddress",
    "DomainInSubdomains",
    "DomainInPaths",
    "HttpsInHostname",
    "HostnameLength",
    "PathLength",
    "QueryLength",
    "DoubleSlashInPath",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work",
    "zip", "mov", "rest", "fit", "cam", "buzz", "surf", "monster",
}

PROTECTED_BRANDS = {
    "paypal", "google", "microsoft", "apple", "amazon", "netflix",
    "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
    "linkedin", "github", "dropbox", "adobe", "yahoo", "outlook",
    "office365", "coinbase", "binance", "stripe",
}


def count_occurrences(s, char):
    return s.count(char)


def normalize_url(url):
    """Normalize a raw URL string, tracking whether a scheme was explicitly provided."""
    cleaned = url.strip()
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned))
    if not has_scheme:
        # Default bare domains to https:// so they are not penalized as NoHttps=1
        cleaned = "https://" + cleaned
    return cleaned, not has_scheme


def shannon_entropy(text):
    """Compute Shannon entropy of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def levenshtein_distance(a, b):
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_features(url):
    """Extract the 23 classical ML features in fixed order."""
    normalized, _ = normalize_url(url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    ext = tldextract.extract(normalized)
    subdomain = (ext.subdomain or "").lower()
    domain = (ext.domain or "").lower()

    NumDots = hostname.count(".")
    SubdomainLevel = 0 if subdomain == "" else len(subdomain.split("."))
    PathLevel = 0 if path == "" else len([p for p in path.split("/") if p])
    UrlLength = len(normalized)
    NumDash = normalized.count("-")
    NumDashInHostname = hostname.count("-")
    AtSymbol = 1 if "@" in normalized else 0
    TildeSymbol = 1 if "~" in normalized else 0
    NumUnderscore = normalized.count("_")
    NumPercent = normalized.count("%")
    NumQueryComponents = len(query.split("&")) if query else 0
    NumAmpersand = query.count("&")
    NumHash = normalized.count("#")
    NumNumericChars = sum(c.isdigit() for c in normalized)
    NoHttps = 1 if parsed.scheme.lower() != "https" else 0

    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
    IpAddress = 1 if re.match(ip_pattern, hostname) else 0

    DomainInSubdomains = 1 if domain and domain in subdomain else 0
    DomainInPaths = 1 if domain and domain in path.lower() else 0
    HttpsInHostname = 1 if "https" in hostname else 0
    HostnameLength = len(hostname)
    PathLength = len(path)
    QueryLength = len(query)
    DoubleSlashInPath = 1 if "//" in path else 0

    return [
        NumDots,
        SubdomainLevel,
        PathLevel,
        UrlLength,
        NumDash,
        NumDashInHostname,
        AtSymbol,
        TildeSymbol,
        NumUnderscore,
        NumPercent,
        NumQueryComponents,
        NumAmpersand,
        NumHash,
        NumNumericChars,
        NoHttps,
        IpAddress,
        DomainInSubdomains,
        DomainInPaths,
        HttpsInHostname,
        HostnameLength,
        PathLength,
        QueryLength,
        DoubleSlashInPath,
    ]


def extract_rich_signals(url):
    """Extract extended lexical, domain, and brand-impersonation signals."""
    normalized, scheme_assumed = normalize_url(url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    ext = tldextract.extract(normalized)
    subdomain = (ext.subdomain or "").lower()
    domain = (ext.domain or "").lower()
    suffix = (ext.suffix or "").lower()
    registered_domain = (ext.registered_domain or "").lower()

    vector = extract_features(url)
    feature_map = dict(zip(FEATURE_NAMES, vector))

    # Brand impersonation / typosquatting detection
    impersonated_brand = None
    impersonation_type = None
    if domain:
        for brand in PROTECTED_BRANDS:
            if brand == domain:
                continue
            if brand in subdomain or brand in path.lower():
                impersonated_brand = brand
                impersonation_type = "brand_in_subdomain_or_path"
                break
            if len(domain) >= 4 and levenshtein_distance(domain, brand) <= 1:
                impersonated_brand = brand
                impersonation_type = "typosquatting"
                break

    tld_parts = suffix.split(".") if suffix else []
    top_tld = tld_parts[-1] if tld_parts else ""

    return {
        "normalized_url": normalized,
        "scheme_assumed": scheme_assumed,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "tld": suffix,
        "hostname_entropy": round(shannon_entropy(hostname), 3),
        "path_entropy": round(shannon_entropy(path), 3),
        "is_punycode": "xn--" in hostname,
        "has_non_ascii": any(ord(ch) > 127 for ch in url),
        "is_shortener": registered_domain in URL_SHORTENERS,
        "is_suspicious_tld": top_tld in SUSPICIOUS_TLDS,
        "impersonated_brand": impersonated_brand,
        "impersonation_type": impersonation_type,
        "features": feature_map,
        "vector": vector,
    }
