"""
utils.py
--------
Common utilities for SSRF-safe fetching, SSL certificate inspection,
HTML parsing, and domain/page-content analysis.
"""

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import tldextract
from bs4 import BeautifulSoup

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0 Safari/537.36"
    )
}

MAX_REDIRECTS = 5
REQUEST_TIMEOUT = 6
MAX_BODY_BYTES = 1_000_000  # 1 MB cap to avoid memory abuse


def _is_disallowed_ip(ip_str):
    """Return True if the IP is private, loopback, link-local, or otherwise non-public."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def is_safe_public_url(url):
    """Validate scheme and ensure resolved IPs are public (SSRF protection)."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, "Unsupported URL scheme"
    hostname = parsed.hostname
    if not hostname:
        return False, "Missing hostname"
    if hostname.lower() in ("localhost", "127.0.0.1", "::1"):
        return False, "Localhost targets are blocked"

    try:
        addr_info = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False, "DNS resolution failed"

    if not addr_info:
        return False, "No DNS records found"

    for entry in addr_info:
        ip_str = entry[4][0]
        if _is_disallowed_ip(ip_str):
            return False, f"Blocked non-public IP address ({ip_str})"

    return True, None


def safe_get(url, timeout=REQUEST_TIMEOUT, max_redirects=MAX_REDIRECTS):
    """
    Safely fetch a webpage with SSRF checks, timeout, redirect limit, and size cap.

    Returns:
        dict with status_code, final_url, html_text, headers, redirect_count, error
    """
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    allowed, reason = is_safe_public_url(url)
    if not allowed:
        return {
            "status_code": 403,
            "final_url": url,
            "html_text": "",
            "headers": {},
            "redirect_count": 0,
            "error": reason,
        }

    session = requests.Session()
    session.max_redirects = max_redirects

    try:
        resp = session.get(
            url,
            headers=DEFAULT_HEADERS,
            timeout=timeout,
            allow_redirects=True,
            stream=True,
        )

        # Re-check final redirect target for SSRF
        final_allowed, final_reason = is_safe_public_url(resp.url)
        if not final_allowed:
            resp.close()
            return {
                "status_code": 403,
                "final_url": resp.url,
                "html_text": "",
                "headers": {},
                "redirect_count": len(resp.history),
                "error": f"Redirect blocked: {final_reason}",
            }

        chunks = []
        total = 0
        for chunk in resp.iter_content(chunk_size=16384):
            if chunk:
                total += len(chunk)
                if total > MAX_BODY_BYTES:
                    break
                chunks.append(chunk)

        encoding = resp.encoding or "utf-8"
        html_text = b"".join(chunks).decode(encoding, errors="replace")

        return {
            "status_code": resp.status_code,
            "final_url": resp.url,
            "html_text": html_text,
            "headers": dict(resp.headers),
            "redirect_count": len(resp.history),
            "error": None,
        }
    except requests.exceptions.Timeout:
        return {
            "status_code": 408,
            "final_url": url,
            "html_text": "",
            "headers": {},
            "redirect_count": 0,
            "error": "Request timed out",
        }
    except requests.exceptions.TooManyRedirects:
        return {
            "status_code": 310,
            "final_url": url,
            "html_text": "",
            "headers": {},
            "redirect_count": max_redirects,
            "error": "Too many redirects",
        }
    except Exception as exc:
        return {
            "status_code": 500,
            "final_url": url,
            "html_text": "",
            "headers": {},
            "redirect_count": 0,
            "error": str(exc),
        }


def inspect_ssl_cert(hostname, port=443, timeout=4):
    """Inspect TLS certificate validity and days remaining."""
    if not hostname:
        return {"valid": False, "error": "No hostname"}

    allowed, reason = is_safe_public_url(f"https://{hostname}")
    if not allowed:
        return {"valid": False, "error": reason}

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                days_remaining = None
                if not_after:
                    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    days_remaining = (expires - datetime.now(timezone.utc)).days

                issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                return {
                    "valid": True,
                    "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName"),
                    "days_remaining": days_remaining,
                    "error": None,
                }
    except Exception as exc:
        return {"valid": False, "issuer": None, "days_remaining": None, "error": str(exc)}


def make_soup(html_text):
    """Convert HTML text into a BeautifulSoup object."""
    if not html_text:
        return BeautifulSoup("", "lxml")
    return BeautifulSoup(html_text, "lxml")


def analyze_page_content(final_url, html_text):
    """Inspect fetched HTML for phishing indicators (external login forms, hidden iframes)."""
    if not html_text:
        return {
            "has_password_field": False,
            "external_form_action": False,
            "hidden_iframes": 0,
            "title": None,
        }

    soup = make_soup(html_text)
    page_domain = (tldextract.extract(final_url).registered_domain or "").lower()

    has_password = bool(soup.find("input", {"type": "password"}))
    external_form = False
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        if action.startswith(("http://", "https://")):
            action_domain = (tldextract.extract(action).registered_domain or "").lower()
            if action_domain and page_domain and action_domain != page_domain:
                external_form = True
                break

    hidden_iframes = 0
    for iframe in soup.find_all("iframe"):
        style = (iframe.get("style") or "").replace(" ", "").lower()
        width = str(iframe.get("width") or "").strip()
        height = str(iframe.get("height") or "").strip()
        if "display:none" in style or "visibility:hidden" in style or width == "0" or height == "0":
            hidden_iframes += 1

    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True)[:120] if title_tag else None

    return {
        "has_password_field": has_password,
        "external_form_action": external_form,
        "hidden_iframes": hidden_iframes,
        "title": title,
    }
