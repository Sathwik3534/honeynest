"""Pure request-analysis helpers for the HTTP honeypot (unit tested without a server)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from urllib.parse import parse_qsl, unquote_plus

USER_FIELDS = ("username", "user", "log", "login", "email", "user_login", "pma_username", "uname")
PASS_FIELDS = ("password", "pass", "pwd", "passwd", "user_pass", "pma_password", "secret")

# Cheap signature hints recorded as data.hints; the backend detection engine is authoritative.
HINTS: list[tuple[str, re.Pattern[str]]] = [
    ("sqli", re.compile(r"(\bunion\b.+\bselect\b|'\s*or\s*'?\d|--\s|;\s*drop\s|sleep\(\d)", re.I)),
    ("xss", re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=)", re.I)),
    ("traversal", re.compile(r"(\.\./|\.\.%2f|%2e%2e/|/etc/passwd|win\.ini)", re.I)),
    ("cmdi", re.compile(r"(;\s*(wget|curl|nc|bash|sh)\b|\$\(|`[^`]+`|\|\s*sh\b)", re.I)),
    ("log4shell", re.compile(r"\$\{\s*jndi\s*:", re.I)),
    ("shellshock", re.compile(r"\(\)\s*\{\s*:\s*;\s*\}\s*;")),
    ("php_rce", re.compile(r"(allow_url_include|auto_prepend_file|php://input|eval\()", re.I)),
    (
        "scanner_path",
        re.compile(
            r"^/(\.env|\.git/|wp-login\.php|wp-admin|phpmyadmin|pma|admin|manager/html|"
            r"actuator|server-status|cgi-bin/|boaform|HNAP1|vendor/phpunit|solr/|console)",
            re.I,
        ),
    ),
]


def extract_credentials(form: Mapping[str, str]) -> tuple[str | None, str | None]:
    lowered = {k.lower(): v for k, v in form.items()}
    user = next((lowered[f] for f in USER_FIELDS if lowered.get(f)), None)
    pw = next((lowered[f] for f in PASS_FIELDS if lowered.get(f)), None)
    return user, pw


def parse_form_body(body: bytes, content_type: str) -> dict[str, str]:
    if "application/x-www-form-urlencoded" not in content_type:
        return {}
    try:
        text = body[:16_384].decode("utf-8", "replace")
    except Exception:  # pragma: no cover
        return {}
    return {k[:64]: v[:512] for k, v in parse_qsl(text, keep_blank_values=True)[:50]}


def detect_hints(*parts: str) -> list[str]:
    hay = "\n".join(unquote_plus(p) for p in parts if p)
    return [name for name, rx in HINTS if rx.search(hay)]


def client_ip(peer: str | None, xff: str | None, trust_xff: bool) -> str:
    """Peer address, or the left-most valid X-Forwarded-For entry when explicitly trusted."""
    if trust_xff and xff:
        candidate = xff.split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass
    try:
        return str(ipaddress.ip_address(peer or ""))
    except ValueError:
        return "0.0.0.0"


SAFE_HEADERS = (
    "host",
    "accept",
    "accept-language",
    "accept-encoding",
    "content-type",
    "referer",
    "origin",
    "x-forwarded-for",
    "authorization",
    "cookie",
)


def interesting_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {k: headers[k][:256] for k in SAFE_HEADERS if k in headers}
