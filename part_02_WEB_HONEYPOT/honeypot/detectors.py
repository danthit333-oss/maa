"""Small deterministic detectors used to label honeypot interactions."""

from __future__ import annotations

import hashlib
import re


PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "sqli": tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"(?:'|\")\s*(?:or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+",
            r"\bunion\s+(?:all\s+)?select\b",
            r"\bselect\b.+\bfrom\b",
            r"(?:--|#|/\*)",
            r"\bsleep\s*\(",
        )
    ),
    "xss": tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"<\s*script\b",
            r"\bon\w+\s*=",
            r"javascript\s*:",
            r"<\s*(?:svg|iframe|object|img)\b",
        )
    ),
    "traversal": tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"(?:\.\.[/\\]){1,}",
            r"/etc/(?:passwd|shadow|hosts)",
            r"(?:win\.ini|boot\.ini)",
            r"%2e%2e(?:%2f|/)",
        )
    ),
    "rfi": tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"^(?:https?|ftp)://",
            r"^(?:data|php)://",
            r"(?:include|template|page)=https?://",
        )
    ),
    "command_injection": tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"(?:;|&&|\|\|)\s*(?:id|whoami|uname|cat|ls|dir|ping|curl|wget)\b",
            r"`[^`]+`",
            r"\$\([^)]*\)",
        )
    ),
    "xxe": tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"<!DOCTYPE",
            r"<!ENTITY",
            r"\bSYSTEM\s+['\"]",
            r"\bPUBLIC\s+['\"]",
        )
    ),
}


def matched_signals(kind: str, payload: str) -> list[str]:
    """Return stable signal identifiers for a payload."""
    return [
        f"{kind}:{index + 1}"
        for index, pattern in enumerate(PATTERNS[kind])
        if pattern.search(payload or "")
    ]


def password_fingerprint(password: str) -> str:
    """Fingerprint a credential attempt without storing the raw password."""
    return hashlib.sha256(password.encode("utf-8", errors="replace")).hexdigest()


def executable_extension(filename: str) -> bool:
    """Identify upload names commonly used for executable web payloads."""
    lowered = filename.casefold()
    return lowered.endswith(
        (".php", ".phtml", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".sh")
    )
