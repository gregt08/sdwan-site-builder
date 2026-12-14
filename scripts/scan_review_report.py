#!/usr/bin/env python3
"""Scan a generated review report for secret-shaped content.

Prints a JSON summary with line numbers and rule names only (never the
matched value). Exit 0 when clean, 3 when secret-shaped content is found.
"""

from __future__ import annotations

import json
import re
import sys

PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}\b")),
]

SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(?:password|passwd|api[_-]?key|client[_-]?secret|"
    r"access[_-]?token|refresh[_-]?token|secret[_-]?key|auth[_-]?token|"
    r"token)\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
)


def _looks_like_placeholder(value: str) -> bool:
    """Ignore obvious placeholders/identifiers quoted in code excerpts."""
    if value.startswith(("<", "$", "{{", "[[", "*")):
        return True
    if value in {"...", "***", "changeme"}:
        return True
    # ALL-CAPS identifiers such as VEX_ROOT_PASSWORD or AUTH_TOKEN.
    letters = [ch for ch in value if ch.isalpha()]
    if letters and all(ch.isupper() for ch in letters) and "_" in value:
        return True
    return False


def scan(text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        matched_rule = False
        for name, rx in PATTERNS:
            if rx.search(line):
                findings.append({"line": lineno, "rule": name})
                matched_rule = True
        for match in SECRET_ASSIGNMENT.finditer(line):
            if not _looks_like_placeholder(match.group(1)):
                findings.append({"line": lineno, "rule": "secret-assignment"})
                matched_rule = True
        if matched_rule:
            continue
    return findings


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(json.dumps({"status": "error", "error": "usage: scan_review_report.py <report>"}))
        return 1
    try:
        with open(argv[1], "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}))
        return 1

    findings = scan(text)
    rules = sorted({str(item["rule"]) for item in findings})
    summary = {
        "status": "hit" if findings else "clean",
        "matches": len(findings),
        "rules": rules,
        "findings": findings,
    }
    print(json.dumps(summary))
    return 3 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
