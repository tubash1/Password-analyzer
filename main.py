#!/usr/bin/env python3

import re
import math
import string
import hashlib
import getpass
import argparse
import json
from dataclasses import dataclass, field
from datetime import datetime

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "monkey",
    "master", "dragon", "111111", "baseball", "iloveyou", "trustno1",
    "sunshine", "letmein", "football", "shadow", "michael", "login",
    "superman", "admin", "welcome", "hello", "charlie", "password1",
    "123456789", "1234567890", "000000", "passw0rd", "p@ssword",
}

KEYBOARD_PATTERNS = [
    "qwerty", "asdfgh", "zxcvbn", "qazwsx", "123456", "abcdef",
    "!@#$%^", "098765", "poiuyt", "lkjhgf", "mnbvcx",
]

LEET_MAP = {"@": "a", "3": "e", "1": "i", "0": "o", "5": "s", "$": "s", "7": "t", "!": "i"}


@dataclass
class PasswordReport:
    password_length: int = 0
    charset_size: int = 0
    entropy: float = 0.0
    score: int = 0
    rating: str = ""
    crack_time: str = ""
    is_breached: bool | None = None
    breach_count: int = 0
    issues: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)


def calculate_charset_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"\d", password):
        size += 10
    if re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]", password):
        size += 32
    if any(ord(c) > 127 for c in password):
        size += 64
    return max(size, 1)


def calculate_entropy(password: str, charset_size: int) -> float:
    if not password:
        return 0.0
    return len(password) * math.log2(charset_size)


def estimate_crack_time(entropy: float) -> str:
    guesses = 2 ** entropy
    seconds = guesses / 10_000_000_000

    if seconds < 0.001:
        return "Instant"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    elif seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    elif seconds < 31536000:
        return f"{seconds / 86400:.1f} days"
    elif seconds < 31536000 * 1000:
        return f"{seconds / 31536000:.1f} years"
    elif seconds < 31536000 * 1_000_000:
        return f"{seconds / 31536000:,.0f} years"
    else:
        return "Centuries+"


def detect_patterns(password: str) -> list[str]:
    issues = []
    lower = password.lower()

    if lower in COMMON_PASSWORDS:
        issues.append("This is a commonly used password found in breach databases.")

    deleeted = lower
    for leet, char in LEET_MAP.items():
        deleeted = deleeted.replace(leet, char)
    if deleeted != lower and deleeted in COMMON_PASSWORDS:
        issues.append("This is a common password with simple leet-speak substitutions.")

    for pattern in KEYBOARD_PATTERNS:
        if pattern in lower:
            issues.append(f"Contains keyboard walk pattern: '{pattern}'")
            break

    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains repeated character sequences (e.g., 'aaa', '111').")

    for i in range(len(password) - 2):
        if ord(password[i]) + 1 == ord(password[i + 1]) == ord(password[i + 2]) - 1:
            issues.append("Contains sequential character patterns (e.g., 'abc', '123').")
            break

    if password.isalpha() and (password.islower() or password.isupper()):
        issues.append("Uses only one letter case — mix uppercase and lowercase.")

    if password.isdigit():
        issues.append("Password is entirely numeric — very easy to brute-force.")

    if re.search(r"(19|20)\d{2}", password):
        issues.append("Contains what looks like a year — avoid dates in passwords.")

    return issues


def generate_suggestions(password: str, entropy: float, issues: list[str]) -> list[str]:
    suggestions = []

    if len(password) < 12:
        suggestions.append("Increase length to at least 12-16 characters.")
    if not re.search(r"[A-Z]", password):
        suggestions.append("Add uppercase letters.")
    if not re.search(r"[a-z]", password):
        suggestions.append("Add lowercase letters.")
    if not re.search(r"\d", password):
        suggestions.append("Add numbers.")
    if not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]", password):
        suggestions.append("Add special characters (!@#$%^&* etc.).")
    if entropy < 60:
        suggestions.append("Consider using a passphrase: 4+ random words (e.g., 'correct-horse-battery-staple').")
    if not suggestions:
        suggestions.append("Password looks strong! Consider using a password manager to store it safely.")

    return suggestions


def check_breach(password: str) -> tuple[bool, int]:
    if not REQUESTS_AVAILABLE:
        return None, 0

    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "PasswordAnalyzer-Python"},
            timeout=5,
        )
        if resp.status_code == 200:
            for line in resp.text.splitlines():
                hash_suffix, count = line.split(":")
                if hash_suffix.strip() == suffix:
                    return True, int(count.strip())
            return False, 0
    except requests.RequestException:
        return None, 0

    return None, 0


def compute_score(entropy: float, issues: list[str], breached: bool | None) -> tuple[int, str]:
    score = min(int((entropy / 128) * 100), 100)

    score -= len(issues) * 10
    if breached:
        score -= 30

    score = max(0, min(score, 100))

    if score >= 80:
        rating = "Excellent"
    elif score >= 60:
        rating = "Strong"
    elif score >= 40:
        rating = "Good"
    elif score >= 20:
        rating = "Fair"
    else:
        rating = "Weak"

    return score, rating


def analyze_password(password: str, check_hibp: bool = True) -> PasswordReport:
    report = PasswordReport()
    report.password_length = len(password)
    report.charset_size = calculate_charset_size(password)
    report.entropy = calculate_entropy(password, report.charset_size)
    report.crack_time = estimate_crack_time(report.entropy)
    report.issues = detect_patterns(password)
    report.suggestions = generate_suggestions(password, report.entropy, report.issues)

    if check_hibp:
        breached, count = check_breach(password)
        report.is_breached = breached
        report.breach_count = count
        if breached:
            report.issues.insert(0, f"⚠️  Found in {count:,} data breaches! Do NOT use this password.")

    report.score, report.rating = compute_score(report.entropy, report.issues, report.is_breached)
    return report


def print_report(report: PasswordReport):
    bar_fill = "█" * (report.score // 5)
    bar_empty = "░" * (20 - report.score // 5)

    colors = {"Weak": "🔴", "Fair": "🟠", "Good": "🟡", "Strong": "🟢", "Excellent": "🟢"}
    icon = colors.get(report.rating, "⚪")

    print(f"\n{'=' * 55}")
    print(f"  Password Strength Report")
    print(f"{'=' * 55}")
    print(f"  Length        : {report.password_length} characters")
    print(f"  Charset Size  : {report.charset_size}")
    print(f"  Entropy       : {report.entropy:.1f} bits")
    print(f"  Crack Time    : {report.crack_time} (offline, 10B guesses/sec)")
    print(f"  Score         : [{bar_fill}{bar_empty}] {report.score}/100")
    print(f"  Rating        : {icon} {report.rating}")

    if report.is_breached is not None:
        status = f"YES — seen {report.breach_count:,} times" if report.is_breached else "No — not found"
        print(f"  Breach Check  : {status}")
    elif report.is_breached is None and not REQUESTS_AVAILABLE:
        print(f"  Breach Check  : Skipped (install 'requests' to enable)")

    if report.issues:
        print(f"\n  ⚠️  Issues Found:")
        for issue in report.issues:
            print(f"      • {issue}")

    if report.suggestions:
        print(f"\n  💡 Suggestions:")
        for s in report.suggestions:
            print(f"      • {s}")

    print(f"{'=' * 55}\n")


def interactive_mode():
    print("\n  🔐 Password Strength Analyzer")
    print("  Type 'quit' to exit.\n")

    while True:
        password = getpass.getpass("  Enter password to analyze: ")
        if password.lower() == "quit":
            print("  Goodbye!\n")
            break
        report = analyze_password(password)
        print_report(report)


def main():
    parser = argparse.ArgumentParser(description="Analyze password strength and check for breaches.")
    parser.add_argument("--no-breach", action="store_true", help="Skip Have I Been Pwned breach check")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    password = getpass.getpass("Enter password to analyze: ")
    report = analyze_password(password, check_hibp=not args.no_breach)

    if args.json:
        output = {
            "length": report.password_length,
            "charset_size": report.charset_size,
            "entropy_bits": round(report.entropy, 2),
            "crack_time": report.crack_time,
            "score": report.score,
            "rating": report.rating,
            "breached": report.is_breached,
            "breach_count": report.breach_count,
            "issues": report.issues,
            "suggestions": report.suggestions,
        }
        print(json.dumps(output, indent=2))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
