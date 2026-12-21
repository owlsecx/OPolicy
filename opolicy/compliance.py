

from __future__ import annotations
from .deps import Any, Dict, List
from .config import CONFIG
from .patterns import _COMMON_SET, _TOP_LOWER, breach_patterns, char_classes, deleet, find_sequence, max_repeat_run, risk_from_hits, strip_affixes

# ═══════════════════════════════════════════════════════════════
# MODULE — POLICY COMPLIANCE OF A SINGLE PASSWORD
# ═══════════════════════════════════════════════════════════════

def check_against_policy(pw: str, p: Dict[str, Any], username: str = "") -> List[str]:
    """Return list of violated rules (empty = compliant)."""
    v: List[str] = []
    mn = p.get("min_length") or 0
    if len(pw) < mn:
        v.append("too_short")
    mx = p.get("max_length")
    if mx and len(pw) > mx:
        v.append("too_long")
    cl = char_classes(pw)
    for f, k in (("require_upper", "upper"), ("require_lower", "lower"),
                 ("require_digit", "digit"), ("require_symbol", "symbol")):
        if p.get(f) and not cl[k]:
            v.append(f"missing_{k}")
    need = p.get("min_classes") or 0
    have = sum(1 for k in ("upper", "lower", "digit", "symbol") if cl[k])
    if have < need:
        v.append("too_few_classes")
    mr = p.get("max_repeat")
    if mr and max_repeat_run(pw) > mr:
        v.append("repeat")
    ms = p.get("max_sequence")
    if ms:
        s = find_sequence(pw, ms + 1)
        if s:
            v.append("sequence")
    if p.get("blocklist"):
        if pw.lower() in _TOP_LOWER or deleet(pw) in _TOP_LOWER or strip_affixes(pw) in _COMMON_SET:
            v.append("blocklisted")
    if p.get("breach_screening"):
        hits = breach_patterns(pw)
        if risk_from_hits(hits) == "critical":
            v.append("breach_pattern")
    if p.get("username_check") and username and len(username) >= 3 and username.lower() in pw.lower():
        v.append("contains_username")
    if p.get("allow_unicode") is False and (cl["unicode"] or cl["space"]):
        v.append("unicode_rejected")
    return v

VIOLATION_TEXT = {
    "too_short": "shorter than minimum length", "too_long": "longer than maximum length",
    "missing_upper": "no uppercase letter", "missing_lower": "no lowercase letter",
    "missing_digit": "no digit", "missing_symbol": "no symbol", "too_few_classes": "too few character classes",
    "repeat": "too many repeated characters", "sequence": "contains a long sequence",
    "blocklisted": "on built-in blocklist", "breach_pattern": "matches a critical breach pattern",
    "contains_username": "contains username", "unicode_rejected": "space/unicode not allowed",
}

def mask_secret(pw: str) -> str:
    """Privacy-preserving display of a plaintext sample."""
    if CONFIG.get("show_samples"):
        return pw
    if len(pw) <= 3:
        return "*" * len(pw)
    keep = 1 if len(pw) < 8 else 2
    return pw[:keep] + "*" * (len(pw) - 2 * keep) + pw[-keep:]
