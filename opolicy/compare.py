

from __future__ import annotations
from .deps import Any, Counter, Dict, List, Optional, re
from .policy_model import HASH_RANK, MFA_LEVELS, POLICY_FIELDS, empty_policy
from .standards import STANDARDS, evaluate_standard, score_policy

# ═══════════════════════════════════════════════════════════════
# MODULE — POLICY COMPARISON
# ═══════════════════════════════════════════════════════════════

# For each field: which direction is "stronger"
_STRONGER = {
    "min_length": "higher", "max_length": "higher_or_zero", "min_classes": "neutral", "history": "higher",
    "max_age_days": "neutral", "min_age_days": "higher", "lockout_threshold": "lower_nonzero",
    "lockout_duration_min": "higher", "lockout_window_min": "higher", "mfa": "mfa", "blocklist": "true",
    "breach_screening": "true", "username_check": "true", "allow_paste": "true", "allow_unicode": "true",
    "hints_allowed": "false", "kba": "false", "reversible": "false", "hash_algorithm": "hash",
    "strength_meter": "true", "rate_limit": "true", "admin_min_length": "higher", "max_repeat": "lower_nonzero",
    "max_sequence": "lower_nonzero", "require_upper": "neutral", "require_lower": "neutral",
    "require_digit": "neutral", "require_symbol": "neutral",
}

def _hash_rank(h: Optional[str]) -> int:
    if not h:
        return -1
    k = re.sub(r"[^a-z0-9]", "", h.lower())
    return next((r for n, r in sorted(HASH_RANK.items(), key=lambda x: -len(x[0])) if k.startswith(n)), -1)

def _compare_field(field: str, a: Any, b: Any) -> str:
    """Return 'A', 'B', '=', '?' (unknown) or '~' (different, neither stronger)."""
    if a == b:
        return "="
    if a is None or b is None:
        return "?"
    rule = _STRONGER.get(field, "neutral")
    if rule == "higher":
        return "A" if a > b else "B"
    if rule == "higher_or_zero":
        a2, b2 = (10 ** 6 if a == 0 else a), (10 ** 6 if b == 0 else b)
        return "A" if a2 > b2 else "B"
    if rule == "lower_nonzero":
        if a == 0:
            return "B"
        if b == 0:
            return "A"
        return "A" if a < b else "B"
    if rule == "true":
        return "A" if a else "B"
    if rule == "false":
        return "B" if a else "A"
    if rule == "mfa":
        return "A" if MFA_LEVELS.index(a) > MFA_LEVELS.index(b) else "B"
    if rule == "hash":
        ra, rb = _hash_rank(a), _hash_rank(b)
        return "=" if ra == rb else ("A" if ra > rb else "B")
    return "~"

def compare_policies(a: Dict[str, Any], b: Dict[str, Any], standards: Optional[List[str]] = None) -> Dict[str, Any]:
    rows = []
    stronger = Counter()
    for f in POLICY_FIELDS:
        va, vb = a.get(f), b.get(f)
        w = _compare_field(f, va, vb)
        stronger[w] += 1
        rows.append({"field": f, "label": POLICY_FIELDS[f][1], "a": va, "b": vb, "winner": w})
    sa, sb = score_policy(a), score_policy(b)
    std_rows = []
    for s in standards or list(STANDARDS):
        ea, eb = evaluate_standard(a, s), evaluate_standard(b, s)
        gaps_a = [r["id"] for r in ea["results"] if r["status"] == "fail"]
        gaps_b = [r["id"] for r in eb["results"] if r["status"] == "fail"]
        std_rows.append({"standard": s, "name": STANDARDS[s]["name"], "a": ea["coverage"], "b": eb["coverage"],
                         "a_verdict": ea["verdict"], "b_verdict": eb["verdict"],
                         "only_a_fails": sorted(set(gaps_a) - set(gaps_b)),
                         "only_b_fails": sorted(set(gaps_b) - set(gaps_a))})
    gaps = [r for r in rows if r["winner"] == "A"]      # where B is weaker than A
    return {"a_name": a.get("_name", "A"), "b_name": b.get("_name", "B"), "fields": rows,
            "score_a": sa["score"], "score_b": sb["score"], "grade_a": sa["grade"], "grade_b": sb["grade"],
            "tally": dict(stronger), "standards": std_rows,
            "b_gaps": [g["field"] for g in gaps],
            "a_gaps": [r["field"] for r in rows if r["winner"] == "B"]}

def merge_strongest(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Build a policy taking the stronger value from each field."""
    m = empty_policy(f"{a.get('_name','A')}+{b.get('_name','B')}")
    for f in POLICY_FIELDS:
        w = _compare_field(f, a.get(f), b.get(f))
        if w == "B":
            m[f] = b.get(f)
        elif w in ("A", "="):
            m[f] = a.get(f)
        elif w == "?":
            m[f] = a.get(f) if a.get(f) is not None else b.get(f)
        else:
            m[f] = a.get(f)
    return m
