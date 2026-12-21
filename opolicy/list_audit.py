

from __future__ import annotations
from .deps import Any, Counter, Dict, List, Optional, Path, Tuple, re, sys
from .compliance import VIOLATION_TEXT, check_against_policy, mask_secret
from .config import CONFIG
from .patterns import _RULE_DESC, _RULE_SEV, _company_words, breach_patterns, char_classes, charset_entropy, charset_label, looks_like_hash, mask_of, risk_from_hits, shape_of, strip_affixes
from .ui import progress_bar

# ═══════════════════════════════════════════════════════════════
# MODULE — PASSWORD-LIST AUDITOR (plaintext only, never hashes)
# ═══════════════════════════════════════════════════════════════

class ListAuditError(Exception):
    pass

def read_password_list(path: str, limit: Optional[int] = None) -> Tuple[List[str], Dict[str, int]]:
    """Read a plaintext list. Hash-looking lines are skipped, never processed."""
    limit = limit or int(CONFIG.get("max_list_lines", 2000000))
    stats = {"lines": 0, "empty": 0, "hash_like": 0, "truncated": 0, "binary": 0}
    out: List[str] = []
    fp = Path(path).expanduser()
    if path != "-":
        if not fp.exists():
            raise ListAuditError(f"file not found: {path}")
        if fp.is_dir():
            raise ListAuditError(f"is a directory: {path}")
    try:
        fh = sys.stdin if path == "-" else open(fp, "r", encoding="utf-8", errors="replace")
    except OSError as e:
        raise ListAuditError(f"cannot open {path}: {e}")
    try:
        for raw in fh:
            stats["lines"] += 1
            pw = raw.rstrip("\r\n")
            if not pw:
                stats["empty"] += 1; continue
            if "\x00" in pw or "\ufffd" in pw:
                stats["binary"] += 1; continue
            if looks_like_hash(pw):
                stats["hash_like"] += 1; continue
            if len(out) >= limit:
                stats["truncated"] += 1; continue
            out.append(pw)
    finally:
        if fh is not sys.stdin:
            fh.close()
    total_data = stats["lines"] - stats["empty"]
    if total_data and stats["hash_like"] > total_data / 2:
        raise ListAuditError(
            f"{stats['hash_like']} of {total_data} lines look like password HASHES. "
            "OPolicy audits plaintext lists only and never cracks hashes.")
    return out, stats

def _pct(n: int, d: int) -> float:
    return round(100.0 * n / d, 1) if d else 0.0

def _top_affixes(pws: List[str], n: int) -> Dict[str, List[Tuple[str, int]]]:
    pre3, pre4, suf2, suf3, suf4, sufdig, sufsym, bases = (Counter() for _ in range(8))
    for pw in pws:
        if len(pw) >= 5:
            pre3[pw[:3].lower()] += 1
            pre4[pw[:4].lower()] += 1
            suf2[pw[-2:]] += 1
            suf3[pw[-3:]] += 1
            suf4[pw[-4:]] += 1
        m = re.search(r"\d+$", pw)
        if m and m.end() - m.start() < len(pw):
            sufdig[m.group()] += 1
        m = re.search(r"[^A-Za-z0-9]+$", pw)
        if m:
            sufsym[m.group()] += 1
        b = strip_affixes(pw)
        if len(b) >= 3:
            bases[b] += 1
    def top(c: Counter) -> List[Tuple[str, int]]:
        return [(k, v) for k, v in c.most_common(n) if v > 1]
    return {"prefix3": top(pre3), "prefix4": top(pre4), "suffix2": top(suf2), "suffix3": top(suf3),
            "suffix4": top(suf4), "digit_suffix": top(sufdig), "symbol_suffix": top(sufsym),
            "base_words": top(bases)}

def audit_password_list(pws: List[str], policy: Optional[Dict[str, Any]] = None,
                        top_n: Optional[int] = None, live: bool = False) -> Dict[str, Any]:
    top_n = top_n or int(CONFIG.get("top_n", 10))
    total = len(pws)
    if total == 0:
        raise ListAuditError("no plaintext passwords to audit")
    lengths = Counter()
    charsets = Counter()
    masks = Counter()
    shapes = Counter()
    patterns = Counter()
    violations = Counter()
    entropies: List[float] = []
    risk = Counter()
    compliant = 0
    dupes = Counter(pws)
    company = _company_words()
    examples: Dict[str, str] = {}
    step = max(1, total // 50)
    for i, pw in enumerate(pws):
        lengths[len(pw)] += 1
        charsets[charset_label(pw)] += 1
        masks[mask_of(pw)] += 1
        shapes[shape_of(pw)] += 1
        ent = charset_entropy(pw)
        hits = breach_patterns(pw, company)
        # pattern-aware penalty: each structural hit removes guessable bits
        penalty = 0.0
        for h in hits:
            penalty += {"critical": 0.6, "high": 0.35, "medium": 0.15}.get(_RULE_SEV[h], 0.0)
        entropies.append(round(ent * max(0.1, 1 - min(penalty, 0.9)), 1))
        for h in hits:
            patterns[h] += 1
            examples.setdefault(h, mask_secret(pw))
        risk[risk_from_hits(hits)] += 1
        if policy is not None:
            vs = check_against_policy(pw, policy)
            if not vs:
                compliant += 1
            for v in vs:
                violations[v] += 1
        if live and i % step == 0:
            sys.stderr.write("\r" + progress_bar(i, total, label=f"{i:,}/{total:,}"))
            sys.stderr.flush()
    if live:
        sys.stderr.write("\r" + progress_bar(total, total, label=f"{total:,}/{total:,}") + "\n")
    srt = sorted(entropies)
    med = srt[len(srt) // 2]
    unique = len(dupes)
    reused = sum(c for c in dupes.values() if c > 1)
    lens = sorted(len(p) for p in pws)
    res: Dict[str, Any] = {
        "total": total, "unique": unique, "reused_entries": reused,
        "reuse_rate": _pct(reused, total),
        "length": {"min": lens[0], "max": lens[-1], "avg": round(sum(lens) / total, 1),
                   "median": lens[total // 2], "hist": dict(sorted(lengths.items()))},
        "charsets": dict(charsets.most_common()),
        "classes": {k: _pct(sum(1 for p in pws if char_classes(p)[k]), total)
                    for k in ("upper", "lower", "digit", "symbol", "space", "unicode")},
        "entropy": {"avg": round(sum(entropies) / total, 1), "median": med, "min": srt[0], "max": srt[-1],
                    "below_40": _pct(sum(1 for e in entropies if e < 40), total),
                    "below_60": _pct(sum(1 for e in entropies if e < 60), total)},
        "patterns": {k: {"count": v, "pct": _pct(v, total), "severity": _RULE_SEV[k],
                         "desc": _RULE_DESC[k], "example": examples.get(k, "")}
                     for k, v in patterns.most_common()},
        "risk": {k: risk.get(k, 0) for k in ("critical", "high", "medium", "low")},
        "top_masks": masks.most_common(top_n),
        "top_shapes": shapes.most_common(top_n),
        "mask_concentration": _pct(sum(c for _, c in masks.most_common(top_n)), total),
        "affixes": _top_affixes(pws, top_n),
        "duplicates": [(mask_secret(k), v) for k, v in dupes.most_common(top_n) if v > 1],
    }
    if policy is not None:
        res["policy_name"] = policy.get("_name", "policy")
        res["compliance"] = {"compliant": compliant, "pct": _pct(compliant, total),
                             "violations": {k: {"count": v, "pct": _pct(v, total), "text": VIOLATION_TEXT.get(k, k)}
                                            for k, v in violations.most_common()}}
    res["findings"] = list_findings(res)
    return res

def list_findings(r: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Turn raw statistics into policy-relevant conclusions."""
    f: List[Tuple[str, str]] = []
    tot = r["total"]
    short = sum(c for L, c in r["length"]["hist"].items() if L < 8)
    if short:
        f.append(("high", f"{_pct(short, tot)}% are shorter than 8 characters — minimum length is too low or not enforced."))
    mid = sum(c for L, c in r["length"]["hist"].items() if 8 <= L < 12)
    if _pct(mid, tot) > 50:
        f.append(("medium", f"{_pct(mid, tot)}% sit at 8–11 chars: users stop at the minimum. Raise it to 14+."))
    crit = r["risk"]["critical"]
    if crit:
        f.append(("critical", f"{_pct(crit, tot)}% match critical breach patterns (top list, season+year, company+year)."))
    if r["mask_concentration"] > 40:
        f.append(("high", f"Top masks cover {r['mask_concentration']}% of passwords — structure is highly predictable."))
    p = r["patterns"]
    if "SEASON_YEAR" in p or "INCREMENT" in p:
        f.append(("high", "Season/increment patterns point to forced periodic rotation — consider removing expiry."))
    if "WORD_DIGITS_SYM" in p and p["WORD_DIGITS_SYM"]["pct"] > 10:
        f.append(("medium", "Composition rules are satisfied with Word123! — they add little real strength."))
    if r["reuse_rate"] > 5:
        f.append(("high", f"{r['reuse_rate']}% of entries are duplicates — enforce history & a blocklist."))
    if r["entropy"]["below_40"] > 25:
        f.append(("high", f"{r['entropy']['below_40']}% estimate below 40 bits (pattern-adjusted)."))
    if "COMPANY_YEAR" in p:
        f.append(("critical", "Company / product names appear — add them to the custom banned list."))
    comp = r.get("compliance")
    if comp and comp["pct"] < 100:
        f.append(("medium", f"Only {comp['pct']}% comply with '{r.get('policy_name')}' — legacy passwords predate it."))
    if not f:
        f.append(("low", "No dominant weakness detected in this sample."))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    f.sort(key=lambda x: order[x[0]])
    return f
