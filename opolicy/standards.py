

from __future__ import annotations
from .deps import Any, Callable, Counter, Dict, List, Optional, Tuple, math, re
from .constants import __version__
from .policy_model import HASH_RANK, MFA_LEVELS, POLICY_FIELDS, fmt_value, policy_classes, policy_stated, validate_policy
from .ui import C, color, stamp

# ═══════════════════════════════════════════════════════════════
# MODULE — STANDARDS ENGINE
# ═══════════════════════════════════════════════════════════════
#
# Each control is a dict: id, title, ref, severity, fn(policy) ->
# (status, detail) where status ∈ pass / fail / warn / unknown.

SEV_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1}

def _ctl(cid: str, title: str, ref: str, sev: str,
         fn: Callable[[Dict[str, Any]], Tuple[str, str]], fix: str = "") -> Dict[str, Any]:
    return {"id": cid, "title": title, "ref": ref, "severity": sev, "fn": fn, "fix": fix}

def _ge(field: str, n: int, warn_at: Optional[int] = None) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        v = p.get(field)
        if v is None:
            return "unknown", f"{field} not stated (need ≥ {n})"
        if v >= n:
            if warn_at is not None and v < warn_at:
                return "warn", f"{field}={v} meets {n} but {warn_at}+ recommended"
            return "pass", f"{field}={v} (≥ {n})"
        return "fail", f"{field}={v} — required ≥ {n}"
    return f

def _range(field: str, lo: int, hi: int, zero_ok: bool = False) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        v = p.get(field)
        if v is None:
            return "unknown", f"{field} not stated (need {lo}–{hi})"
        if v == 0 and zero_ok:
            return "pass", f"{field}=0 accepted"
        if lo <= v <= hi:
            return "pass", f"{field}={v} within {lo}–{hi}"
        return "fail", f"{field}={fmt_value(field, v)} — required {lo}–{hi}"
    return f

def _is(field: str, want: bool, unknown_as: str = "unknown") -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        v = p.get(field)
        if v is None:
            return unknown_as, f"{field} not stated (expected {'yes' if want else 'no'})"
        if bool(v) == want:
            return "pass", f"{field}={'yes' if v else 'no'}"
        return "fail", f"{field}={'yes' if v else 'no'} — expected {'yes' if want else 'no'}"
    return f

def _mfa_at_least(level: str, soft: bool = False) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    need = MFA_LEVELS.index(level)
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        v = p.get("mfa")
        if v is None:
            return "unknown", f"MFA not stated (expected {level})"
        if MFA_LEVELS.index(v) >= need:
            return "pass", f"mfa={v}"
        return ("warn" if soft else "fail"), f"mfa={v} — expected {level}"
    return f

def _no_expiry(p: Dict[str, Any]) -> Tuple[str, str]:
    v = p.get("max_age_days")
    if v is None:
        return "unknown", "expiry not stated"
    if v == 0:
        return "pass", "no periodic expiry"
    if v >= 365:
        return "warn", f"expires every {v} days — NIST: change only on evidence of compromise"
    return "fail", f"forced rotation every {v} days drives predictable patterns (Summer2025!)"

def _no_composition(p: Dict[str, Any]) -> Tuple[str, str]:
    c = policy_classes(p)
    if p.get("min_classes") is None and not any(p.get(f) for f in
                                                ("require_upper", "require_lower", "require_digit", "require_symbol")):
        return "unknown", "composition rules not stated"
    if c == 0:
        return "pass", "no arbitrary composition rules"
    if c == 1:
        return "warn", "one composition rule imposed"
    return "fail", f"{c} character-class rules imposed — NIST 800-63B rev4 says SHALL NOT"

def _max_len_ok(n: int) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        v = p.get("max_length")
        if v is None:
            return "unknown", f"max length not stated (must allow ≥ {n})"
        if v == 0 or v >= n:
            return "pass", f"max_length={fmt_value('max_length', v)}"
        return "fail", f"max_length={v} truncates passphrases (need ≥ {n})"
    return f

def _throttle(max_attempts: int) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        t, rl = p.get("lockout_threshold"), p.get("rate_limit")
        if t is None and rl is None:
            return "unknown", "no lockout / throttling stated"
        if t and 0 < t <= max_attempts:
            return "pass", f"lockout after {t} attempts"
        if rl:
            return "pass", "rate limiting enabled"
        if t == 0 or t is None:
            return "fail", "unlimited online guessing (no lockout, no throttling)"
        return "fail", f"lockout threshold {t} > {max_attempts}"
    return f

def _storage(min_rank: int) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        if p.get("reversible"):
            return "fail", "passwords stored with reversible encryption"
        h = p.get("hash_algorithm")
        if not h:
            return "unknown", "storage hash not stated"
        key = re.sub(r"[^a-z0-9]", "", h.lower())
        rank = next((r for name, r in sorted(HASH_RANK.items(), key=lambda x: -len(x[0])) if key.startswith(name)), None)
        if rank is None:
            return "unknown", f"unrecognised hash '{h}'"
        if rank >= min_rank:
            return "pass", f"{h} (strength {rank}/5)"
        return "fail", f"{h} is too fast / weak (strength {rank}/5, need {min_rank})"
    return f

def _length_for_mfa(single: int, multi: int) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        v = p.get("min_length")
        if v is None:
            return "unknown", "min length not stated"
        mfa = p.get("mfa")
        need = multi if mfa in ("required", "phishing_resistant") else single
        if v >= need:
            return "pass", f"min_length={v} (≥ {need} for mfa={mfa or 'unknown'})"
        if v >= multi:
            return "warn", f"min_length={v}: password-only use needs ≥ {single}"
        return "fail", f"min_length={v} — need ≥ {need}"
    return f

def _pci_rotation(p: Dict[str, Any]) -> Tuple[str, str]:
    if p.get("mfa") in ("required", "phishing_resistant"):
        return "pass", "MFA in use — 90-day rotation (8.3.9) not required"
    v = p.get("max_age_days")
    if v is None:
        return "unknown", "expiry not stated and MFA not confirmed"
    if 0 < v <= 90:
        return "pass", f"single-factor passwords changed every {v} days"
    return "fail", "single-factor passwords must change ≤ 90 days (or use dynamic risk analysis)"

def _alpha_numeric(p: Dict[str, Any]) -> Tuple[str, str]:
    has_alpha = p.get("require_upper") or p.get("require_lower") or (p.get("min_classes") or 0) >= 2
    has_num = p.get("require_digit") or (p.get("min_classes") or 0) >= 3
    if p.get("min_classes") is None and p.get("require_digit") is None:
        return "unknown", "character requirements not stated"
    if has_alpha and has_num:
        return "pass", "numeric and alphabetic characters required"
    return "fail", "PCI 8.3.6 requires both numeric and alphabetic characters"

def _lock_dur(n: int) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        d = p.get("lockout_duration_min")
        if not p.get("lockout_threshold"):
            return ("unknown" if p.get("lockout_threshold") is None else "fail"), "no lockout configured"
        if d is None:
            return "unknown", "lockout duration not stated"
        if d == 0:
            return "pass", "locked until an administrator unlocks"
        if d >= n:
            return "pass", f"locked for {d} min"
        return "fail", f"lockout of {d} min < {n} min"
    return f

def _no_bad_recovery(p: Dict[str, Any]) -> Tuple[str, str]:
    bad = [k for k in ("hints_allowed", "kba") if p.get(k)]
    if bad:
        return "fail", "uses " + " and ".join("password hints" if b == "hints_allowed" else "security questions"
                                             for b in bad)
    if p.get("hints_allowed") is None and p.get("kba") is None:
        return "unknown", "hints / security questions not stated"
    return "pass", "no hints or knowledge-based recovery"

def _min_age(n: int) -> Callable[[Dict[str, Any]], Tuple[str, str]]:
    def f(p: Dict[str, Any]) -> Tuple[str, str]:
        v = p.get("min_age_days")
        if v is None:
            return "unknown", "minimum age not stated"
        if v >= n:
            return "pass", f"min_age_days={v}"
        if not p.get("history"):
            return "warn", "min_age=0, but no history so cycling is moot"
        return "fail", f"min_age_days={v} lets users cycle through history"
    return f

def _complexity_on(p: Dict[str, Any]) -> Tuple[str, str]:
    c = policy_classes(p)
    if p.get("min_classes") is None and c == 0:
        return "unknown", "complexity not stated"
    if c >= 3:
        return "pass", f"{c} character classes required"
    return "fail", f"only {c} character classes — complexity requires 3"

def _ad_lockout(p: Dict[str, Any]) -> Tuple[str, str]:
    t = p.get("lockout_threshold")
    if t is None:
        return "unknown", "lockout not stated (AD default: 0 = never on older DCs)"
    if t == 0:
        return "fail", "lockout disabled (old AD default) — password spraying is unrestricted"
    if t <= 10:
        return "pass", f"lockout after {t}"
    return "warn", f"lockout after {t} — Microsoft baseline is 10"

STANDARDS: Dict[str, Dict[str, Any]] = {
    "nist": {"name": "NIST SP 800-63B (rev 4)", "controls": [
        _ctl("NIST-1", "Minimum length ≥ 8 (15 if password-only)", "5.1.1.2", "critical", _length_for_mfa(15, 8),
             "min_length 15 (or 8 with MFA)"),
        _ctl("NIST-2", "Allow at least 64 characters", "5.1.1.2", "medium", _max_len_ok(64), "max_length ≥ 64"),
        _ctl("NIST-3", "No composition rules", "5.1.1.2", "medium", _no_composition, "drop class rules"),
        _ctl("NIST-4", "No periodic expiry", "5.1.1.2", "high", _no_expiry, "max_age_days 0"),
        _ctl("NIST-5", "Blocklist of common / expected values", "5.1.1.2", "critical",
             _is("blocklist", True), "enable dictionary / banned list"),
        _ctl("NIST-6", "Screen against compromised corpora", "5.1.1.2", "high",
             _is("breach_screening", True, "warn"), "enable breached-password screening"),
        _ctl("NIST-7", "Allow paste / password managers", "5.1.1.2", "medium", _is("allow_paste", True),
             "allow paste"),
        _ctl("NIST-8", "Accept spaces and Unicode", "5.1.1.2", "low", _is("allow_unicode", True), "allow unicode"),
        _ctl("NIST-9", "No hints or security questions", "5.1.1.2", "high", _no_bad_recovery,
             "remove hints & KBA"),
        _ctl("NIST-10", "Rate-limit failed attempts (≤ 100)", "5.2.2", "high", _throttle(100), "lockout / throttle"),
        _ctl("NIST-11", "Salted, memory-hard / iterated hashing", "5.1.1.2", "critical", _storage(4),
             "argon2id / scrypt / bcrypt / pbkdf2"),
        _ctl("NIST-12", "MFA for AAL2+", "4.2", "high", _mfa_at_least("required", soft=True), "require MFA"),
        _ctl("NIST-13", "Phishing-resistant option for AAL3", "4.3", "low",
             _mfa_at_least("phishing_resistant", soft=True), "offer FIDO2 / passkeys"),
        _ctl("NIST-14", "Reject passwords containing username", "5.1.1.2", "medium",
             _is("username_check", True, "warn"), "context-specific check"),
        _ctl("NIST-15", "Strength meter guidance", "5.1.1.2", "low", _is("strength_meter", True, "warn"),
             "offer feedback"),
    ]},
    "cis": {"name": "CIS Benchmarks / Controls v8", "controls": [
        _ctl("CIS-1.1.1", "Enforce password history ≥ 24", "1.1.1", "medium", _ge("history", 24), "history 24"),
        _ctl("CIS-1.1.2", "Maximum age 1–365 days", "1.1.2", "low", _range("max_age_days", 1, 365),
             "max_age_days 365"),
        _ctl("CIS-1.1.3", "Minimum age ≥ 1 day", "1.1.3", "low", _min_age(1), "min_age_days 1"),
        _ctl("CIS-1.1.4", "Minimum length ≥ 14", "1.1.4", "critical", _ge("min_length", 14), "min_length 14"),
        _ctl("CIS-1.1.5", "Complexity enabled", "1.1.5", "medium", _complexity_on, "complexity 3 classes"),
        _ctl("CIS-1.1.7", "No reversible encryption", "1.1.7", "critical", _is("reversible", False),
             "disable reversible"),
        _ctl("CIS-1.2.1", "Lockout duration ≥ 15 min", "1.2.1", "medium", _lock_dur(15), "duration 15"),
        _ctl("CIS-1.2.2", "Lockout threshold 1–5", "1.2.2", "high", _range("lockout_threshold", 1, 5),
             "threshold 5"),
        _ctl("CIS-1.2.4", "Reset counter ≥ 15 min", "1.2.4", "low", _ge("lockout_window_min", 15),
             "window 15"),
        _ctl("CIS-5.2", "Unique passwords (blocklist)", "Ctl 5.2", "medium", _is("blocklist", True),
             "enable blocklist"),
        _ctl("CIS-6.3", "MFA for externally-exposed apps", "Ctl 6.3", "high", _mfa_at_least("required"),
             "require MFA"),
    ]},
    "pci": {"name": "PCI-DSS v4.0", "controls": [
        _ctl("PCI-8.3.6a", "Minimum length ≥ 12", "8.3.6", "critical", _ge("min_length", 12), "min_length 12"),
        _ctl("PCI-8.3.6b", "Numeric + alphabetic characters", "8.3.6", "high", _alpha_numeric,
             "require digit and letter"),
        _ctl("PCI-8.3.7", "Cannot reuse last 4", "8.3.7", "medium", _ge("history", 4), "history 4"),
        _ctl("PCI-8.3.9", "Change ≤ 90 days if single-factor", "8.3.9", "high", _pci_rotation,
             "MFA or 90-day expiry"),
        _ctl("PCI-8.3.4a", "Lockout after ≤ 10 attempts", "8.3.4", "high", _range("lockout_threshold", 1, 10),
             "threshold 10"),
        _ctl("PCI-8.3.4b", "Lockout ≥ 30 min or admin unlock", "8.3.4", "medium", _lock_dur(30),
             "duration 30"),
        _ctl("PCI-8.4", "MFA into the CDE", "8.4.2", "critical", _mfa_at_least("required"), "require MFA"),
        _ctl("PCI-8.3.2", "Strong cryptography for stored passwords", "8.3.2", "critical", _storage(3),
             "strong hashing"),
    ]},
    "iso": {"name": "ISO/IEC 27001:2022 A.5.17 / 27002", "controls": [
        _ctl("ISO-1", "Adequate minimum length (≥ 8, 12 advised)", "A.5.17", "high", _ge("min_length", 8, 12),
             "min_length 12"),
        _ctl("ISO-2", "Not easily guessed (blocklist)", "A.5.17", "high", _is("blocklist", True), "blocklist"),
        _ctl("ISO-3", "Prevent reuse of recent passwords", "A.5.17", "low", _ge("history", 1, 5), "history 5"),
        _ctl("ISO-4", "Limit unsuccessful log-on attempts", "A.8.5", "high", _throttle(20), "lockout"),
        _ctl("ISO-5", "Secure authentication (MFA where risk demands)", "A.8.5", "medium",
             _mfa_at_least("optional"), "offer MFA"),
        _ctl("ISO-6", "Protected storage", "A.5.17", "critical", _storage(3), "strong hashing"),
        _ctl("ISO-7", "No hints / weak recovery", "A.5.17", "medium", _no_bad_recovery, "remove hints"),
    ]},
    "microsoft": {"name": "Microsoft security baseline / Entra guidance", "controls": [
        _ctl("MS-1", "Minimum length ≥ 14", "baseline", "critical", _ge("min_length", 14), "min_length 14"),
        _ctl("MS-2", "No forced expiry", "guidance", "medium", _no_expiry, "max_age 0"),
        _ctl("MS-3", "Banned password list", "Entra PP", "high", _is("blocklist", True), "banned list"),
        _ctl("MS-4", "MFA for all users", "guidance", "critical", _mfa_at_least("required"), "MFA"),
        _ctl("MS-5", "Lockout threshold ≤ 10", "baseline", "high", _range("lockout_threshold", 1, 10),
             "threshold 10"),
        _ctl("MS-6", "Lockout duration ≥ 15 min", "baseline", "low", _lock_dur(15), "duration 15"),
        _ctl("MS-7", "History ≥ 24", "baseline", "low", _ge("history", 24), "history 24"),
        _ctl("MS-8", "No reversible encryption", "baseline", "critical", _is("reversible", False),
             "disable reversible"),
    ]},
    "google": {"name": "Google Workspace", "controls": [
        _ctl("GWS-1", "Minimum length ≥ 8 (12 recommended)", "admin", "high", _ge("min_length", 8, 12),
             "min_length 12"),
        _ctl("GWS-2", "Allow up to 100 characters", "admin", "low", _max_len_ok(64), "max_length 100"),
        _ctl("GWS-3", "Disallow password reuse", "admin", "low", _ge("history", 1), "history 1+"),
        _ctl("GWS-4", "Enforce 2-Step Verification", "admin", "critical", _mfa_at_least("required"),
             "enforce 2SV"),
        _ctl("GWS-5", "Strong password enforcement", "admin", "medium", _is("blocklist", True), "enforce strong"),
        _ctl("GWS-6", "Expiration 'never' (rely on 2SV)", "admin", "low", _no_expiry, "expiry never"),
        _ctl("GWS-7", "Security keys for admins", "admin", "low",
             _mfa_at_least("phishing_resistant", soft=True), "security keys"),
    ]},
    "ad": {"name": "Active Directory default domain policy", "controls": [
        _ctl("AD-1", "Min length above AD default (7)", "DDP", "high", _ge("min_length", 8, 14), "min_length 14"),
        _ctl("AD-2", "History ≥ 24 (AD default)", "DDP", "low", _ge("history", 24), "history 24"),
        _ctl("AD-3", "Complexity enabled (AD default)", "DDP", "medium", _complexity_on, "complexity"),
        _ctl("AD-4", "Minimum age ≥ 1 (AD default)", "DDP", "low", _min_age(1), "min_age 1"),
        _ctl("AD-5", "Account lockout configured", "DDP", "high", _ad_lockout, "threshold 10"),
        _ctl("AD-6", "No reversible encryption", "DDP", "critical", _is("reversible", False), "disable"),
        _ctl("AD-7", "Max age not shorter than 42 days", "DDP", "low", _range("max_age_days", 42, 3650, True),
             "≥ 42 or never"),
    ]},
}

STANDARD_ALIASES = {"nist": "nist", "800-63b": "nist", "cis": "cis", "pci": "pci", "pcidss": "pci",
                    "pci-dss": "pci", "iso": "iso", "iso27001": "iso", "microsoft": "microsoft", "ms": "microsoft",
                    "entra": "microsoft", "google": "google", "gws": "google", "workspace": "google",
                    "ad": "ad", "activedirectory": "ad"}

def resolve_standards(spec: str) -> List[str]:
    spec = (spec or "all").lower().strip()
    if spec == "all":
        return list(STANDARDS)
    out: List[str] = []
    for part in re.split(r"[,\s]+", spec):
        if not part:
            continue
        key = STANDARD_ALIASES.get(part)
        if not key:
            raise ValueError(f"unknown standard '{part}' (use: {', '.join(STANDARDS)}, all)")
        if key not in out:
            out.append(key)
    return out

def evaluate_standard(p: Dict[str, Any], key: str) -> Dict[str, Any]:
    std = STANDARDS[key]
    results: List[Dict[str, str]] = []
    earned = possible = 0
    counts = Counter()
    for c in std["controls"]:
        try:
            status, detail = c["fn"](p)
        except Exception as e:                    # defensive: never crash on odd input
            status, detail = "unknown", f"evaluation error: {e}"
        w = SEV_WEIGHT[c["severity"]]
        counts[status] += 1
        if status != "unknown":
            possible += w
            earned += w if status == "pass" else (w // 2 if status == "warn" else 0)
        results.append({"id": c["id"], "title": c["title"], "ref": c["ref"], "severity": c["severity"],
                        "status": status, "detail": detail, "fix": c["fix"]})
    coverage = round(100 * earned / possible) if possible else 0
    compliant = counts["fail"] == 0 and counts["unknown"] == 0
    return {"standard": key, "name": std["name"], "results": results, "coverage": coverage,
            "counts": dict(counts), "compliant": compliant,
            "verdict": "COMPLIANT" if compliant else ("NON-COMPLIANT" if counts["fail"] else "INCOMPLETE")}

# ── Overall strength score ───────────────────────────────────

def _length_points(n: Optional[int]) -> int:
    if not n:
        return 0
    table_ = [(16, 25), (14, 22), (12, 18), (10, 13), (8, 8), (7, 4)]
    return next((pts for lim, pts in table_ if n >= lim), 0)

def policy_keyspace_bits(p: Dict[str, Any]) -> float:
    """Theoretical bits of the weakest *compliant* password (uniform random upper bound)."""
    n = p.get("min_length") or 0
    classes = policy_classes(p)
    pool = {0: 26, 1: 26, 2: 52, 3: 62, 4: 94}.get(classes, 26)
    return round(n * math.log2(pool), 1) if n else 0.0

def policy_realistic_bits(p: Dict[str, Any]) -> float:
    """Rough human-chosen guess resistance: NIST-style per-char estimates, plus credit for blocklists."""
    n = p.get("min_length") or 0
    if not n:
        return 0.0
    bits = 4.0
    for i in range(2, n + 1):
        bits += 2.0 if i <= 8 else (1.5 if i <= 20 else 1.0)
    if policy_classes(p) >= 3:
        bits += 3
    if p.get("blocklist"):
        bits += 6
    if p.get("breach_screening"):
        bits += 4
    return round(bits, 1)

def score_policy(p: Dict[str, Any]) -> Dict[str, Any]:
    parts: Dict[str, int] = {}
    parts["length"] = _length_points(p.get("min_length"))
    parts["mfa"] = {"none": 0, "optional": 5, "required": 15, "phishing_resistant": 20}.get(p.get("mfa") or "", 0)
    parts["blocklist"] = 10 if p.get("blocklist") else 0
    parts["breach"] = 8 if p.get("breach_screening") else 0
    t = p.get("lockout_threshold")
    parts["throttle"] = 8 if (t and t <= 10) or p.get("rate_limit") else (4 if t and t <= 100 else 0)
    st, _ = _storage(1)(p)
    h = re.sub(r"[^a-z0-9]", "", (p.get("hash_algorithm") or "").lower())
    rank = next((r for name, r in sorted(HASH_RANK.items(), key=lambda x: -len(x[0])) if h.startswith(name)), 0) if h else 0
    parts["storage"] = 0 if p.get("reversible") else rank * 2
    hist = p.get("history") or 0
    parts["history"] = min(5, hist)
    age = p.get("max_age_days")
    parts["expiry"] = 0 if age is None else (5 if age == 0 or age >= 365 else (1 if age < 90 else 3))
    ml = p.get("max_length")
    parts["max_length"] = 3 if ml is not None and (ml == 0 or ml >= 64) else 0
    parts["usability"] = (3 if p.get("allow_paste") else 0) + (2 if p.get("allow_unicode") else 0)
    parts["context"] = 3 if p.get("username_check") else 0
    parts["composition"] = 2 if policy_classes(p) >= 3 and (p.get("min_length") or 0) < 12 else 0
    penalty = 0
    if p.get("hints_allowed"):
        penalty += 5
    if p.get("kba"):
        penalty += 5
    if p.get("reversible"):
        penalty += 15
    if p.get("min_length") is not None and p["min_length"] < 8:
        penalty += 10
    raw = sum(parts.values()) - penalty
    score = max(0, min(100, raw))
    stated = policy_stated(p)
    return {"score": score, "grade": letter_grade(score), "parts": parts, "penalty": penalty,
            "keyspace_bits": policy_keyspace_bits(p), "realistic_bits": policy_realistic_bits(p),
            "stated": stated, "total_fields": len(POLICY_FIELDS), "issues": validate_policy(p)}

def letter_grade(score: float) -> str:
    for lim, g in ((90, "A+"), (80, "A"), (70, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= lim:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))

def full_policy_report(p: Dict[str, Any], standards: List[str]) -> Dict[str, Any]:
    return {"tool": "OPolicy", "version": __version__, "generated": stamp(),
            "policy": {k: v for k, v in p.items()}, "score": score_policy(p),
            "standards": [evaluate_standard(p, s) for s in standards],
            "recommendations": recommendations(p)}

def recommendations(p: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Prioritised plain-language actions (priority, text)."""
    r: List[Tuple[str, str]] = []
    if p.get("reversible"):
        r.append(("critical", "Disable reversible password encryption immediately and force a reset."))
    ml = p.get("min_length")
    if ml is None or ml < 12:
        r.append(("critical" if (ml or 0) < 8 else "high",
                  f"Raise minimum length to 14+ (15 for password-only accounts); currently {fmt_value('min_length', ml)}."))
    if p.get("mfa") in (None, "none", "optional"):
        r.append(("critical", "Enforce MFA for all users; prefer phishing-resistant FIDO2 / passkeys for admins."))
    if not p.get("blocklist"):
        r.append(("high", "Enable a banned-password / dictionary check including company and product names."))
    if not p.get("breach_screening"):
        r.append(("high", "Screen new passwords against an offline corpus of breached passwords."))
    t = p.get("lockout_threshold")
    if not t and not p.get("rate_limit"):
        r.append(("high", "Configure lockout (≈10 attempts / 15 min) or progressive throttling."))
    elif t and t > 10:
        r.append(("medium", f"Lower the lockout threshold from {t} to 10 or fewer."))
    age = p.get("max_age_days")
    if age and age < 365:
        r.append(("medium", f"Remove forced {age}-day expiry (change on compromise) once MFA + screening exist."))
    if p.get("max_length") and p["max_length"] < 64:
        r.append(("medium", f"Allow at least 64 characters (currently {p['max_length']}) so passphrases fit."))
    if policy_classes(p) >= 3 and (ml or 0) >= 14:
        r.append(("low", "With length ≥ 14 and a blocklist, composition rules add friction without real strength."))
    if p.get("hints_allowed") or p.get("kba"):
        r.append(("high", "Remove password hints and security questions from recovery flows."))
    if p.get("allow_paste") is False:
        r.append(("medium", "Allow paste so password managers work."))
    if (p.get("history") or 0) < 5:
        r.append(("low", "Remember at least 5 (PCI: 4, CIS: 24) previous passwords."))
    if p.get("history") and not p.get("min_age_days"):
        r.append(("low", "Set minimum age to 1 day so history cannot be cycled."))
    h = p.get("hash_algorithm")
    if not h:
        r.append(("medium", "Document the storage hash; use argon2id, scrypt, bcrypt or PBKDF2 (≥600k iters)."))
    elif _storage(4)(p)[0] == "fail":
        r.append(("high", f"Migrate storage from {h} to argon2id / yescrypt / bcrypt."))
    if not p.get("username_check"):
        r.append(("low", "Reject passwords containing the username, email or display name."))
    for i in validate_policy(p):
        r.append(("medium", f"Fix inconsistency: {i}."))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    r.sort(key=lambda x: order[x[0]])
    return r
