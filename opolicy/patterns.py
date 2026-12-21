

from __future__ import annotations
from .deps import Dict, List, Optional, Tuple, math, re
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# PATTERN LIBRARY (offline — no breach APIs)
# ═══════════════════════════════════════════════════════════════

COMMON_WORDS = [
    "password", "passw0rd", "admin", "administrator", "welcome", "letmein", "qwerty", "dragon", "monkey",
    "master", "shadow", "sunshine", "princess", "football", "baseball", "soccer", "hockey", "michael",
    "superman", "batman", "trustno1", "iloveyou", "love", "secret", "changeme", "default", "guest", "root",
    "login", "access", "hello", "freedom", "whatever", "starwars", "pokemon", "charlie", "jordan", "jennifer",
    "hunter", "ranger", "buster", "tigger", "summer", "winter", "spring", "autumn", "fall", "january",
    "february", "march", "april", "june", "july", "august", "september", "october", "november", "december",
    "monday", "friday", "sunday", "company", "office", "computer", "internet", "service", "support", "test",
    "testing", "temp", "user", "demo", "system", "server", "oracle", "cisco", "linux", "windows", "apple",
    "google", "facebook", "pass", "abc", "flower", "cookie", "chocolate", "pepper", "ginger", "orange",
    "banana", "cheese", "killer", "matrix", "mustang", "ferrari", "corvette", "liverpool", "chelsea",
    "arsenal", "barcelona", "madrid", "yankees", "lakers", "cowboys", "eagles", "angel", "baby", "family",
    "jesus", "god", "allah", "blessed", "happy", "lucky", "money", "power", "nothing", "zxcvbnm", "asdfgh",
    "abcdef", "abcd", "qazwsx", "passport", "secure", "security", "private", "network", "wifi", "manager",
]
_COMMON_SET = set(COMMON_WORDS)

TOP_PASSWORDS = {
    "123456", "123456789", "12345678", "12345", "1234567", "1234567890", "111111", "000000", "123123",
    "password", "password1", "password123", "qwerty", "qwerty123", "abc123", "iloveyou", "admin", "admin123",
    "welcome", "welcome1", "letmein", "monkey", "dragon", "1q2w3e4r", "1qaz2wsx", "qwertyuiop", "654321",
    "666666", "121212", "football", "baseball", "sunshine", "princess", "trustno1", "superman", "p@ssw0rd",
    "passw0rd", "changeme", "zaq12wsx", "asdfghjkl", "q1w2e3r4", "aa123456", "987654321", "7777777",
    "test", "test123", "root", "toor", "guest", "default", "master", "login", "secret", "Password1",
    "Password123", "Welcome1", "Welcome123", "P@ssw0rd", "Passw0rd", "Qwerty123", "Admin123",
}
_TOP_LOWER = {x.lower() for x in TOP_PASSWORDS}

SEASONS = ["spring", "summer", "autumn", "fall", "winter"]
MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september",
          "october", "november", "december", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep",
          "sept", "oct", "nov", "dec"]
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]

KEYBOARD_ROWS = [
    "`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./",       # US QWERTY
    "azertyuiop", "qsdfghjklm", "wxcvbn",                                # AZERTY
    "qwertzuiopü", "yxcvbnm",                                            # QWERTZ
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/", "zaq1xsw2cde3vfr4bgt5",  # column walks
    "!@#$%^&*()_+", "0987654321", "7894561230", "147258369", "159357",    # keypad / shifted
]

LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s",
                      "7": "t", "+": "t", "8": "b", "9": "g", "2": "z", "|": "l", "(": "c"})

_YEAR_RE = re.compile(r"(19[5-9]\d|20[0-3]\d)")
_DATE_RES = [
    re.compile(r"(0[1-9]|[12]\d|3[01])[-/.]?(0[1-9]|1[0-2])[-/.]?(19|20)?\d\d"),      # ddmm(yy)yy
    re.compile(r"(0[1-9]|1[0-2])[-/.]?(0[1-9]|[12]\d|3[01])[-/.]?(19|20)?\d\d"),      # mmdd(yy)yy
    re.compile(r"(19|20)\d\d[-/.]?(0[1-9]|1[0-2])[-/.]?(0[1-9]|[12]\d|3[01])"),       # yyyymmdd
]
_HASH_RES = [
    re.compile(r"^[a-fA-F0-9]{32}$"), re.compile(r"^[a-fA-F0-9]{40}$"), re.compile(r"^[a-fA-F0-9]{64}$"),
    re.compile(r"^[a-fA-F0-9]{128}$"), re.compile(r"^\$(1|2[abxy]?|5|6|y|7|argon2(id|i|d)?|pbkdf2[\w-]*|scrypt)\$"),
    re.compile(r"^[A-Za-z0-9+/]{27}=$"), re.compile(r"^\{(SSHA|SHA|MD5|SMD5)\}", re.I),
    re.compile(r"^[^:]+:\d+:[a-fA-F0-9]{32}:[a-fA-F0-9]{32}:::"),
]

def looks_like_hash(s: str) -> bool:
    return any(r.search(s) for r in _HASH_RES)

def char_classes(pw: str) -> Dict[str, bool]:
    return {"upper": any(c.isupper() for c in pw), "lower": any(c.islower() for c in pw),
            "digit": any(c.isdigit() for c in pw),
            "symbol": any(not c.isalnum() and not c.isspace() for c in pw),
            "space": any(c.isspace() for c in pw), "unicode": any(ord(c) > 127 for c in pw)}

def charset_label(pw: str) -> str:
    cl = char_classes(pw)
    parts = [n for n in ("upper", "lower", "digit", "symbol") if cl[n]]
    return "+".join(parts) if parts else "other"

def mask_of(pw: str) -> str:
    """Hashcat-style structural mask, e.g. ?u?l?l?l?d?d?s."""
    out = []
    for c in pw:
        out.append("?u" if c.isupper() else "?l" if c.islower() else "?d" if c.isdigit() else "?s")
    return "".join(out)

def shape_of(pw: str) -> str:
    """Compressed shape, e.g. Ullll dd s → U L4 D2 S1 → 'UL4D2S'."""
    if not pw:
        return ""
    def cls(c: str) -> str:
        return "U" if c.isupper() else "L" if c.islower() else "D" if c.isdigit() else "S"
    out, prev, n = [], cls(pw[0]), 0
    for c in pw:
        k = cls(c)
        if k == prev:
            n += 1
        else:
            out.append(prev + (str(n) if n > 1 else "")); prev, n = k, 1
    out.append(prev + (str(n) if n > 1 else ""))
    return "".join(out)

def charset_entropy(pw: str) -> float:
    cl = char_classes(pw)
    pool = (26 if cl["upper"] else 0) + (26 if cl["lower"] else 0) + (10 if cl["digit"] else 0) \
        + (33 if cl["symbol"] else 0) + (1 if cl["space"] else 0) + (100 if cl["unicode"] else 0)
    return round(len(pw) * math.log2(pool), 1) if pool and pw else 0.0

def find_keyboard_walk(pw: str, min_run: int = 4) -> Optional[str]:
    low = pw.lower()
    best = ""
    for row in KEYBOARD_ROWS:
        for seq in (row, row[::-1]):
            for i in range(len(seq) - min_run + 1):
                L = min_run
                while i + L <= len(seq) and seq[i:i + L] in low:
                    if L > len(best):
                        best = seq[i:i + L]
                    L += 1
    return best or None

def find_sequence(pw: str, min_run: int = 4) -> Optional[str]:
    """Monotonic +1/-1 runs in code points (abcd, 4321)."""
    if len(pw) < min_run:
        return None
    best = ""
    for step in (1, -1):
        run = pw[0]
        for a, b in zip(pw, pw[1:]):
            if ord(b) - ord(a) == step and (a.isalnum() and b.isalnum()):
                run += b
            else:
                if len(run) > len(best):
                    best = run
                run = b
        if len(run) > len(best):
            best = run
    return best if len(best) >= min_run else None

def find_repeat(pw: str, min_run: int = 3) -> Optional[str]:
    m = re.search(r"(.)\1{%d,}" % (min_run - 1), pw)
    if m:
        return m.group(0)
    m = re.search(r"(.{2,})\1+", pw)
    if m and len(m.group(0)) >= 4:
        return m.group(0)
    return None

def max_repeat_run(pw: str) -> int:
    best = run = 1 if pw else 0
    for a, b in zip(pw, pw[1:]):
        run = run + 1 if a == b else 1
        best = max(best, run)
    return best

def find_date(pw: str) -> Optional[str]:
    for r in _DATE_RES:
        m = r.search(pw)
        if m and len(m.group(0)) >= 6:
            return m.group(0)
    m = _YEAR_RE.search(pw)
    return m.group(0) if m else None

def deleet(pw: str) -> str:
    return pw.lower().translate(LEET)

def find_dictionary(pw: str, extra: Optional[List[str]] = None) -> Tuple[Optional[str], bool]:
    """Return (word, via_leet). Longest built-in / extra word contained in pw."""
    low = pw.lower()
    words = list(_COMMON_SET) + [w.lower() for w in (extra or []) if len(w) >= 3]
    best: Optional[str] = None
    leet = False
    for w in words:
        if len(w) >= 4 and w in low and (best is None or len(w) > len(best)):
            best, leet = w, False
    dl = deleet(pw)
    if dl != low:
        for w in words:
            if len(w) >= 4 and w in dl and w not in low and (best is None or len(w) > len(best)):
                best, leet = w, True
    return best, leet

def strip_affixes(pw: str) -> str:
    """Base word: drop leading/trailing digits and symbols, lowercase, de-leet."""
    core = re.sub(r"^[\d\W_]+|[\d\W_]+$", "", pw)
    return deleet(core) if core else ""

# ── Breach-pattern detector ──────────────────────────────────

def _company_words() -> List[str]:
    raw = CONFIG.get("company_words", "") or ""
    return [w.strip().lower() for w in re.split(r"[,\s]+", raw) if len(w.strip()) >= 3]

BREACH_RULES: List[Tuple[str, str, str]] = [
    # id, severity, description
    ("TOP_LIST",      "critical", "exact match of a top-breached password"),
    ("SEASON_YEAR",   "critical", "season + year (Summer2024!) — classic rotation pattern"),
    ("MONTH_YEAR",    "high",     "month + year (March2025)"),
    ("COMPANY_YEAR",  "critical", "company / org name + digits (Acme2025!)"),
    ("WORD_DIGITS_SYM", "high",   "Capitalised word + digits + symbol (Name123!)"),
    ("WORD_DIGITS",   "high",     "word followed by digits (monkey99)"),
    ("KEYBOARD",      "high",     "keyboard walk (qwerty, 1qaz2wsx, asdf)"),
    ("LEET_COMMON",   "high",     "leetspeak of a common word (P@ssw0rd)"),
    ("COMMON_WORD",   "medium",   "contains a common dictionary word"),
    ("DIGITS_ONLY",   "high",     "digits only (PIN / phone / date)"),
    ("DATE",          "medium",   "contains a date or birth year"),
    ("REPEAT",        "medium",   "repeated characters or chunks (aaaa, abcabc)"),
    ("SEQUENCE",      "medium",   "alphabetic / numeric sequence (abcd, 6789)"),
    ("DAY_NAME",      "medium",   "weekday name + digits"),
    ("LOVE",          "medium",   "love / iloveyou phrase"),
    ("DEFAULT_CRED",  "critical", "vendor default / placeholder (changeme, welcome1, admin)"),
    ("SHORT",         "high",     "shorter than 8 characters"),
    ("INCREMENT",     "medium",   "ends with a small counter (…1, …01, …2) typical of forced rotation"),
]
_RULE_SEV = {r[0]: r[1] for r in BREACH_RULES}
_RULE_DESC = {r[0]: r[2] for r in BREACH_RULES}

def breach_patterns(pw: str, company: Optional[List[str]] = None) -> List[str]:
    """Return rule ids matched by pw (offline heuristics only)."""
    hits: List[str] = []
    low = pw.lower()
    dl = deleet(pw)
    company = company if company is not None else _company_words()
    if low in _TOP_LOWER or dl in _TOP_LOWER:
        hits.append("TOP_LIST")
    base = strip_affixes(pw)
    if any(re.fullmatch(rf"{s}[\W_]*('?\d{{2}}|\d{{4}})[\W_]*", dl) for s in SEASONS) or \
            any(re.search(rf"{s}[\W_]*(\d{{2}}|\d{{4}})", dl) for s in SEASONS):
        hits.append("SEASON_YEAR")
    if any(re.search(rf"{m}[\W_]*(\d{{2}}|\d{{4}})", dl) for m in MONTHS if len(m) >= 4):
        hits.append("MONTH_YEAR")
    if company and any(c in dl or c in low for c in company) and re.search(r"\d", pw):
        hits.append("COMPANY_YEAR")
    if re.fullmatch(r"[A-Z][a-z]{2,}\d{1,4}[^A-Za-z0-9]{1,3}", pw):
        hits.append("WORD_DIGITS_SYM")
    elif re.fullmatch(r"[A-Za-z]{3,}\d{1,4}", pw):
        hits.append("WORD_DIGITS")
    kw = find_keyboard_walk(pw)
    if kw:
        hits.append("KEYBOARD")
    word, via_leet = find_dictionary(pw, company)
    if word and via_leet:
        hits.append("LEET_COMMON")
    elif word:
        hits.append("COMMON_WORD")
    if pw.isdigit():
        hits.append("DIGITS_ONLY")
    if not pw.isdigit() and find_date(pw):
        hits.append("DATE")
    if find_repeat(pw):
        hits.append("REPEAT")
    if find_sequence(pw) and not kw:
        hits.append("SEQUENCE")
    if any(d in low for d in DAYS) and re.search(r"\d", pw):
        hits.append("DAY_NAME")
    if "love" in dl:
        hits.append("LOVE")
    if base in ("changeme", "welcome", "admin", "default", "password", "letmein", "temp", "guest", "test",
                "root", "pass", "qwerty", "secret") and len(pw) <= 14:
        hits.append("DEFAULT_CRED")
    if len(pw) < 8:
        hits.append("SHORT")
    if re.search(r"[A-Za-z!@#$%&*](0?[1-9])$", pw) and base and len(base) >= 4:
        hits.append("INCREMENT")
    return hits

def risk_from_hits(hits: List[str]) -> str:
    sevs = {_RULE_SEV[h] for h in hits}
    for s in ("critical", "high", "medium"):
        if s in sevs:
            return s
    return "low"
