

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, re

# ═══════════════════════════════════════════════════════════════
# POLICY MODEL
# ═══════════════════════════════════════════════════════════════
#
# A policy is a plain dict. Unknown / unstated values are None so
# the standards engine can distinguish "not configured" from "off".

MFA_LEVELS = ["none", "optional", "required", "phishing_resistant"]
HASH_RANK = {"plaintext": 0, "reversible": 0, "md5": 1, "sha1": 1, "ntlm": 1,
             "sha256": 2, "sha512": 2, "sha512crypt": 3, "pbkdf2": 4,
             "bcrypt": 4, "scrypt": 5, "yescrypt": 5, "argon2": 5, "argon2id": 5}

# field -> (type, label, description)
POLICY_FIELDS: Dict[str, Tuple[str, str, str]] = {
    "min_length":          ("int",  "Minimum length",          "minimum characters required"),
    "max_length":          ("int",  "Maximum length",          "longest accepted secret (0 = unlimited)"),
    "require_upper":       ("bool", "Require uppercase",       "at least one A-Z"),
    "require_lower":       ("bool", "Require lowercase",       "at least one a-z"),
    "require_digit":       ("bool", "Require digit",           "at least one 0-9"),
    "require_symbol":      ("bool", "Require symbol",          "at least one special character"),
    "min_classes":         ("int",  "Min character classes",   "how many of upper/lower/digit/symbol (0-4)"),
    "max_repeat":          ("int",  "Max repeated chars",      "identical consecutive chars allowed (0 = off)"),
    "max_sequence":        ("int",  "Max sequence length",     "monotonic sequences like abcd/1234 (0 = off)"),
    "history":             ("int",  "Password history",        "previous passwords remembered"),
    "max_age_days":        ("int",  "Maximum age (days)",      "forced expiry (0 = never)"),
    "min_age_days":        ("int",  "Minimum age (days)",      "days before a change is allowed"),
    "lockout_threshold":   ("int",  "Lockout threshold",       "failed attempts before lock (0 = never)"),
    "lockout_duration_min":("int",  "Lockout duration (min)",  "minutes the account stays locked"),
    "lockout_window_min":  ("int",  "Lockout reset window",    "minutes before counter resets"),
    "mfa":                 ("enum", "MFA",                     "none/optional/required/phishing_resistant"),
    "blocklist":           ("bool", "Blocklist / dictionary",  "reject common & context-specific words"),
    "breach_screening":    ("bool", "Breach screening",        "reject known-compromised passwords (local corpus)"),
    "username_check":      ("bool", "Username check",          "reject passwords containing the username"),
    "allow_paste":         ("bool", "Allow paste",             "password managers can paste"),
    "allow_unicode":       ("bool", "Allow Unicode / spaces",  "all printable chars incl. space accepted"),
    "hints_allowed":       ("bool", "Password hints",          "unauthenticated hints stored"),
    "kba":                 ("bool", "Security questions",      "knowledge-based authentication"),
    "reversible":          ("bool", "Reversible encryption",   "passwords stored reversibly"),
    "hash_algorithm":      ("str",  "Storage hash",            "e.g. argon2id, bcrypt, pbkdf2, sha512crypt"),
    "strength_meter":      ("bool", "Strength meter",          "users shown feedback while choosing"),
    "rate_limit":          ("bool", "Throttling",              "online guessing is rate-limited"),
    "admin_min_length":    ("int",  "Admin min length",        "minimum length for privileged accounts"),
}

INT_LIMITS: Dict[str, Tuple[int, int]] = {
    "min_length": (0, 256), "max_length": (0, 4096), "min_classes": (0, 4),
    "max_repeat": (0, 64), "max_sequence": (0, 64), "history": (0, 1024),
    "max_age_days": (0, 3650), "min_age_days": (0, 998), "lockout_threshold": (0, 999),
    "lockout_duration_min": (0, 99999), "lockout_window_min": (0, 99999),
    "admin_min_length": (0, 256),
}

def empty_policy(name: str = "policy") -> Dict[str, Any]:
    p: Dict[str, Any] = {k: None for k in POLICY_FIELDS}
    p["_name"] = name
    return p

def _to_bool(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("1", "true", "yes", "y", "on", "enabled", "enable", "required", "require"):
            return True
        if s in ("0", "false", "no", "n", "off", "disabled", "disable", "none"):
            return False
    return None

def _to_int(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return int(v)
    if isinstance(v, str):
        m = re.search(r"-?\d+", v)
        if m:
            return int(m.group())
        if v.strip().lower() in ("never", "unlimited", "none", "off"):
            return 0
    return None

def _to_mfa(v: Any) -> Optional[str]:
    if v is None:
        return None
    if isinstance(v, bool):
        return "required" if v else "none"
    s = str(v).strip().lower().replace("-", "_").replace(" ", "_")
    if s in MFA_LEVELS:
        return s
    if any(k in s for k in ("fido", "webauthn", "passkey", "phishing", "smartcard", "piv")):
        return "phishing_resistant"
    if s in ("true", "yes", "on", "enforced", "mandatory", "enabled", "totp", "otp", "2fa"):
        return "required"
    if s in ("opt", "opt_in", "optional", "voluntary", "allowed"):
        return "optional"
    if s in ("false", "no", "off", "disabled"):
        return "none"
    return None

def coerce_field(key: str, value: Any) -> Any:
    """Coerce a raw value into the field's canonical type (None if impossible)."""
    if key not in POLICY_FIELDS:
        return None
    kind = POLICY_FIELDS[key][0]
    if kind == "int":
        iv = _to_int(value)
        if iv is None:
            return None
        lo, hi = INT_LIMITS.get(key, (0, 100000))
        return max(lo, min(hi, iv))
    if kind == "bool":
        return _to_bool(value)
    if kind == "enum":
        return _to_mfa(value)
    s = str(value).strip().lower() if value is not None else None
    return s or None

def normalize_policy(raw: Dict[str, Any], name: str = "policy") -> Dict[str, Any]:
    """Map arbitrary keys (aliases) onto the canonical schema."""
    p = empty_policy(raw.get("_name") or raw.get("name") or name)
    for k, v in raw.items():
        key = resolve_alias(str(k))
        if key:
            cv = coerce_field(key, v)
            if cv is not None:
                p[key] = cv
    derive_classes(p)
    return p

def derive_classes(p: Dict[str, Any]) -> None:
    """Fill min_classes from explicit requirements when not stated."""
    flags = [p.get(f) for f in ("require_upper", "require_lower", "require_digit", "require_symbol")]
    req = sum(1 for f in flags if f)
    if p.get("min_classes") is None and any(f is not None for f in flags):
        p["min_classes"] = req
    elif p.get("min_classes") is not None and req > p["min_classes"]:
        p["min_classes"] = req

def policy_classes(p: Dict[str, Any]) -> int:
    flags = sum(1 for f in ("require_upper", "require_lower", "require_digit", "require_symbol") if p.get(f))
    return max(flags, p.get("min_classes") or 0)

def policy_stated(p: Dict[str, Any]) -> int:
    return sum(1 for k in POLICY_FIELDS if p.get(k) is not None)

def fmt_value(key: str, v: Any) -> str:
    if v is None:
        return "—"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if key in ("max_age_days", "lockout_threshold", "max_length", "max_repeat", "max_sequence") and v == 0:
        return "0 (off)"
    return str(v)

# ── Alias table ──────────────────────────────────────────────

_ALIASES: Dict[str, str] = {}

def _alias(field: str, *names: str) -> None:
    for n in names:
        _ALIASES[re.sub(r"[^a-z0-9]", "", n.lower())] = field

_alias("min_length", "min_length", "minlen", "minimumlength", "minimumpasswordlength", "minpasswordlength",
       "passwordminlength", "minimumpasswordsize", "length", "minchars", "minlength", "minimum_length",
       "pass_min_len", "minimumpasswordlength")
_alias("max_length", "max_length", "maxlen", "maximumlength", "maxlength", "maxpasswordlength")
_alias("require_upper", "require_upper", "requireuppercasecharacters", "uppercase", "upper", "requireuppercase",
       "upperCase")
_alias("require_lower", "require_lower", "requirelowercasecharacters", "lowercase", "lower", "requirelowercase",
       "lowerCase")
_alias("require_digit", "require_digit", "requirenumbers", "digits", "digit", "number", "numbers",
       "requiredigit", "requirenumber")
_alias("require_symbol", "require_symbol", "requiresymbols", "symbols", "symbol", "special", "specialchars",
       "specialcharacters", "requiresymbol", "requirespecial", "specialChars")
_alias("min_classes", "min_classes", "minclass", "minclasses", "complexity", "characterclasses")
_alias("max_repeat", "max_repeat", "maxrepeat", "maxrepeatedchars", "repeat")
_alias("max_sequence", "max_sequence", "maxsequence", "maxseq")
_alias("history", "history", "remember", "passwordhistorysize", "passwordreuseprevention", "historycount",
       "enforcepasswordhistory", "passwordhistory", "historysize", "reuse", "previous")
_alias("max_age_days", "max_age_days", "maxage", "maximumpasswordage", "maxpasswordage", "maxpwage",
       "expiry", "expiration", "expirydays", "pass_max_days", "forceexpiredpasswordchange", "passwordexpiry",
       "maxpasswordagedays", "expiredays", "maxpasswordageindays", "maximumpasswordageindays", "expires")
_alias("min_age_days", "min_age_days", "minage", "minimumpasswordage", "minpasswordage", "minpwage",
       "pass_min_days", "minimumpasswordagedays", "minagedays")
_alias("lockout_threshold", "lockout_threshold", "lockoutbadcount", "accountlockoutthreshold", "deny",
       "maxattempts", "maxfailures", "lockoutthreshold", "lockout", "failedattempts", "maxloginfailures",
       "maxfailedattempts", "attempts")
_alias("lockout_duration_min", "lockout_duration_min", "lockoutduration", "accountlockoutduration",
       "unlocktime", "lockoutdurationminutes", "lockouttime")
_alias("lockout_window_min", "lockout_window_min", "resetlockoutcount", "resetaccountlockoutcounterafter",
       "failinterval", "lockoutobservationwindow", "observationwindow", "resetwindow", "lockoutwindow")
_alias("mfa", "mfa", "2fa", "twofactor", "multifactor", "otp", "totp", "mfarequired", "requiremfa")
_alias("blocklist", "blocklist", "blacklist", "denylist", "dictcheck", "dictionary", "dictionarycheck",
       "bannedpasswords", "bannedpasswordlist", "notcommon", "passwordblacklist", "custombannedpasswords")
_alias("breach_screening", "breach_screening", "breachcheck", "breached", "compromisedcheck",
       "leakedpasswordcheck", "hibp", "breachedpasswords", "compromised")
_alias("username_check", "username_check", "usercheck", "notusername", "notcontainusername",
       "notusernameoremail", "usernamecheck", "notemail")
_alias("allow_paste", "allow_paste", "paste", "allowpaste", "pasteallowed")
_alias("allow_unicode", "allow_unicode", "unicode", "allowunicode", "allowspaces", "spaces")
_alias("hints_allowed", "hints_allowed", "hints", "passwordhint", "hint", "allowhints")
_alias("kba", "kba", "securityquestions", "securityquestion", "recoveryquestion", "secretquestion")
_alias("reversible", "reversible", "cleartextpassword", "reversibleencryption", "storepasswordsusingreversibleencryption")
_alias("hash_algorithm", "hash_algorithm", "hash", "hashalgorithm", "hashing", "encryptmethod",
       "passwordhash", "hashalgo", "storage")
_alias("strength_meter", "strength_meter", "strengthmeter", "meter", "feedback")
_alias("rate_limit", "rate_limit", "ratelimit", "throttle", "throttling", "ratelimiting")
_alias("admin_min_length", "admin_min_length", "adminminlength", "privilegedminlength", "adminlength")

def resolve_alias(key: str) -> Optional[str]:
    return _ALIASES.get(re.sub(r"[^a-z0-9]", "", key.lower()))

def validate_policy(p: Dict[str, Any]) -> List[str]:
    """Return a list of logical inconsistencies inside a policy."""
    issues: List[str] = []
    mn, mx = p.get("min_length"), p.get("max_length")
    if mn is not None and mx and mx < mn:
        issues.append(f"max_length ({mx}) is smaller than min_length ({mn}) — no password can satisfy it")
    if p.get("min_age_days") and p.get("max_age_days") and p["min_age_days"] >= p["max_age_days"]:
        issues.append("min_age_days ≥ max_age_days — users can never change their password in time")
    if p.get("history") and not p.get("min_age_days") and p.get("max_age_days"):
        issues.append("history without a minimum age can be bypassed by cycling passwords quickly")
    if (p.get("lockout_threshold") and p.get("lockout_window_min") and p.get("lockout_duration_min") is not None
            and p["lockout_duration_min"] and p["lockout_duration_min"] < p["lockout_window_min"]):
        issues.append("lockout_duration is shorter than the reset window (Windows rejects this combination)")
    if (p.get("min_classes") or 0) > 4:
        issues.append("min_classes cannot exceed 4")
    if p.get("admin_min_length") and p.get("min_length") and p["admin_min_length"] < p["min_length"]:
        issues.append("admin_min_length is lower than the regular min_length")
    return issues
