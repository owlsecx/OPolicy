

from __future__ import annotations
from .deps import Any, Callable, Dict, List, Optional, Path, Tuple, json, re, sys
from .policy_model import POLICY_FIELDS, _to_bool, _to_int, coerce_field, derive_classes, empty_policy, policy_stated, resolve_alias, validate_policy

# ═══════════════════════════════════════════════════════════════
# MODULE — POLICY PARSER
# ═══════════════════════════════════════════════════════════════

def _flatten(obj: Any, prefix: str = "") -> Dict[str, Any]:
    """Flatten nested JSON (e.g. {"PasswordPolicy": {...}}) into leaf keys."""
    out: Dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, dict):
                out.update(_flatten(v, f"{prefix}{k}."))
            else:
                out[str(k)] = v
                out[f"{prefix}{k}"] = v
    return out

def parse_json_policy(text: str) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    try:
        data = json.loads(text)
    except ValueError:
        return None, []
    if not isinstance(data, dict):
        return None, ["JSON root is not an object"]
    flat = _flatten(data)
    p = empty_policy(str(data.get("_name") or data.get("name") or "json-policy"))
    used: List[str] = []
    for k, v in flat.items():
        leaf = k.split(".")[-1]
        key = resolve_alias(leaf)
        if not key:
            continue
        # AWS IAM "HardExpiry" etc are not mapped; ExpirePasswords is a bool → leave max_age
        cv = coerce_field(key, v)
        if cv is not None and p.get(key) is None:
            p[key] = cv
            used.append(f"{leaf} → {key}")
    # Keycloak realm export carries the policy as a string
    kc = flat.get("passwordPolicy")
    if isinstance(kc, str) and kc.strip():
        kp, kused = parse_keycloak(kc)
        for k2, v2 in kp.items():
            if k2 in POLICY_FIELDS and v2 is not None and p.get(k2) is None:
                p[k2] = v2
        used.extend(kused)
    derive_classes(p)
    return p, used

_KC_RE = re.compile(r"([A-Za-z]+)\s*\(([^)]*)\)")

def looks_keycloak(text: str) -> bool:
    t = text.strip()
    hits = _KC_RE.findall(t)
    return bool(hits) and len(hits) >= 1 and bool(re.fullmatch(
        r"\s*[A-Za-z]+\s*\([^)]*\)(\s+and\s+[A-Za-z]+\s*\([^)]*\))*\s*", t))

def parse_keycloak(text: str) -> Tuple[Dict[str, Any], List[str]]:
    p = empty_policy("keycloak-policy")
    used: List[str] = []
    for name, arg in _KC_RE.findall(text):
        n = name.lower()
        a = arg.strip()
        num = _to_int(a)
        if n == "length":
            p["min_length"] = num if num is not None else 8
        elif n == "maxlength":
            p["max_length"] = num if num is not None else 64
        elif n == "uppercase":
            p["require_upper"] = (num or 1) > 0
        elif n == "lowercase":
            p["require_lower"] = (num or 1) > 0
        elif n == "digits":
            p["require_digit"] = (num or 1) > 0
        elif n == "specialchars":
            p["require_symbol"] = (num or 1) > 0
        elif n in ("notusername", "notemail"):
            p["username_check"] = True
        elif n == "passwordhistory":
            p["history"] = num if num is not None else 3
        elif n == "forceexpiredpasswordchange":
            p["max_age_days"] = num if num is not None else 365
        elif n in ("passwordblacklist", "passwordblocklist"):
            p["blocklist"] = True
        elif n == "hashalgorithm":
            p["hash_algorithm"] = a.lower() or "pbkdf2-sha256"
        elif n == "regexpattern":
            used.append("regexPattern (not evaluated)")
            continue
        else:
            used.append(f"{name}(...) ignored")
            continue
        used.append(f"keycloak {name}({a})")
    derive_classes(p)
    return p, used

def _credit(v: str) -> Optional[bool]:
    """pam_pwquality credits: negative = that class is required."""
    iv = _to_int(v)
    if iv is None:
        return None
    return True if iv < 0 else None

def _parse_pam_line(line: str, p: Dict[str, Any], used: List[str]) -> bool:
    low = line.lower()
    mod = re.search(r"pam_(pwquality|cracklib|unix|pwhistory|faillock|tally2|tally|passwdqc)\.so", low)
    opts = dict(re.findall(r"(\w+)=([^\s]+)", line))
    flags = set(re.findall(r"(?<![=\w])(\w+)(?=\s|$)", line))
    if mod:
        m = mod.group(1)
        if m in ("pwquality", "cracklib"):
            _apply_pwquality(opts, p, used)
            p["blocklist"] = p["blocklist"] if p["blocklist"] is not None else (m == "cracklib" or True)
            if "reject_username" in flags:
                p["username_check"] = True
        elif m == "passwdqc":
            mi = opts.get("min")
            if mi:
                parts = [x for x in mi.split(",")]
                nums = [_to_int(x) for x in parts if x.lower() != "disabled"]
                nums = [n for n in nums if n is not None]
                if nums:
                    p["min_length"] = min(nums)
                    used.append(f"passwdqc min={mi}")
        elif m in ("unix", "pwhistory"):
            if "remember" in opts:
                p["history"] = _to_int(opts["remember"]); used.append(f"pam_{m} remember")
            for h in ("yescrypt", "sha512", "sha256", "md5", "bigcrypt", "blowfish"):
                if h in flags:
                    p["hash_algorithm"] = {"sha512": "sha512crypt", "blowfish": "bcrypt"}.get(h, h)
                    used.append(f"pam_unix hash {h}")
            if "minlen" in opts and p.get("min_length") is None:
                p["min_length"] = _to_int(opts["minlen"])
        elif m in ("faillock", "tally2", "tally"):
            if "deny" in opts:
                p["lockout_threshold"] = _to_int(opts["deny"]); used.append(f"pam_{m} deny")
            if "unlock_time" in opts:
                s = _to_int(opts["unlock_time"]) or 0
                p["lockout_duration_min"] = (s + 59) // 60 if s > 0 else 0
                used.append(f"pam_{m} unlock_time")
            if "fail_interval" in opts:
                s = _to_int(opts["fail_interval"]) or 0
                p["lockout_window_min"] = (s + 59) // 60
                used.append(f"pam_{m} fail_interval")
        return True
    return False

def _apply_pwquality(opts: Dict[str, str], p: Dict[str, Any], used: List[str]) -> None:
    lk = {k.lower(): v for k, v in opts.items()}
    if "minlen" in lk:
        p["min_length"] = _to_int(lk["minlen"]); used.append("pwquality minlen")
    for credit, field in (("ucredit", "require_upper"), ("lcredit", "require_lower"),
                          ("dcredit", "require_digit"), ("ocredit", "require_symbol")):
        if credit in lk:
            r = _credit(lk[credit])
            if r:
                p[field] = True
                used.append(f"pwquality {credit}")
    if "minclass" in lk:
        p["min_classes"] = _to_int(lk["minclass"]); used.append("pwquality minclass")
    if "maxrepeat" in lk:
        p["max_repeat"] = _to_int(lk["maxrepeat"]); used.append("pwquality maxrepeat")
    if "maxsequence" in lk:
        p["max_sequence"] = _to_int(lk["maxsequence"]); used.append("pwquality maxsequence")
    if "dictcheck" in lk:
        p["blocklist"] = _to_bool(lk["dictcheck"]); used.append("pwquality dictcheck")
    if "usercheck" in lk:
        p["username_check"] = _to_bool(lk["usercheck"]); used.append("pwquality usercheck")
    if "remember" in lk:
        p["history"] = _to_int(lk["remember"]); used.append("remember")

_NET_ACCOUNTS = [
    (r"minimum password length", "min_length"),
    (r"maximum password age", "max_age_days"),
    (r"minimum password age", "min_age_days"),
    (r"length of password history maintained", "history"),
    (r"lockout threshold", "lockout_threshold"),
    (r"lockout duration", "lockout_duration_min"),
    (r"lockout observation window", "lockout_window_min"),
]

_INF_MAP = {
    "minimumpasswordlength": "min_length", "maximumpasswordage": "max_age_days",
    "minimumpasswordage": "min_age_days", "passwordhistorysize": "history",
    "lockoutbadcount": "lockout_threshold", "lockoutduration": "lockout_duration_min",
    "resetlockoutcount": "lockout_window_min", "cleartextpassword": "reversible",
}

_LOGIN_DEFS = {"pass_max_days": "max_age_days", "pass_min_days": "min_age_days",
               "pass_min_len": "min_length", "encrypt_method": "hash_algorithm"}

def _parse_line_kv(line: str, p: Dict[str, Any], used: List[str]) -> bool:
    s = line.strip()
    low = s.lower()
    # Windows `net accounts`
    for pat, field in _NET_ACCOUNTS:
        if low.startswith(pat):
            val = s.split(":", 1)[1] if ":" in s else ""
            v = val.strip().lower()
            if field == "max_age_days" and v == "unlimited":
                p[field] = 0
            else:
                p[field] = coerce_field(field, 0 if v in ("never", "none") else val)
            used.append(f"net accounts: {pat}")
            return True
    # login.defs  (KEY  VALUE)
    m = re.match(r"^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|ENCRYPT_METHOD)\s+(\S+)", s, re.I)
    if m:
        field = _LOGIN_DEFS[m.group(1).lower()]
        val: Any = m.group(2)
        if field == "max_age_days" and _to_int(val) == 99999:
            val = 0
        if field == "hash_algorithm":
            val = {"sha512": "sha512crypt", "sha256": "sha256"}.get(str(val).lower(), str(val).lower())
        p[field] = coerce_field(field, val)
        used.append(f"login.defs {m.group(1)}")
        return True
    # key = value / key: value
    m = re.match(r"^\s*[\"']?([A-Za-z_][\w .\-]*?)[\"']?\s*[:=]\s*[\"']?([^\"'#;]*)", s)
    if m:
        k, v = m.group(1).strip(), m.group(2).strip()
        kl = re.sub(r"[^a-z0-9]", "", k.lower())
        if kl == "passwordcomplexity":
            on = _to_bool(v)
            if on:
                p["min_classes"] = max(p.get("min_classes") or 0, 3)
                p["username_check"] = True
            elif on is False and p.get("min_classes") is None:
                p["min_classes"] = 0
            used.append("PasswordComplexity")
            return True
        if kl in _INF_MAP:
            field = _INF_MAP[kl]
            iv = _to_int(v)
            if field == "max_age_days" and iv == -1:
                p[field] = 0
            else:
                p[field] = coerce_field(field, v)
            used.append(f"GPO {k}")
            return True
        if kl in ("ucredit", "lcredit", "dcredit", "ocredit", "minclass", "maxrepeat",
                  "maxsequence", "dictcheck", "usercheck", "minlen"):
            _apply_pwquality({kl: v}, p, used)
            return True
        if kl in ("deny", "unlocktime", "failinterval"):
            iv = _to_int(v) or 0
            if kl == "deny":
                p["lockout_threshold"] = iv
            elif kl == "unlocktime":
                p["lockout_duration_min"] = (iv + 59) // 60
            else:
                p["lockout_window_min"] = (iv + 59) // 60
            used.append(f"faillock.conf {kl}")
            return True
        field = resolve_alias(k)
        if field:
            cv = coerce_field(field, v)
            if cv is not None:
                p[field] = cv
                used.append(f"{k} → {field}")
                return True
    return False

_WORDNUM = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
            "nine": 9, "ten": 10, "twelve": 12, "fifteen": 15, "twenty": 20, "thirty": 30}

def _num(s: str) -> Optional[int]:
    s = s.lower()
    return int(s) if s.isdigit() else _WORDNUM.get(s)

_N = r"(\d+|one|two|three|four|five|six|seven|eight|nine|ten|twelve|fifteen|twenty|thirty)"

_TEXT_RULES: List[Tuple[str, str, Callable[[re.Match], Any]]] = [
    (r"(?:at least|minimum(?: of)?|min(?:imum)?\.?(?: length)?(?: of)?|no (?:fewer|less) than)\s*"
     + _N + r"\s*(?:-\s*)?(?:characters|chars|character)", "min_length", lambda m: _num(m.group(1))),
    (r"(?:length|long)\s*(?:of|must be|:|>=|≥)?\s*(?:at least\s*)?" + _N + r"\b", "min_length",
     lambda m: _num(m.group(1))),
    (_N + r"\s*(?:\+|or more)\s*(?:characters|chars)", "min_length", lambda m: _num(m.group(1))),
    (r"(?:maximum|max(?:imum)?|up to|no more than)\s*" + _N + r"\s*(?:characters|chars)", "max_length",
     lambda m: _num(m.group(1))),
    (r"(?:upper\s*-?case|capital)", "require_upper", lambda m: True),
    (r"lower\s*-?case", "require_lower", lambda m: True),
    (r"(?:\bdigit|\bnumber|numeric|numeral)", "require_digit", lambda m: True),
    (r"(?:special|symbol|non-?alphanumeric|punctuation)", "require_symbol", lambda m: True),
    (_N + r"\s*(?:of the\s*)?(?:four|4)\s*(?:character\s*)?(?:classes|categories|types)", "min_classes",
     lambda m: _num(m.group(1))),
    (r"(?:remember|history of|last|previous|reuse of (?:the )?last)\s*" + _N + r"\s*(?:passwords|previous|old)?",
     "history", lambda m: _num(m.group(1))),
    (r"(?:expire|expires|expiry|expiration|changed?|rotate[sd]?)\s*(?:every|after|each)\s*" + _N + r"\s*days",
     "max_age_days", lambda m: _num(m.group(1))),
    (r"(?:never expire|no (?:forced )?expir|no periodic|no rotation|not expire)", "max_age_days", lambda m: 0),
    (r"(?:every|after)\s*" + _N + r"\s*months?", "max_age_days", lambda m: (_num(m.group(1)) or 0) * 30),
    (r"minimum (?:password )?age(?: of)?\s*" + _N + r"\s*days?", "min_age_days", lambda m: _num(m.group(1))),
    (r"(?:lock(?:ed|out)?\s*(?:out\s*)?after|after)\s*" + _N + r"\s*(?:failed|invalid|unsuccessful|bad|wrong)",
     "lockout_threshold", lambda m: _num(m.group(1))),
    (_N + r"\s*(?:failed|invalid|unsuccessful|bad)\s*(?:login\s*)?attempts", "lockout_threshold",
     lambda m: _num(m.group(1))),
    (r"(?:locked|lockout|lock)\s*(?:for|duration(?: of)?)\s*" + _N + r"\s*min", "lockout_duration_min",
     lambda m: _num(m.group(1))),
    (r"(?:locked|lockout|lock)\s*(?:for|duration(?: of)?)\s*" + _N + r"\s*hours?", "lockout_duration_min",
     lambda m: (_num(m.group(1)) or 0) * 60),
    (r"lock[^.]*?\bfor\s*" + _N + r"\s*min", "lockout_duration_min", lambda m: _num(m.group(1))),
    (r"(?:no lockout|never lock|lockout (?:is )?disabled)", "lockout_threshold", lambda m: 0),
    (r"(?:fido2?|webauthn|passkey|security key|phishing[- ]resistant|smart ?card)", "mfa",
     lambda m: "phishing_resistant"),
    (r"(?:mfa|2fa|two[- ]factor|multi[- ]factor)\s*(?:is\s*)?(?:required|mandatory|enforced|for all)", "mfa",
     lambda m: "required"),
    (r"(?:require[sd]?|enforce[sd]?|mandatory)\s*(?:mfa|2fa|two[- ]factor|multi[- ]factor)", "mfa",
     lambda m: "required"),
    (r"(?:mfa|2fa|two[- ]factor|multi[- ]factor)\s*(?:is\s*)?(?:optional|available|encouraged)", "mfa",
     lambda m: "optional"),
    (r"(?:no|without)\s*(?:mfa|2fa|two[- ]factor|multi[- ]factor)", "mfa", lambda m: "none"),
    (r"(?:block ?list|black ?list|deny ?list|banned password|dictionary (?:word|check)|common passwords)",
     "blocklist", lambda m: True),
    (r"(?:breach|compromised|leaked|pwned)", "breach_screening", lambda m: True),
    (r"(?:not (?:contain|include) (?:the )?(?:user ?name|account name)|username check)", "username_check",
     lambda m: True),
    (r"(?:paste (?:is )?(?:allowed|permitted|enabled)|allow paste|password managers?)", "allow_paste",
     lambda m: True),
    (r"(?:paste (?:is )?(?:blocked|disabled|not allowed)|disable paste|no paste)", "allow_paste", lambda m: False),
    (r"(?:unicode|spaces? (?:are )?allowed|passphrase)", "allow_unicode", lambda m: True),
    (r"(?:security questions?|secret questions?|knowledge[- ]based)", "kba", lambda m: True),
    (r"(?:password hints?)", "hints_allowed", lambda m: True),
    (r"(?:reversible encryption|stored in (?:plain|clear) ?text)", "reversible", lambda m: True),
    (r"\b(argon2id|argon2|bcrypt|scrypt|pbkdf2|yescrypt|sha512crypt|sha-?512|sha-?256|sha-?1|md5|ntlm)\b",
     "hash_algorithm", lambda m: m.group(1).replace("-", "")),
    (r"(?:strength meter|strength feedback)", "strength_meter", lambda m: True),
    (r"(?:rate[- ]limit|throttl)", "rate_limit", lambda m: True),
    (r"(?:admin(?:istrator)?s?|privileged(?: accounts?)?)\s*(?:\w+\s){0,4}?(?:at least|minimum(?: of)?)\s*"
     + _N + r"\s*char", "admin_min_length", lambda m: _num(m.group(1))),
]

_NEGATION = re.compile(r"\b(no|not|never|without|don't|do not|optional)\b[^.,;]{0,25}$")

def parse_free_text(text: str, p: Dict[str, Any], used: List[str]) -> None:
    low = text.lower()
    for sentence in re.split(r"[.\n;]+", low):
        if not sentence.strip():
            continue
        for pat, field, fn in _TEXT_RULES:
            if p.get(field) is not None:
                continue
            m = re.search(pat, sentence)
            if not m:
                continue
            val = fn(m)
            prefix = sentence[:m.start()]
            if isinstance(val, bool) and val and _NEGATION.search(prefix):
                if field in ("require_upper", "require_lower", "require_digit", "require_symbol",
                             "blocklist", "breach_screening", "kba", "hints_allowed", "reversible"):
                    val = False
            cv = coerce_field(field, val)
            if cv is not None:
                p[field] = cv
                used.append(f"text: \"{m.group(0).strip()[:40]}\" → {field}")

def detect_format(text: str) -> str:
    t = text.strip()
    if not t:
        return "empty"
    if t.startswith("{"):
        return "json"
    if looks_keycloak(t):
        return "keycloak"
    low = t.lower()
    if re.search(r"pam_\w+\.so", low):
        return "pam"
    if "[system access]" in low or "minimumpasswordlength" in low.replace(" ", ""):
        return "gpo"
    if "minimum password length" in low and ":" in low:
        return "net-accounts"
    if re.search(r"^\s*pass_(max|min)_days", low, re.M):
        return "login.defs"
    if re.search(r"^\s*(minlen|dcredit|ucredit|minclass|deny|unlock_time)\s*=", low, re.M):
        return "pwquality.conf"
    if re.search(r"^\s*[\w\-]+\s*[:=]\s*\S+", t, re.M) and len(re.findall(r"[:=]", t)) >= 2:
        return "key-value"
    return "free-text"

def parse_policy_text(text: str, name: str = "parsed-policy") -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Parse any supported representation. Returns (policy, meta)."""
    fmt = detect_format(text)
    used: List[str] = []
    unparsed: List[str] = []
    if fmt == "json":
        jp, used = parse_json_policy(text)
        if jp is not None:
            jp["_name"] = jp.get("_name") if jp.get("_name") != "json-policy" else name
            return jp, {"format": "json", "mapped": used, "unparsed": [], "issues": validate_policy(jp)}
        fmt = "free-text"
        unparsed.append("invalid JSON — fell back to text parsing")
    if fmt == "keycloak":
        kp, used = parse_keycloak(text)
        kp["_name"] = name
        return kp, {"format": fmt, "mapped": used, "unparsed": [], "issues": validate_policy(kp)}
    p = empty_policy(name)
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", ";", "[")):
            continue
        if _parse_pam_line(s, p, used):
            continue
        if fmt != "free-text" and _parse_line_kv(s, p, used):
            continue
        if fmt == "free-text" and _parse_line_kv(s, p, used) and re.match(r"^\s*[\w\-]+\s*[:=]", s):
            continue
        unparsed.append(s)
    if unparsed or fmt == "free-text":
        before = len(used)
        parse_free_text("\n".join(unparsed) if fmt != "free-text" else text, p, used)
        if len(used) > before and fmt == "free-text":
            unparsed = []
    derive_classes(p)
    return p, {"format": fmt, "mapped": used, "unparsed": unparsed[:30], "issues": validate_policy(p)}

def load_policy_file(path: str) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    try:
        fp = Path(path).expanduser()
        text = sys.stdin.read() if path == "-" else fp.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None, {"error": f"file not found: {path}"}
    except IsADirectoryError:
        return None, {"error": f"is a directory: {path}"}
    except OSError as e:
        return None, {"error": f"cannot read {path}: {e}"}
    if not text.strip():
        return None, {"error": f"file is empty: {path}"}
    name = Path(path).stem if path != "-" else "stdin"
    p, meta = parse_policy_text(text, name)
    if policy_stated(p) == 0:
        return None, {"error": f"no password-policy settings recognised in {path}", **meta}
    return p, meta
