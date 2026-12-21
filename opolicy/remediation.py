

from __future__ import annotations
from .deps import Any, Callable, Dict, List, Optional, Tuple, datetime, json
from .compare import _compare_field
from .constants import __version__
from .patterns import COMMON_WORDS, SEASONS, _TOP_LOWER, _company_words
from .policy_model import POLICY_FIELDS, empty_policy, policy_classes
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# MODULE — REMEDIATION GENERATOR
# ═══════════════════════════════════════════════════════════════

PROFILES: Dict[str, Dict[str, Any]] = {
    "nist": {
        "_desc": "NIST 800-63B rev4 — long passphrases, no composition, no expiry, screening + MFA",
        "min_length": 15, "max_length": 128, "require_upper": False, "require_lower": False,
        "require_digit": False, "require_symbol": False, "min_classes": 0, "max_repeat": 0, "max_sequence": 0,
        "history": 5, "max_age_days": 0, "min_age_days": 0, "lockout_threshold": 10,
        "lockout_duration_min": 15, "lockout_window_min": 15, "mfa": "required", "blocklist": True,
        "breach_screening": True, "username_check": True, "allow_paste": True, "allow_unicode": True,
        "hints_allowed": False, "kba": False, "reversible": False, "hash_algorithm": "argon2id",
        "strength_meter": True, "rate_limit": True, "admin_min_length": 20,
    },
    "modern": {
        "_desc": "Balanced — NIST core plus CIS/PCI-friendly history, lockout and digit+letter rule",
        "min_length": 14, "max_length": 128, "require_upper": False, "require_lower": True,
        "require_digit": True, "require_symbol": False, "min_classes": 2, "max_repeat": 3, "max_sequence": 4,
        "history": 24, "max_age_days": 0, "min_age_days": 1, "lockout_threshold": 5,
        "lockout_duration_min": 30, "lockout_window_min": 15, "mfa": "required", "blocklist": True,
        "breach_screening": True, "username_check": True, "allow_paste": True, "allow_unicode": True,
        "hints_allowed": False, "kba": False, "reversible": False, "hash_algorithm": "argon2id",
        "strength_meter": True, "rate_limit": True, "admin_min_length": 20,
    },
    "compliance": {
        "_desc": "Audit-max — satisfies CIS, PCI-DSS 4.0, Microsoft and AD baselines simultaneously",
        "min_length": 14, "max_length": 128, "require_upper": True, "require_lower": True,
        "require_digit": True, "require_symbol": False, "min_classes": 3, "max_repeat": 3, "max_sequence": 4,
        "history": 24, "max_age_days": 365, "min_age_days": 1, "lockout_threshold": 5,
        "lockout_duration_min": 30, "lockout_window_min": 15, "mfa": "required", "blocklist": True,
        "breach_screening": True, "username_check": True, "allow_paste": True, "allow_unicode": True,
        "hints_allowed": False, "kba": False, "reversible": False, "hash_algorithm": "yescrypt",
        "strength_meter": True, "rate_limit": True, "admin_min_length": 20,
    },
}

# Fields decided by the profile, not "max(current, profile)"
_PROFILE_OWNED = {"require_upper", "require_lower", "require_digit", "require_symbol", "min_classes",
                  "max_age_days", "hash_algorithm"}

def recommended_policy(current: Optional[Dict[str, Any]], profile: str = "modern") -> Dict[str, Any]:
    base = empty_policy(f"recommended-{profile}")
    for k, v in PROFILES[profile].items():
        if k in POLICY_FIELDS:
            base[k] = v
    if not current:
        return base
    out = dict(base)
    for f in POLICY_FIELDS:
        if f in _PROFILE_OWNED:
            continue
        if _compare_field(f, base.get(f), current.get(f)) == "B":
            out[f] = current.get(f)          # keep an already-stronger setting
    out["_name"] = f"recommended-{profile}"
    return out

def _secs(minutes: Optional[int]) -> int:
    return int(minutes or 0) * 60

def render_pam(p: Dict[str, Any]) -> str:
    cred = lambda on: "-1" if on else "0"
    rem = p.get("history") or 0
    lines = [
        "# ── /etc/security/pwquality.conf ─────────────────────────",
        f"minlen = {p.get('min_length') or 14}",
        f"minclass = {p.get('min_classes') or 0}",
        f"ucredit = {cred(p.get('require_upper'))}",
        f"lcredit = {cred(p.get('require_lower'))}",
        f"dcredit = {cred(p.get('require_digit'))}",
        f"ocredit = {cred(p.get('require_symbol'))}",
        f"maxrepeat = {p.get('max_repeat') or 0}",
        f"maxsequence = {p.get('max_sequence') or 0}",
        f"dictcheck = {1 if p.get('blocklist') else 0}",
        f"usercheck = {1 if p.get('username_check') else 0}",
        "enforce_for_root",
        "retry = 3",
        "# dictpath = /usr/share/opolicy/banned.pwi   (cracklib-format banned list incl. company terms)",
        "",
        "# ── /etc/security/faillock.conf ──────────────────────────",
        f"deny = {p.get('lockout_threshold') or 0}",
        f"unlock_time = {_secs(p.get('lockout_duration_min'))}",
        f"fail_interval = {_secs(p.get('lockout_window_min')) or 900}",
        "even_deny_root",
        "root_unlock_time = 60",
        "audit",
        "",
        "# ── /etc/pam.d/common-password  (Debian/Ubuntu) ──────────",
        "password  requisite   pam_pwquality.so retry=3",
        f"password  required    pam_pwhistory.so remember={rem} use_authtok enforce_for_root",
        "password  [success=1 default=ignore]  pam_unix.so obscure use_authtok try_first_pass yescrypt",
        "",
        "# ── /etc/pam.d/common-auth  (faillock) ───────────────────",
        "auth  required     pam_faillock.so preauth",
        "auth  [success=1 default=ignore]  pam_unix.so nullok",
        "auth  [default=die] pam_faillock.so authfail",
        "auth  sufficient   pam_faillock.so authsucc",
        "",
        "# ── /etc/login.defs ──────────────────────────────────────",
        f"PASS_MAX_DAYS   {p.get('max_age_days') or 99999}",
        f"PASS_MIN_DAYS   {p.get('min_age_days') or 0}",
        "PASS_WARN_AGE   14",
        "ENCRYPT_METHOD  YESCRYPT",
        "",
        "# RHEL/Fedora: authselect select sssd with-faillock --force ; authselect apply-changes",
    ]
    if p.get("mfa") in ("required", "phishing_resistant"):
        lines += ["# MFA: add 'auth required pam_google_authenticator.so' or pam_u2f.so (FIDO2) for SSH/console"]
    return "\n".join(lines)

def render_gpo(p: Dict[str, Any]) -> str:
    cx = 1 if policy_classes(p) >= 3 else 0
    age = p.get("max_age_days")
    mx = -1 if age == 0 else (age or 365)
    ml = min(p.get("min_length") or 14, 14)
    out = [
        "; ── secedit INF  (secedit /configure /db secedit.sdb /cfg opolicy.inf /areas SECURITYPOLICY)",
        "[Unicode]", "Unicode=yes", "[System Access]",
        f"MinimumPasswordLength = {ml}",
        f"PasswordComplexity = {cx}",
        f"PasswordHistorySize = {min(p.get('history') or 0, 24)}",
        f"MaximumPasswordAge = {mx}",
        f"MinimumPasswordAge = {p.get('min_age_days') or 0}",
        f"LockoutBadCount = {p.get('lockout_threshold') or 0}",
        f"LockoutDuration = {p.get('lockout_duration_min') or 0}",
        f"ResetLockoutCount = {p.get('lockout_window_min') or 15}",
        "ClearTextPassword = 0",
        "[Version]", 'signature="$CHICAGO$"', "Revision=1", "",
        "# ── PowerShell (domain) ─────────────────────────────────",
        "Set-ADDefaultDomainPasswordPolicy -Identity $env:USERDNSDOMAIN `",
        f"  -MinPasswordLength {ml} -ComplexityEnabled ${'true' if cx else 'false'} `",
        f"  -PasswordHistoryCount {min(p.get('history') or 0, 24)} "
        f"-MaxPasswordAge {'0' if age == 0 else (age or 365)}.00:00:00 `",
        f"  -MinPasswordAge {p.get('min_age_days') or 0}.00:00:00 -LockoutThreshold {p.get('lockout_threshold') or 0} `",
        f"  -LockoutDuration 00:{p.get('lockout_duration_min') or 0:02d}:00 "
        f"-LockoutObservationWindow 00:{p.get('lockout_window_min') or 15:02d}:00 `",
        "  -ReversibleEncryptionEnabled $false", "",
    ]
    if (p.get("min_length") or 0) > 14:
        out += ["# Length > 14: enable 'Relax minimum password length limits' then set MinimumPasswordLength",
                "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SAM\" /v RelaxMinimumPasswordLengthLimits /t REG_DWORD /d 1 /f",
                f"# then: net accounts /minpwlen:{min(p['min_length'], 20)}  (max 20 via net accounts; 128 via GPO)", ""]
    if (p.get("admin_min_length") or 0) > ml:
        out += ["# Privileged accounts — Fine-Grained Password Policy",
                f"New-ADFineGrainedPasswordPolicy -Name 'OPolicy-Admins' -Precedence 10 "
                f"-MinPasswordLength {p['admin_min_length']} -ComplexityEnabled $true -PasswordHistoryCount 24 "
                f"-LockoutThreshold {p.get('lockout_threshold') or 5} -ReversibleEncryptionEnabled $false",
                "Add-ADFineGrainedPasswordPolicySubject 'OPolicy-Admins' -Subjects 'Domain Admins'", ""]
    out += ["# ── Local machine (non-domain) ──────────────────────────",
            f"net accounts /minpwlen:{ml} /maxpwage:{'unlimited' if age == 0 else (age or 365)} "
            f"/minpwage:{p.get('min_age_days') or 0} /uniquepw:{min(p.get('history') or 0, 24)}",
            f"net accounts /lockoutthreshold:{p.get('lockout_threshold') or 0} "
            f"/lockoutduration:{p.get('lockout_duration_min') or 0} /lockoutwindow:{p.get('lockout_window_min') or 15}"]
    if p.get("blocklist"):
        out += ["", "# Banned passwords: AD has no native blocklist — deploy Microsoft Entra Password Protection",
                "# (DC agent + proxy) and add company / product / city names to the custom banned list."]
    return "\n".join(out)

def render_keycloak(p: Dict[str, Any]) -> str:
    parts = [f"length({p.get('min_length') or 14})", f"maxLength({p.get('max_length') or 128})"]
    if p.get("require_upper"):
        parts.append("upperCase(1)")
    if p.get("require_lower"):
        parts.append("lowerCase(1)")
    if p.get("require_digit"):
        parts.append("digits(1)")
    if p.get("require_symbol"):
        parts.append("specialChars(1)")
    if p.get("username_check"):
        parts += ["notUsername(undefined)", "notEmail(undefined)"]
    if p.get("history"):
        parts.append(f"passwordHistory({p['history']})")
    if p.get("max_age_days"):
        parts.append(f"forceExpiredPasswordChange({p['max_age_days']})")
    if p.get("blocklist") or p.get("breach_screening"):
        parts.append("passwordBlacklist(opolicy-banned.txt)")
    parts.append("hashAlgorithm(argon2)" if (p.get("hash_algorithm") or "").startswith("argon")
                 else "hashAlgorithm(pbkdf2-sha512)")
    pol = " and ".join(parts)
    t = p.get("lockout_threshold") or 0
    return "\n".join([
        "# Keycloak realm password policy string",
        pol, "",
        "# Apply with kcadm:",
        f"kcadm.sh update realms/<REALM> -s 'passwordPolicy=\"{pol}\"'",
        "# Brute-force detection:",
        f"kcadm.sh update realms/<REALM> -s bruteForceProtected={'true' if t else 'false'} "
        f"-s failureFactor={t or 30} -s waitIncrementSeconds={_secs(p.get('lockout_duration_min')) or 60} "
        f"-s maxDeltaTimeSeconds={_secs(p.get('lockout_window_min')) or 43200} -s permanentLockout=false",
        "# Blacklist file goes in <KC_HOME>/data/password-blacklists/opolicy-banned.txt (one per line, lowercase)",
        "# MFA: Authentication → Required actions → enable 'Configure OTP' / 'WebAuthn Register' as default"
        if p.get("mfa") in ("required", "phishing_resistant") else "",
    ]).rstrip()

def render_freeipa(p: Dict[str, Any]) -> str:
    age = p.get("max_age_days")
    return "\n".join([
        "# FreeIPA global password policy",
        f"ipa pwpolicy-mod --minlength={p.get('min_length') or 14} --minclasses={p.get('min_classes') or 0} \\",
        f"    --history={p.get('history') or 0} --maxlife={age if age else 20000} --minlife={(p.get('min_age_days') or 0) * 24} \\",
        f"    --maxfail={p.get('lockout_threshold') or 0} --failinterval={_secs(p.get('lockout_window_min')) or 60} "
        f"--lockouttime={_secs(p.get('lockout_duration_min'))} \\",
        f"    --maxrepeat={p.get('max_repeat') or 0} --maxsequence={p.get('max_sequence') or 0} "
        f"--dictcheck={'True' if p.get('blocklist') else 'False'} --usercheck={'True' if p.get('username_check') else 'False'}",
        "",
        "# Stricter policy for admins (lower priority number wins)",
        f"ipa pwpolicy-add admins --priority=1 --minlength={max(p.get('admin_min_length') or 0, p.get('min_length') or 14)} "
        f"--history=24 --maxfail={p.get('lockout_threshold') or 5}",
        "# MFA: ipa config-mod --user-auth-type=otp --user-auth-type=passkey"
        if p.get("mfa") in ("required", "phishing_resistant") else "# MFA: ipa config-mod --user-auth-type=otp",
    ])

def render_okta(p: Dict[str, Any]) -> str:
    age = p.get("max_age_days") or 0
    doc = {
        "type": "PASSWORD", "name": "OPolicy Recommended", "status": "ACTIVE", "priority": 1,
        "settings": {"password": {
            "complexity": {"minLength": p.get("min_length") or 14,
                           "minLowerCase": 1 if p.get("require_lower") else 0,
                           "minUpperCase": 1 if p.get("require_upper") else 0,
                           "minNumber": 1 if p.get("require_digit") else 0,
                           "minSymbol": 1 if p.get("require_symbol") else 0,
                           "excludeUsername": bool(p.get("username_check")),
                           "excludeAttributes": ["firstName", "lastName"],
                           "dictionary": {"common": {"exclude": bool(p.get("blocklist"))}}},
            "age": {"maxAgeDays": age, "expireWarnDays": 14 if age else 0,
                    "minAgeMinutes": (p.get("min_age_days") or 0) * 1440,
                    "historyCount": min(p.get("history") or 0, 30)},
            "lockout": {"maxAttempts": p.get("lockout_threshold") or 0,
                        "autoUnlockMinutes": p.get("lockout_duration_min") or 0,
                        "showLockoutFailures": True, "userLockoutNotificationChannels": ["EMAIL"]}},
            "recovery": {"factors": {"recovery_question": {"status": "INACTIVE" if not p.get("kba") else "ACTIVE"}}}},
    }
    if p.get("breach_screening"):
        doc["settings"]["breachedProtection"] = {"expireAfterDays": 0, "logoutEnabled": True}
    return "# Okta — POST /api/v1/policies\n" + json.dumps(doc, indent=2)

def render_aws(p: Dict[str, Any]) -> str:
    age = p.get("max_age_days") or 0
    doc: Dict[str, Any] = {
        "MinimumPasswordLength": max(6, min(128, p.get("min_length") or 14)),
        "RequireSymbols": bool(p.get("require_symbol")),
        "RequireNumbers": bool(p.get("require_digit")),
        "RequireUppercaseCharacters": bool(p.get("require_upper")),
        "RequireLowercaseCharacters": bool(p.get("require_lower")),
        "AllowUsersToChangePassword": True,
        "PasswordReusePrevention": max(1, min(24, p.get("history") or 24)),
        "HardExpiry": False,
    }
    if age:
        doc["MaxPasswordAge"] = min(1095, age)
    cli = ["aws iam update-account-password-policy \\",
           f"    --minimum-password-length {doc['MinimumPasswordLength']} \\"]
    for flag, key in (("--require-symbols", "RequireSymbols"), ("--require-numbers", "RequireNumbers"),
                      ("--require-uppercase-characters", "RequireUppercaseCharacters"),
                      ("--require-lowercase-characters", "RequireLowercaseCharacters")):
        cli.append(f"    {flag if doc[key] else '--no-' + flag[2:]} \\")
    cli.append(f"    --password-reuse-prevention {doc['PasswordReusePrevention']} \\")
    if age:
        cli.append(f"    --max-password-age {doc['MaxPasswordAge']} \\")
    cli.append("    --allow-users-to-change-password")
    return ("# AWS IAM account password policy\n" + json.dumps(doc, indent=2) + "\n\n" + "\n".join(cli) +
            "\n\n# MFA: attach a policy denying actions when aws:MultiFactorAuthPresent is false;"
            "\n# prefer IAM Identity Center + FIDO2 security keys over IAM user passwords.")

_FIX_RENDERERS: Dict[str, Tuple[str, Callable[[Dict[str, Any]], str]]] = {
    "pam":      ("Linux PAM (pwquality / faillock / login.defs)", render_pam),
    "gpo":      ("Windows GPO / secedit / PowerShell", render_gpo),
    "keycloak": ("Keycloak realm password policy", render_keycloak),
    "freeipa":  ("FreeIPA pwpolicy", render_freeipa),
    "okta":     ("Okta password policy JSON", render_okta),
    "aws":      ("AWS IAM password policy JSON + CLI", render_aws),
}

def build_remediation(p: Dict[str, Any], target: str = "all") -> str:
    keys = list(_FIX_RENDERERS) if target == "all" else [target]
    blocks = [f"# OPolicy {__version__} remediation — policy '{p.get('_name', 'policy')}' — {stamp()}",
              "# Review before deploying. Test in a lab OU / staging realm first.", ""]
    for k in keys:
        title, fn = _FIX_RENDERERS[k]
        blocks.append("# " + "═" * 60)
        blocks.append(f"# {title}")
        blocks.append("# " + "═" * 60)
        try:
            blocks.append(fn(p))
        except Exception as e:                         # never crash on a partial policy
            blocks.append(f"# [ERROR] could not render {k}: {e}")
        blocks.append("")
    return "\n".join(blocks)

def banned_list_seed(extra: Optional[List[str]] = None) -> str:
    """Seed banned-password list (lowercase) for blocklist features."""
    words = set(_TOP_LOWER) | set(COMMON_WORDS)
    yr = datetime.now().year
    for s in SEASONS:
        for y in (yr - 1, yr, yr + 1):
            words.add(f"{s}{y}")
            words.add(f"{s}{str(y)[2:]}")
    for c in (extra or []) + _company_words():
        words.add(c)
        for y in (yr - 1, yr, yr + 1):
            words.add(f"{c}{y}")
            words.add(f"{c}123")
    return "\n".join(sorted(words)) + "\n"
