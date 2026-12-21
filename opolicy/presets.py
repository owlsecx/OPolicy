

from __future__ import annotations
from .deps import Any, Dict, Optional
from .policy_model import empty_policy
from .remediation import PROFILES, recommended_policy

# ═══════════════════════════════════════════════════════════════
# PRESETS
# ═══════════════════════════════════════════════════════════════

def preset_policy(name: str) -> Optional[Dict[str, Any]]:
    name = name.lower()
    if name in PROFILES:
        return recommended_policy(None, name)
    if name in ("ad", "ad-default", "windows-default"):
        p = empty_policy("ad-default")
        p.update({"min_length": 7, "min_classes": 3, "username_check": True, "history": 24,
                  "max_age_days": 42, "min_age_days": 1, "lockout_threshold": 0, "reversible": False,
                  "hash_algorithm": "ntlm", "max_length": 127, "allow_paste": True, "mfa": "none"})
        return p
    if name in ("legacy", "weak"):
        p = empty_policy("legacy-8-90")
        p.update({"min_length": 8, "require_upper": True, "require_lower": True, "require_digit": True,
                  "require_symbol": True, "min_classes": 4, "history": 3, "max_age_days": 90,
                  "max_length": 16, "lockout_threshold": 0, "mfa": "none", "blocklist": False,
                  "allow_paste": False, "kba": True, "hash_algorithm": "sha1"})
        return p
    return None

PRESET_NAMES = list(PROFILES) + ["ad-default", "legacy"]
