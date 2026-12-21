

from __future__ import annotations
from .deps import Any, Dict, Path, json
from .ui import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OPolicy"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "default_standard": "all",
    "top_n":            10,
    "max_list_lines":   2000000,
    "company_words":    "",
    "show_samples":     False,
    "fix_target":       "pam",
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and type(v) is type(cfg[k]):
                        cfg[k] = v
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Cannot save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()

# Last results kept in memory for export / compare during a session
_LAST: Dict[str, Any] = {"policy": None, "report": None, "audit": None, "label": ""}
