

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, datetime, sys, time
from .compare import compare_policies, merge_strongest
from .compliance import VIOLATION_TEXT, check_against_policy, mask_secret
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _LAST, save_config
from .constants import __author__, __version__, __website__
from .export import _safe_name, offer_clipboard, offer_export, offer_save, to_json
from .list_audit import ListAuditError, audit_password_list, read_password_list
from .parser import load_policy_file, parse_policy_text
from .patterns import BREACH_RULES, _RULE_DESC, _RULE_SEV, breach_patterns, charset_entropy, risk_from_hits, shape_of
from .policy_model import MFA_LEVELS, derive_classes, empty_policy, fmt_value, policy_stated
from .presets import PRESET_NAMES, preset_policy
from .remediation import PROFILES, _FIX_RENDERERS, banned_list_seed, build_remediation, recommended_policy
from .render import render_compare, render_full_report, render_list_audit, render_policy, render_recommendations, render_score, render_standard, render_standards_matrix, sev_label
from .standards import STANDARDS, full_policy_report, resolve_standards, score_policy
from .ui import C, ask, ask_choice, ask_int, clear, color, confirm, err, hint, info, menu_choice, ok, print_header, read_multiline, section, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE HELPERS
# ═══════════════════════════════════════════════════════════════

def _pick_standards() -> List[str]:
    default = CONFIG.get("default_standard", "all")
    keys = ", ".join(STANDARDS)
    for _ in range(3):
        spec = ask(f"Standards ({keys}, all)", default)
        try:
            return resolve_standards(spec)
        except ValueError as e:
            err(str(e))
    return list(STANDARDS)

def _pick_policy(title: str = "Policy source") -> Optional[Dict[str, Any]]:
    section(title)
    opts = {"1": "Current session policy" + (f" ({_LAST['policy']['_name']})" if _LAST["policy"] else " (none)"),
            "2": "Load from file (JSON / PAM / GPO / text ...)",
            "3": "Paste policy text",
            "4": "Built-in preset (" + ", ".join(PRESET_NAMES) + ")"}
    ch = menu_choice(opts, "Source")
    if ch == "1":
        if not _LAST["policy"]:
            err("No policy in this session yet — build or parse one first.")
            return None
        return _LAST["policy"]
    if ch == "2":
        path = ask("Policy file path").strip("'\"")
        if not path:
            err("No path entered."); return None
        p, meta = load_policy_file(path)
        if not p:
            err(meta.get("error", "could not parse policy")); return None
        ok(f"Parsed as {meta.get('format')} — {policy_stated(p)} settings recognised")
        return p
    if ch == "3":
        text = read_multiline("Paste the policy (any supported format).")
        if not text.strip():
            err("Nothing pasted."); return None
        p, meta = parse_policy_text(text, "pasted-policy")
        if policy_stated(p) == 0:
            err("No password-policy settings recognised."); return None
        ok(f"Parsed as {meta['format']} — {policy_stated(p)} settings recognised")
        return p
    if ch == "4":
        name = ask(f"Preset ({'/'.join(PRESET_NAMES)})", "modern")
        p = preset_policy(name)
        if not p:
            err(f"Unknown preset '{name}'."); return None
        return p
    return None

def _remember(policy: Optional[Dict[str, Any]] = None, report: Optional[Dict[str, Any]] = None,
              kind: str = "", label: str = "") -> None:
    if policy is not None:
        _LAST["policy"] = policy
    if report is not None:
        _LAST["report"] = (kind, report)
        _LAST["label"] = label

# ═══════════════════════════════════════════════════════════════
# MODULE 1 — INTERACTIVE POLICY BUILDER
# ═══════════════════════════════════════════════════════════════

def module_builder() -> None:
    print_header("Interactive Policy Builder")
    hint("Answer with your CURRENT (or planned) policy. Press Enter to accept defaults.")
    p = empty_policy(ask("Policy name", "my-policy"))
    section("Length")
    p["min_length"] = ask_int("Minimum length", 12, 0, 256)
    p["max_length"] = ask_int("Maximum length (0 = unlimited)", 128, 0, 4096)
    p["admin_min_length"] = ask_int("Minimum length for admins", max(p["min_length"], 15), 0, 256)
    section("Composition")
    p["require_upper"] = confirm("Require uppercase?", False)
    p["require_lower"] = confirm("Require lowercase?", False)
    p["require_digit"] = confirm("Require digit?", False)
    p["require_symbol"] = confirm("Require symbol?", False)
    derive_classes(p)
    p["max_repeat"] = ask_int("Max identical consecutive chars (0 = off)", 0, 0, 64)
    p["max_sequence"] = ask_int("Max sequence length like abcd/1234 (0 = off)", 0, 0, 64)
    section("Lifecycle")
    p["history"] = ask_int("Passwords remembered (history)", 5, 0, 1024)
    p["max_age_days"] = ask_int("Expire every N days (0 = never)", 0, 0, 3650)
    p["min_age_days"] = ask_int("Minimum age in days", 1 if p["history"] else 0, 0, 998)
    section("Lockout & Throttling")
    p["lockout_threshold"] = ask_int("Failed attempts before lockout (0 = never)", 10, 0, 999)
    if p["lockout_threshold"]:
        p["lockout_duration_min"] = ask_int("Lockout duration minutes (0 = admin unlock)", 15, 0, 99999)
        p["lockout_window_min"] = ask_int("Reset failed-attempt counter after minutes", 15, 0, 99999)
    else:
        p["lockout_duration_min"] = 0
        p["lockout_window_min"] = 0
    p["rate_limit"] = confirm("Progressive throttling / rate limiting?", True)
    section("Authentication & Screening")
    p["mfa"] = ask_choice("MFA", MFA_LEVELS, "required")
    p["blocklist"] = confirm("Banned-password / dictionary check?", True)
    p["breach_screening"] = confirm("Screen against breached-password corpus?", False)
    p["username_check"] = confirm("Reject passwords containing username?", True)
    section("Usability & Recovery")
    p["allow_paste"] = confirm("Allow paste (password managers)?", True)
    p["allow_unicode"] = confirm("Allow spaces & Unicode?", True)
    p["strength_meter"] = confirm("Show a strength meter?", False)
    p["hints_allowed"] = confirm("Password hints stored?", False)
    p["kba"] = confirm("Security questions used for recovery?", False)
    section("Storage")
    p["reversible"] = confirm("Reversible encryption enabled?", False)
    h = ask("Storage hash (argon2id/bcrypt/scrypt/pbkdf2/yescrypt/sha512crypt/sha256/md5/ntlm)", "argon2id")
    p["hash_algorithm"] = h.lower()
    stds = _pick_standards()
    rep = full_policy_report(p, stds)
    clear(); print_header(f"Policy Report — {p['_name']}")
    render_full_report(rep, only_problems=False)
    _remember(p, rep, "policy", p["_name"])
    if confirm("Save the policy itself as JSON (re-usable with -p)?", False):
        data = {k: v for k, v in p.items()}
        offer_save(to_json(data), f"{_safe_name(p['_name'])}.json", ask_first=False)
    offer_export("policy", rep, p["_name"])

# ═══════════════════════════════════════════════════════════════
# MODULE 2 — POLICY PARSER
# ═══════════════════════════════════════════════════════════════

def module_parser() -> None:
    print_header("Policy Parser")
    info("Formats: JSON, AWS IAM JSON, Keycloak string, secedit INF, `net accounts`,")
    info("PAM lines, pwquality.conf, faillock.conf, login.defs, key=value, free text.")
    ch = menu_choice({"1": "Paste text", "2": "Load file"}, "Input")
    if ch == "1":
        text = read_multiline("Paste the policy snippet.")
        name = "pasted-policy"
    elif ch == "2":
        path = ask("File path").strip("'\"")
        try:
            text = Path(path).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            err(f"Cannot read file: {e}"); return
        name = Path(path).stem or "file-policy"
    else:
        return
    if not text.strip():
        err("Empty input."); return
    p, meta = parse_policy_text(text, name)
    section(f"Detected format: {color(meta['format'], C.CYAN)}")
    for m in meta["mapped"][:40]:
        print(f"  │ {color('✔', C.GREEN)} {m}")
    if meta["unparsed"]:
        section("Unrecognised lines")
        for u in meta["unparsed"][:15]:
            print(f"  │ {color(u[:90], C.DIM)}")
    if policy_stated(p) == 0:
        err("No password-policy settings recognised."); return
    render_policy(p)
    render_score(score_policy(p))
    _remember(p)
    ok("Parsed policy is now the current session policy.")
    if confirm("Run the standards analyzer now?", True):
        rep = full_policy_report(p, _pick_standards())
        for ev in rep["standards"]:
            render_standard(ev, only_problems=True)
        render_standards_matrix(rep["standards"])
        render_recommendations(rep["recommendations"])
        _remember(p, rep, "policy", p["_name"])
        offer_export("policy", rep, p["_name"])

# ═══════════════════════════════════════════════════════════════
# MODULE 3 — STANDARDS ANALYZER
# ═══════════════════════════════════════════════════════════════

def module_standards() -> None:
    print_header("Strength Requirements Analyzer")
    p = _pick_policy()
    if not p:
        return
    stds = _pick_standards()
    only = confirm("Show only failing / warning controls?", False)
    rep = full_policy_report(p, stds)
    render_score(rep["score"])
    for ev in rep["standards"]:
        render_standard(ev, only)
    render_standards_matrix(rep["standards"])
    render_recommendations(rep["recommendations"])
    _remember(p, rep, "policy", p.get("_name", "policy"))
    offer_export("policy", rep, p.get("_name", "policy"))

# ═══════════════════════════════════════════════════════════════
# MODULE 4 — PASSWORD-LIST AUDITOR
# ═══════════════════════════════════════════════════════════════

def module_list_audit() -> None:
    print_header("Password-List Auditor  (plaintext only)")
    warn("Use only lists you are authorised to analyse. Hash lines are skipped — no cracking.")
    path = ask("Plaintext password list path").strip("'\"")
    if not path:
        err("No path entered."); return
    try:
        pws, st = read_password_list(path)
    except ListAuditError as e:
        err(str(e)); return
    info(f"Read {st['lines']:,} lines — {len(pws):,} passwords, {st['empty']} empty, "
         f"{st['hash_like']} hash-like skipped, {st['truncated']} over limit")
    if not pws:
        err("No plaintext passwords found."); return
    policy = None
    if confirm("Measure compliance against a policy?", True):
        policy = _pick_policy("Policy for compliance")
    comp = ask("Company / org words for COMPANY_YEAR detection (comma, optional)", CONFIG.get("company_words", ""))
    CONFIG["company_words"] = comp
    t0 = time.time()
    try:
        r = audit_password_list(pws, policy, live=sys.stderr.isatty())
    except ListAuditError as e:
        err(str(e)); return
    info(f"Audited in {time.time() - t0:.2f}s")
    render_list_audit(r)
    _remember(report=r, kind="list", label=Path(path).stem)
    offer_export("list", r, Path(path).stem)

# ═══════════════════════════════════════════════════════════════
# MODULE 5 — BREACH-PATTERN DETECTOR
# ═══════════════════════════════════════════════════════════════

def module_breach() -> None:
    print_header("Breach-Pattern Detector  (offline library)")
    section("Pattern library")
    for rid, sev, desc in BREACH_RULES:
        print(f"  │ {sev_label(sev)} {rid:<16} {color(desc, C.DIM)}")
    comp = ask("Company / org words (comma, optional)", CONFIG.get("company_words", ""))
    CONFIG["company_words"] = comp
    hint("Enter candidate passwords one at a time (input hidden). Empty line to finish.")
    import getpass
    while True:
        try:
            pw = getpass.getpass(color("  [»] Password to test: ", C.CYAN))
        except (EOFError, KeyboardInterrupt):
            print(); break
        if not pw:
            break
        hits = breach_patterns(pw)
        risk = risk_from_hits(hits)
        print(f"  │ {mask_secret(pw):<20} risk {sev_label(risk)}  len {len(pw)}  "
              f"~{charset_entropy(pw)} bits charset  shape {shape_of(pw)}")
        for h in hits:
            print(f"  │    {color('↳', C.DIM)} {sev_label(_RULE_SEV[h])} {h:<16} {color(_RULE_DESC[h], C.DIM)}")
        if not hits:
            ok("No known weak pattern matched (still check length & uniqueness).")
        if _LAST["policy"]:
            v = check_against_policy(pw, _LAST["policy"])
            if v:
                warn("Violates current policy: " + ", ".join(VIOLATION_TEXT.get(x, x) for x in v))
            else:
                ok(f"Complies with '{_LAST['policy']['_name']}'")
    if confirm("Export a seed banned-password list (for PAM / Keycloak / Entra)?", False):
        offer_save(banned_list_seed(), "opolicy-banned.txt", ask_first=False)

# ═══════════════════════════════════════════════════════════════
# MODULE 6 — POLICY COMPARISON
# ═══════════════════════════════════════════════════════════════

def module_compare() -> None:
    print_header("Policy Comparison")
    a = _pick_policy("Policy A (baseline / current)")
    if not a:
        return
    b = _pick_policy("Policy B (proposed / other)")
    if not b:
        return
    if a is b:
        b = dict(b); b["_name"] = b.get("_name", "B") + "-copy"
    d = compare_policies(a, b)
    render_compare(d)
    _remember(report=d, kind="compare", label=f"{a.get('_name')}-vs-{b.get('_name')}")
    if confirm("Build a merged policy taking the stronger value per field?", False):
        m = merge_strongest(a, b)
        render_policy(m)
        render_score(score_policy(m))
        _remember(policy=m)
        ok("Merged policy is now the current session policy.")
    offer_export("compare", d, f"{a.get('_name')}-vs-{b.get('_name')}")

# ═══════════════════════════════════════════════════════════════
# MODULE 7 — REMEDIATION GENERATOR
# ═══════════════════════════════════════════════════════════════

def module_remediation() -> None:
    print_header("Remediation Generator")
    cur = _LAST["policy"]
    if cur:
        info(f"Current policy '{cur['_name']}' will be upgraded (stronger settings kept).")
    else:
        info("No current policy — generating from the profile only.")
    section("Profiles")
    for k, v in PROFILES.items():
        print(f"  │ {color(k, C.CYAN):<22} {color(v['_desc'], C.DIM)}")
    prof = ask_choice("Profile", list(PROFILES), "modern")
    rec = recommended_policy(cur, prof)
    if cur:
        d = compare_policies(cur, rec, list(STANDARDS))
        changed = [r for r in d["fields"] if r["winner"] not in ("=",)]
        section("Changes from current")
        for r in changed:
            print(f"  │ {r['label']:<26} {fmt_value(r['field'], r['a']):>10} → "
                  f"{color(fmt_value(r['field'], r['b']), C.GREEN)}")
    sc = score_policy(rec)
    info(f"Recommended policy score: {sc['score']}/100 ({sc['grade']})")
    targets = ["all"] + list(_FIX_RENDERERS)
    tgt = ask_choice("Target", targets, CONFIG.get("fix_target", "pam") if CONFIG.get("fix_target") in targets else "all")
    out = build_remediation(rec, tgt)
    print()
    for ln in out.splitlines():
        print("  " + (color(ln, C.DIM) if ln.startswith(("#", ";")) else color(ln, C.WHITE)))
    _remember(policy=rec)
    offer_save(out, f"opolicy-fix-{tgt}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt")
    offer_clipboard(out)

# ═══════════════════════════════════════════════════════════════
# MODULE 8 — EXPORT LAST REPORT
# ═══════════════════════════════════════════════════════════════

def module_export() -> None:
    print_header("Report Export")
    if not _LAST["report"]:
        err("No report in this session yet — run a module first."); return
    kind, data = _LAST["report"]
    info(f"Last report: {kind} ({_LAST['label']})")
    offer_export(kind, data, _LAST["label"])

# ═══════════════════════════════════════════════════════════════
# SETTINGS / ABOUT
# ═══════════════════════════════════════════════════════════════

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_samples" and CONFIG[k]:
                warn("Plaintext samples will be shown and exported unmasked.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    lo, hi = (1, 100) if k == "top_n" else (1000, 50000000)
                    if not lo <= nv <= hi:
                        raise ValueError(f"must be {lo}–{hi}")
                elif k == "default_standard":
                    resolve_standards(v); nv = v.lower()
                elif k == "fix_target":
                    if v not in ["all"] + list(_FIX_RENDERERS):
                        raise ValueError("use all|" + "|".join(_FIX_RENDERERS))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OPolicy")
    print()
    info(f"Version : {__version__}  — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : GPL-3.0")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Standards engine")
    for k, s in STANDARDS.items():
        print(f"  │ {color(k, C.CYAN):<20} {s['name']}  ({len(s['controls'])} controls)")
    section("Remediation targets")
    for k, (title, _) in _FIX_RENDERERS.items():
        print(f"  │ {color(k, C.CYAN):<20} {title}")
    print()
    hint("OPolicy audits password POLICIES and plaintext lists you own.")
    hint("It never cracks hashes and never contacts online breach APIs.")
