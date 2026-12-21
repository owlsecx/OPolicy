

from __future__ import annotations
from .deps import Any, Counter, Dict, List, Tuple
from .compliance import mask_secret
from .list_audit import _pct
from .policy_model import POLICY_FIELDS, fmt_value, policy_stated
from .standards import grade_color
from .ui import C, color, info, ok, section, table, warn

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════

_STATUS_LABEL = {"pass": ("PASS", C.GREEN), "fail": ("FAIL", C.RED + C.BOLD),
                 "warn": ("WARN", C.ORANGE), "unknown": (" ?? ", C.DIM)}
_SEV_CLR = {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE, "low": C.YELLOW}

def status_label(s: str) -> str:
    t, c = _STATUS_LABEL.get(s, (s, C.WHITE))
    return color(f"[{t}]", c)

def sev_label(s: str) -> str:
    return color(f"{s.upper():<8}", _SEV_CLR.get(s, C.WHITE))

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0, min(100, score)) / 100))
    clr = C.GREEN if score >= 70 else C.YELLOW if score >= 45 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_policy(p: Dict[str, Any]) -> None:
    section(f"Policy — {p.get('_name', 'policy')}")
    rows = []
    for k, (_, label, desc) in POLICY_FIELDS.items():
        v = p.get(k)
        vs = color(fmt_value(k, v), C.CYAN if v is not None else C.DIM)
        rows.append([label, vs, color(desc, C.DIM)])
    table(["Setting", "Value", "Meaning"], rows, max_col=52)
    info(f"{policy_stated(p)}/{len(POLICY_FIELDS)} settings stated")

def render_score(sc: Dict[str, Any]) -> None:
    section("Policy Strength Score")
    print(f"  │ Score  : {score_bar(sc['score'])} {color(str(sc['score']), C.BOLD)}/100   "
          f"Grade: {grade_color(sc['grade'])}")
    print(f"  │ Weakest compliant password: ~{sc['keyspace_bits']} bits theoretical, "
          f"~{sc['realistic_bits']} bits human-chosen estimate")
    for k, v in sc["parts"].items():
        print(f"  │   {k:<12} {color('■' * v, C.CYAN)} {v}")
    if sc["penalty"]:
        print(f"  │   {'penalty':<12} {color('-' + str(sc['penalty']), C.RED)}")
    if sc["stated"] < sc["total_fields"] // 2:
        warn(f"Only {sc['stated']}/{sc['total_fields']} settings stated — unknowns score 0.")
    for i in sc["issues"]:
        warn(f"Inconsistency: {i}")

def render_standard(ev: Dict[str, Any], only_problems: bool = False) -> None:
    v = ev["verdict"]
    vc = C.GREEN if v == "COMPLIANT" else C.RED if v == "NON-COMPLIANT" else C.ORANGE
    section(f"{ev['name']}  —  {color(v, vc + C.BOLD)}  coverage {ev['coverage']}%")
    for r in ev["results"]:
        if only_problems and r["status"] == "pass":
            continue
        print(f"  │ {status_label(r['status'])} {color(r['id'], C.DIM):<12} {r['title']}")
        print(f"  │        {color(r['detail'], C.DIM)}")
    c = ev["counts"]
    print(f"  └─ pass {c.get('pass', 0)}  fail {c.get('fail', 0)}  warn {c.get('warn', 0)}  "
          f"unknown {c.get('unknown', 0)}")

def render_standards_matrix(evals: List[Dict[str, Any]]) -> None:
    section("Compliance Matrix")
    rows = []
    for ev in evals:
        v = ev["verdict"]
        vc = C.GREEN if v == "COMPLIANT" else C.RED if v == "NON-COMPLIANT" else C.ORANGE
        c = ev["counts"]
        rows.append([ev["name"], color(v, vc), f"{ev['coverage']}%", str(c.get("pass", 0)),
                     str(c.get("fail", 0)), str(c.get("warn", 0)), str(c.get("unknown", 0))])
    table(["Standard", "Verdict", "Cov", "Pass", "Fail", "Warn", "?"], rows)

def render_recommendations(recs: List[Tuple[str, str]], n: int = 12) -> None:
    section("Prioritised Recommendations")
    for i, (sev, text) in enumerate(recs[:n], 1):
        print(f"  │ {i:>2}. {sev_label(sev)} {text}")

def render_full_report(rep: Dict[str, Any], only_problems: bool = False) -> None:
    render_policy(rep["policy"])
    render_score(rep["score"])
    for ev in rep["standards"]:
        render_standard(ev, only_problems)
    if len(rep["standards"]) > 1:
        render_standards_matrix(rep["standards"])
    render_recommendations(rep["recommendations"])

def _hbar(n: int, mx: int, width: int = 28) -> str:
    return color("█" * max(1 if n else 0, int(width * n / max(mx, 1))), C.CYAN)

def render_list_audit(r: Dict[str, Any]) -> None:
    section("Overview")
    print(f"  │ Passwords: {r['total']:,}   unique: {r['unique']:,}   duplicates: {r['reused_entries']:,} "
          f"({r['reuse_rate']}%)")
    L = r["length"]
    print(f"  │ Length   : min {L['min']}  max {L['max']}  avg {L['avg']}  median {L['median']}")
    E = r["entropy"]
    print(f"  │ Entropy  : avg {E['avg']} bits  median {E['median']}  (<40 bits: {E['below_40']}%, "
          f"<60 bits: {E['below_60']}%)  pattern-adjusted")
    section("Length Histogram")
    hist = L["hist"]
    buckets: Dict[str, int] = Counter()
    for ln, c in hist.items():
        key = f"{ln:>2}" if ln < 20 else "20+"
        buckets[key] += c
    mx = max(buckets.values()) if buckets else 1
    for k in sorted(buckets, key=lambda x: 99 if x == "20+" else int(x)):
        print(f"  │ {k:>3} │ {_hbar(buckets[k], mx)} {buckets[k]:,} ({_pct(buckets[k], r['total'])}%)")
    section("Character Classes")
    for k, v in r["classes"].items():
        print(f"  │ {k:<8} {score_bar(v, 20)} {v}%")
    section("Charset Mix")
    for k, v in list(r["charsets"].items())[:8]:
        print(f"  │ {k:<26} {v:>8,} ({_pct(v, r['total'])}%)")
    section("Weak / Breach Patterns (offline library)")
    if not r["patterns"]:
        ok("No known weak patterns matched.")
    for k, d in r["patterns"].items():
        ex = f"  e.g. {d['example']}" if d["example"] else ""
        print(f"  │ {sev_label(d['severity'])} {k:<16} {d['count']:>7,} ({d['pct']:>5}%)  "
              f"{color(d['desc'] + ex, C.DIM)}")
    section("Risk Distribution")
    for k, v in r["risk"].items():
        print(f"  │ {sev_label(k)} {_hbar(v, r['total'])} {v:,} ({_pct(v, r['total'])}%)")
    section(f"Top Masks  (top masks cover {r['mask_concentration']}%)")
    for m, c in r["top_masks"]:
        print(f"  │ {m:<40} {c:>7,}")
    A = r["affixes"]
    for key, title in (("prefix4", "Top Prefixes (4)"), ("digit_suffix", "Top Digit Suffixes"),
                       ("symbol_suffix", "Top Symbol Suffixes"), ("suffix3", "Top Suffixes (3)"),
                       ("base_words", "Top Reused Base Words")):
        if A.get(key):
            section(title)
            print("  │ " + "   ".join(f"{color(mask_secret(k) if key == 'base_words' and len(k) > 4 else k, C.CYAN)}"
                                      f"×{v}" for k, v in A[key]))
    if r["duplicates"]:
        section("Most Reused Passwords (masked)")
        print("  │ " + "   ".join(f"{k}×{v}" for k, v in r["duplicates"]))
    comp = r.get("compliance")
    if comp:
        section(f"Compliance vs '{r.get('policy_name')}'")
        print(f"  │ Compliant: {score_bar(comp['pct'])} {comp['pct']}%  ({comp['compliant']:,}/{r['total']:,})")
        for k, d in comp["violations"].items():
            print(f"  │   {d['text']:<36} {d['count']:>7,} ({d['pct']}%)")
    section("Findings")
    for sev, text in r["findings"]:
        print(f"  │ {sev_label(sev)} {text}")

def render_compare(d: Dict[str, Any]) -> None:
    section(f"A = {d['a_name']}   vs   B = {d['b_name']}")
    print(f"  │ Score A: {score_bar(d['score_a'])} {d['score_a']} ({grade_color(d['grade_a'])})")
    print(f"  │ Score B: {score_bar(d['score_b'])} {d['score_b']} ({grade_color(d['grade_b'])})")
    rows = []
    for r in d["fields"]:
        if r["a"] is None and r["b"] is None:
            continue
        w = r["winner"]
        wl = {"A": color("A stronger", C.GREEN), "B": color("B stronger", C.MAGENTA), "=": color("same", C.DIM),
              "?": color("one unknown", C.ORANGE), "~": color("differs", C.YELLOW)}[w]
        rows.append([r["label"], fmt_value(r["field"], r["a"]), fmt_value(r["field"], r["b"]), wl])
    table(["Setting", "A", "B", "Result"], rows)
    section("Standards Coverage")
    rows = [[s["name"], f"{s['a']}%", f"{s['b']}%", ", ".join(s["only_b_fails"]) or "—",
             ", ".join(s["only_a_fails"]) or "—"] for s in d["standards"]]
    table(["Standard", "A", "B", "B-only fails", "A-only fails"], rows, max_col=36)
    section("Gaps")
    if d["b_gaps"]:
        warn("B is weaker than A on: " + ", ".join(d["b_gaps"]))
    if d["a_gaps"]:
        warn("A is weaker than B on: " + ", ".join(d["a_gaps"]))
    if not d["a_gaps"] and not d["b_gaps"]:
        ok("No directional gaps between the two policies.")
