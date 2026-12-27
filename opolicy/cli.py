

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, argparse, sys
from .compare import compare_policies
from .config import CONFIG
from .constants import __version__
from .export import export_payload, to_json
from .list_audit import ListAuditError, audit_password_list, read_password_list
from .parser import load_policy_file, parse_policy_text
from .policy_model import policy_stated
from .presets import PRESET_NAMES, preset_policy
from .remediation import PROFILES, _FIX_RENDERERS, banned_list_seed, build_remediation, recommended_policy
from .render import render_compare, render_list_audit, render_policy, render_recommendations, render_score, render_standard, render_standards_matrix
from .standards import full_policy_report, resolve_standards
from .batch_audit import run_policy_batch

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OPolicy -p policy.json --standard nist          audit a JSON policy vs NIST
  OPolicy -p /etc/security/pwquality.conf --standard all
  OPolicy --text "min 8 chars, expire every 90 days, lock after 5 attempts"
  OPolicy --preset ad-default --standard cis,pci --only-fails
  OPolicy --audit-list leaked-sample.txt -p policy.json --company acme
  OPolicy --breach list.txt --json -o patterns.json
  OPolicy -p current.json --compare proposed.json
  OPolicy -p current.json --fix pam --profile modern
  OPolicy --fix keycloak --profile nist
  OPolicy --banned-list --company acme,acmecorp -o banned.txt
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _cli_policy(path: Optional[str], text: Optional[str], preset: Optional[str]) -> Tuple[Optional[Dict[str, Any]], int]:
    if preset:
        p = preset_policy(preset)
        if not p:
            print(f"[ERROR] unknown preset '{preset}' (use: {', '.join(PRESET_NAMES)})", file=sys.stderr)
            return None, 1
        return p, 0
    if text:
        p, _ = parse_policy_text(text, "cli-text")
        if policy_stated(p) == 0:
            print("[ERROR] no password-policy settings recognised in --text", file=sys.stderr)
            return None, 1
        return p, 0
    if path:
        p, meta = load_policy_file(path)
        if not p:
            print(f"[ERROR] {meta.get('error', 'cannot parse policy')}", file=sys.stderr)
            return None, 1
        return p, 0
    return None, 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OPolicy", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OPolicy — password policy auditor & hardening advisor (no cracking, no online APIs)")
    parser.add_argument("-p", "--policy", metavar="FILE", help="policy file (JSON/PAM/GPO/Keycloak/text, '-' = stdin)")
    parser.add_argument("--text", metavar="TEXT", help="policy described in free text")
    parser.add_argument("--preset", metavar="NAME", help="built-in policy: " + ", ".join(PRESET_NAMES))
    parser.add_argument("--standard", "-s", metavar="STD",
                        help="nist|cis|pci|iso|microsoft|google|ad|all (comma-separated)")
    parser.add_argument("--only-fails", action="store_true", help="hide passing controls")
    parser.add_argument("--audit-list", metavar="FILE", help="audit a PLAINTEXT password list")
    parser.add_argument("--breach", metavar="FILE", help="breach-pattern summary for a plaintext list")
    parser.add_argument("--company", metavar="WORDS", help="company/org words for pattern detection")
    parser.add_argument("--top", type=int, metavar="N", help="top-N for prefixes/suffixes/masks")
    parser.add_argument("--batch", metavar="DIR", help="fleet scorecard: audit every policy file in a directory")
    parser.add_argument("--compare", metavar="FILE", help="compare -p policy (A) with this policy (B)")
    parser.add_argument("--fix", metavar="TARGET", nargs="?", const="all",
                        choices=["all"] + list(_FIX_RENDERERS),
                        help="remediation config (all|" + "|".join(_FIX_RENDERERS) + ")")
    parser.add_argument("--profile", choices=list(PROFILES), default="modern", help="remediation profile")
    parser.add_argument("--banned-list", action="store_true", help="print a seed banned-password list")
    parser.add_argument("--json", action="store_true", help="output JSON (same as --format json)")
    parser.add_argument("--format", choices=["txt", "csv", "json"], help="report format")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--fail-under", type=int, metavar="SCORE", help="exit 2 if policy score < SCORE (CI gate)")
    parser.add_argument("--version", action="version", version=f"OPolicy {__version__}")
    args = parser.parse_args(argv)

    fmt = "json" if args.json else (args.format or "txt")
    if args.company is not None:
        CONFIG["company_words"] = args.company
    if args.top:
        if not 1 <= args.top <= 100:
            parser.error("--top must be 1-100")
        CONFIG["top_n"] = args.top

    # ── fleet batch (independent of a single -p policy) ──
    if args.batch:
        try:
            stds = resolve_standards(args.standard or CONFIG.get("default_standard", "all"))
        except ValueError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        return run_policy_batch(args.batch, stds, fmt, args.output)

    policy, rc = _cli_policy(args.policy, args.text, args.preset)
    if rc:
        return rc

    # ── banned list ──
    if args.banned_list:
        return _emit(banned_list_seed(), args.output)

    # ── list audit / breach ──
    if args.audit_list or args.breach:
        path = args.audit_list or args.breach
        try:
            pws, st = read_password_list(path)
            if st["hash_like"]:
                print(f"[!] skipped {st['hash_like']} hash-like lines (OPolicy never cracks hashes)",
                      file=sys.stderr)
            r = audit_password_list(pws, policy, live=sys.stderr.isatty() and fmt == "txt" and not args.output)
        except ListAuditError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        if args.breach and not args.audit_list:
            r = {"total": r["total"], "patterns": r["patterns"], "risk": r["risk"], "findings": r["findings"]}
            if fmt == "json":
                return _emit(to_json(r), args.output)
            lines = [f"Breach-pattern summary — {r['total']:,} passwords"]
            for k, d in r["patterns"].items():
                lines.append(f"  {d['severity'].upper():<8} {k:<16} {d['count']:>7} ({d['pct']}%)  {d['desc']}")
            lines.append("Risk: " + ", ".join(f"{k}={v}" for k, v in r["risk"].items()))
            return _emit("\n".join(lines), args.output)
        if fmt != "txt" or args.output:
            return _emit(export_payload("list", r, fmt), args.output)
        render_list_audit(r)
        return 0

    # ── compare ──
    if args.compare:
        if not policy:
            print("[ERROR] --compare needs a base policy (-p / --text / --preset)", file=sys.stderr); return 1
        b, meta = load_policy_file(args.compare)
        if not b:
            print(f"[ERROR] {meta.get('error')}", file=sys.stderr); return 1
        d = compare_policies(policy, b)
        if fmt != "txt" or args.output:
            return _emit(export_payload("compare", d, fmt), args.output)
        render_compare(d)
        return 0

    # ── remediation ──
    if args.fix:
        rec = recommended_policy(policy, args.profile)
        if fmt == "json":
            return _emit(to_json({"recommended_policy": rec, "config": build_remediation(rec, args.fix)}),
                         args.output)
        return _emit(build_remediation(rec, args.fix), args.output)

    # ── standards audit ──
    if policy is None:
        if args.standard:
            print("[ERROR] --standard needs a policy (-p FILE, --text, or --preset NAME)", file=sys.stderr)
            return 1
        parser.print_help()
        return 0
    try:
        stds = resolve_standards(args.standard or CONFIG.get("default_standard", "all"))
    except ValueError as e:
        print(f"[ERROR] {e}", file=sys.stderr); return 1
    rep = full_policy_report(policy, stds)
    if fmt != "txt" or args.output:
        rc = _emit(export_payload("policy", rep, fmt), args.output)
    else:
        render_policy(policy)
        render_score(rep["score"])
        for ev in rep["standards"]:
            render_standard(ev, args.only_fails)
        if len(stds) > 1:
            render_standards_matrix(rep["standards"])
        render_recommendations(rep["recommendations"])
    if args.fail_under is not None and rep["score"]["score"] < args.fail_under:
        print(f"[FAIL] policy score {rep['score']['score']} below required {args.fail_under}", file=sys.stderr)
        return 2
    return rc
