from __future__ import annotations

import csv
import glob
import io
import json
import os
from typing import Any, Dict, List, Optional

from .constants import __version__
from .parser import load_policy_file
from .standards import evaluate_standard, grade_color, resolve_standards, score_policy
from .ui import C, color, ok, print_header, section, stamp, table, warn

# ═══════════════════════════════════════════════════════════════
#  FLEET SCORECARD / BATCH  (v2.0)
# ═══════════════════════════════════════════════════════════════

def audit_policy_batch(files: List[str], stds: List[str]) -> List[Dict[str, Any]]:
    """Score and standards-evaluate many policy files for a fleet scorecard."""
    rows: List[Dict[str, Any]] = []
    for path in files:
        name = os.path.basename(path)
        p, meta = load_policy_file(path)
        if not p:
            rows.append({"file": name, "error": meta.get("error", "parse failed")})
            continue
        sc = score_policy(p)
        evals = [evaluate_standard(p, s) for s in stds]
        rows.append({
            "file": name,
            "score": sc["score"],
            "grade": sc["grade"],
            "realistic_bits": sc["realistic_bits"],
            "compliant": sum(1 for e in evals if e["compliant"]),
            "standards": len(stds),
            "coverage": {e["standard"]: e["coverage"] for e in evals},
        })
    return rows


def render_policy_batch(rows: List[Dict[str, Any]], stds: List[str]) -> None:
    print_header("Fleet Policy Scorecard")
    headers = ["POLICY FILE", "GRADE", "SCORE", "BITS", "COMPLIANT"] + [s.upper() for s in stds]
    body: List[List[str]] = []
    ok_rows = [r for r in rows if "error" not in r]
    for r in rows:
        if "error" in r:
            body.append([r["file"], "—", "—", "—", color(r["error"][:18], C.RED)] + ["—"] * len(stds))
            continue
        cov = r["coverage"]
        body.append([
            r["file"], grade_color(r["grade"]), str(r["score"]), str(r["realistic_bits"]),
            f"{r['compliant']}/{r['standards']}",
        ] + [f"{cov.get(s, 0)}%" for s in stds])
    table(headers, body)
    print()
    if ok_rows:
        avg = round(sum(r["score"] for r in ok_rows) / len(ok_rows), 1)
        best = max(ok_rows, key=lambda r: r["score"])
        worst = min(ok_rows, key=lambda r: r["score"])
        section("Fleet Summary")
        print(f"  Policies audited : {len(ok_rows)} ({len(rows) - len(ok_rows)} unparsable)")
        print(f"  Average score    : {avg}")
        print(f"  Strongest        : {best['file']}  ({grade_color(best['grade'])} {best['score']})")
        print(f"  Weakest          : {worst['file']}  ({grade_color(worst['grade'])} {worst['score']})")
    else:
        warn("No policy files could be parsed.")


def policy_batch_csv(rows: List[Dict[str, Any]], stds: List[str]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["file", "grade", "score", "realistic_bits", "compliant", "standards"]
               + [f"coverage_{s}" for s in stds])
    for r in rows:
        if "error" in r:
            w.writerow([r["file"], "ERROR", "", "", "", r["error"]] + [""] * len(stds))
            continue
        cov = r["coverage"]
        w.writerow([r["file"], r["grade"], r["score"], r["realistic_bits"],
                    r["compliant"], r["standards"]] + [cov.get(s, 0) for s in stds])
    return buf.getvalue()


def _write(text: str, output: Optional[str]) -> int:
    if output:
        try:
            from pathlib import Path
            Path(output).expanduser().write_text(text, encoding="utf-8")
            print(f"[+] written {output}")
        except OSError as e:
            print(f"[ERROR] cannot write {output}: {e}")
            return 1
    else:
        print(text)
    return 0


def run_policy_batch(path: str, stds: List[str], fmt: str, output: Optional[str]) -> int:
    if os.path.isdir(path):
        files = sorted(
            os.path.join(path, f) for f in os.listdir(path)
            if os.path.isfile(os.path.join(path, f)) and not f.startswith(".")
        )
    else:
        files = sorted(glob.glob(path))
    if not files:
        print(f"[ERROR] no policy files found at {path}")
        return 1
    rows = audit_policy_batch(files, stds)
    if fmt == "json":
        data = {"tool": "OPolicy", "version": __version__, "generated": stamp(),
                "standards": stds, "results": rows}
        return _write(to_json_safe(data), output)
    if fmt == "csv":
        return _write(policy_batch_csv(rows, stds), output)
    render_policy_batch(rows, stds)
    return 0


def to_json_safe(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False, default=str)


# ── interactive wrapper (menu) ──────────────────────────────────
def module_batch() -> None:
    from .ui import ask, err
    print_header("Fleet Policy Scorecard")
    d = ask("Directory of policy files")
    if not d:
        warn("No directory given."); return
    if not os.path.isdir(d):
        err("Not a directory."); return
    spec = ask("Standards (nist,cis,pci,... or all)", "all")
    try:
        stds = resolve_standards(spec or "all")
    except ValueError as e:
        err(str(e)); return
    files = sorted(
        os.path.join(d, f) for f in os.listdir(d)
        if os.path.isfile(os.path.join(d, f)) and not f.startswith(".")
    )
    if not files:
        warn("No files in that directory."); return
    render_policy_batch(audit_policy_batch(files, stds), stds)
