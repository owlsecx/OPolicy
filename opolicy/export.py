

from __future__ import annotations
from .deps import Any, Callable, Dict, Path, csv, datetime, io, json, re, subprocess, sys
from .config import CONFIG, _APP_DIR
from .constants import __author__, __version__, __website__
from .list_audit import _pct
from .policy_model import POLICY_FIELDS, fmt_value
from .render import render_compare, render_full_report, render_list_audit
from . import ui
from .ui import C, color, err, info, ok, stamp, warn

# ═══════════════════════════════════════════════════════════════
# MODULE — REPORT EXPORT
# ═══════════════════════════════════════════════════════════════

def capture_plain(fn: Callable[..., None], *args: Any, **kw: Any) -> str:
    """Run a renderer with colours off and return its text."""
    saved = ui._NO_COLOR
    buf = io.StringIO()
    ui._NO_COLOR = True
    old = sys.stdout
    try:
        sys.stdout = buf
        fn(*args, **kw)
    finally:
        sys.stdout = old
        ui._NO_COLOR = saved
    return buf.getvalue()

def _txt_header(kind: str) -> str:
    return (f"OPolicy {__version__} — {kind}\nGenerated: {stamp()}\nAuthor: {__author__}  |  {__website__}\n"
            + "=" * 66 + "\n")

def policy_report_txt(rep: Dict[str, Any]) -> str:
    return _txt_header("Password Policy Audit") + capture_plain(render_full_report, rep)

def policy_report_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["section", "id", "title", "severity", "status", "detail"])
    for k in POLICY_FIELDS:
        w.writerow(["policy", k, POLICY_FIELDS[k][1], "", fmt_value(k, rep["policy"].get(k)), ""])
    w.writerow(["score", "score", "overall", "", rep["score"]["score"], rep["score"]["grade"]])
    for ev in rep["standards"]:
        for r in ev["results"]:
            w.writerow([ev["standard"], r["id"], r["title"], r["severity"], r["status"], r["detail"]])
        w.writerow([ev["standard"], "coverage", ev["name"], "", ev["verdict"], f"{ev['coverage']}%"])
    for i, (sev, text) in enumerate(rep["recommendations"], 1):
        w.writerow(["recommendation", i, text, sev, "", ""])
    return buf.getvalue()

def list_audit_csv(r: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["metric", "key", "count", "pct"])
    for L, c in r["length"]["hist"].items():
        w.writerow(["length", L, c, _pct(c, r["total"])])
    for k, c in r["charsets"].items():
        w.writerow(["charset", k, c, _pct(c, r["total"])])
    for k, d in r["patterns"].items():
        w.writerow(["pattern", k, d["count"], d["pct"]])
    for k, c in r["risk"].items():
        w.writerow(["risk", k, c, _pct(c, r["total"])])
    for m, c in r["top_masks"]:
        w.writerow(["mask", m, c, _pct(c, r["total"])])
    for grp, items in r["affixes"].items():
        for k, c in items:
            w.writerow([grp, k, c, _pct(c, r["total"])])
    comp = r.get("compliance")
    if comp:
        w.writerow(["compliance", "compliant", comp["compliant"], comp["pct"]])
        for k, d in comp["violations"].items():
            w.writerow(["violation", k, d["count"], d["pct"]])
    return buf.getvalue()

def compare_csv(d: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["field", d["a_name"], d["b_name"], "winner"])
    for r in d["fields"]:
        w.writerow([r["field"], fmt_value(r["field"], r["a"]), fmt_value(r["field"], r["b"]), r["winner"]])
    return buf.getvalue()

def to_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, default=str, ensure_ascii=False)

def export_payload(kind: str, data: Dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return to_json({"tool": "OPolicy", "version": __version__, "kind": kind, "generated": stamp(), "data": data})
    if kind == "policy":
        return policy_report_csv(data) if fmt == "csv" else policy_report_txt(data)
    if kind == "list":
        return list_audit_csv(data) if fmt == "csv" else _txt_header("Password List Audit") + capture_plain(
            render_list_audit, data)
    if kind == "compare":
        return compare_csv(data) if fmt == "csv" else _txt_header("Policy Comparison") + capture_plain(
            render_compare, data)
    return to_json(data)

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", s or "report")[:60]

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(kind: str, data: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser → optional clipboard."""
    if not data:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  CSV")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    fmt_ch = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    fmt, ext = {"2": ("csv", ".csv"), "3": ("json", ".json")}.get(fmt_ch, ("txt", ".txt"))
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    payload = export_payload(kind, data, fmt)
    offer_save(payload, f"opolicy-{kind}-{_safe_name(label)}-{ts}{ext}", ask_first=False)
    offer_clipboard(payload)

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
