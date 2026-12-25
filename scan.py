#!/usr/bin/env python3
"""Whole-repository scanner: security, secrets, vulnerable dependencies, simplification and AI review.

Usage:
    python scan.py <github-url | owner/repo | local-path> [--out scan-report] [--no-ai] [--history]

Static tools are optional; any that are not installed are skipped and noted in the report.
The AI pass runs PR-Agent (https://github.com/JWEB0689/pr-agent) with Gemini over the whole codebase
in batches. It needs GEMINI_API_KEY in the environment.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}
EXCLUDE_DIRS = ["node_modules", "vendor", "dist", "build", ".git", ".venv", "venv", "__pycache__",
                "third_party", ".next", "target", "Pods", ".gradle"]
CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".kts", ".swift",
             ".rb", ".php", ".cs", ".c", ".h", ".cc", ".cpp", ".hpp", ".scala", ".sh", ".bash", ".ps1", ".sql",
             ".vue", ".svelte", ".dart", ".lua", ".pl", ".ex", ".exs", ".tf", ".yml", ".yaml", ".rules", ".gradle",
             ".html", ".dockerfile"}
CODE_NAMES = {"Dockerfile", "Makefile", "Jenkinsfile"}
SKIP_FILE_RE = re.compile(r"(\.min\.(js|css)$|(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|"
                          r"uv\.lock|Cargo\.lock|go\.sum|gradlew(\.bat)?)$)")
# Ruff rules that point at bugs (medium) vs. code that can be simplified or modernised (low).
RUFF_SELECT = "F,E9,B,PLE,PLW,SIM,C4,PERF,RET,PIE,UP,C901"
RUFF_BUG_PREFIXES = ("F", "E9", "B", "PLE", "PLW")
JS_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
ESLINT_SECURITY_RULES = {"no-eval", "no-implied-eval", "no-new-func", "no-script-url"}
ESLINT_SIMPLIFY_RULES = {
    "complexity", "no-var", "prefer-const", "no-lonely-if", "no-unneeded-ternary",
    "no-useless-return", "no-else-return", "object-shorthand", "prefer-template", "no-extra-boolean-cast",
}

AI_INSTRUCTIONS = """\
IMPORTANT CONTEXT: this is NOT a normal pull request. The diff adds an entire existing codebase (or one batch of it)
so you can perform a full code audit. Treat every file as existing production code.
Report the most valuable findings across these areas, most severe first:
1. Security vulnerabilities (injection, authn/authz flaws, unsafe deserialization, SSRF, path traversal, XSS,
   hard-coded secrets, insecure crypto, overly broad permissions, unsafe CI/workflow configuration).
2. Real bugs and edge cases (error handling, race conditions, resource leaks, incorrect logic).
3. Code that can be simplified or written better: duplicated logic, needless complexity, dead code,
   overly long functions, non-idiomatic constructs. Show the simpler version when helpful.
4. Performance problems and maintainability risks.
Be concrete: name the file and lines, explain the impact in one or two sentences, and suggest the fix.
Do not comment on the fact that the files are newly added, on missing PR descriptions, or on tests for this 'PR'.
"""


def log(msg: str) -> None:
    print(f"[scan] {msg}", file=sys.stderr, flush=True)


def run(cmd: list[str], cwd: Path | None = None, env: dict | None = None,
        timeout: int = 1800) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


class Skipped(Exception):
    """Raised by a scanner that had nothing to scan (not an error)."""


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def has_files(root: Path, exts: set[str]) -> bool:
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for f in files:
            if Path(f).suffix.lower() in exts and not Path(dp, f).is_symlink():
                return True
    return False


# --------------------------------------------------------------------------- target acquisition

def normalize_target(target: str) -> tuple[str | None, Path | None]:
    """Return (clone_url, None) for remote targets or (None, path) for local directories."""
    if Path(target).expanduser().is_dir():
        return None, Path(target).expanduser().resolve()
    if re.fullmatch(r"[\w.-]+/[\w.-]+", target):
        return f"https://github.com/{target}.git", None
    m = re.match(r"https?://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/.*)?$", target)
    if m:
        return f"https://github.com/{m.group(1)}/{m.group(2)}.git", None
    if target.startswith(("https://", "http://", "git@")):
        return target, None
    raise SystemExit(f"Not a directory, GitHub URL, or owner/repo: {target}")


def clone(url: str, dest: Path, ref: str | None, history: bool) -> None:
    cmd = ["git"]
    token = os.environ.get("SCAN_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://github.com/"):
        # Pass the token as a header so it never lands in .git/config or the logs.
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        cmd += ["-c", f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}"]
    cmd += ["clone", "--quiet"]
    if not history:
        cmd += ["--depth", "1"]
    if ref:
        cmd += ["--branch", ref]
    res = run(cmd + [url, str(dest)])
    if res.returncode != 0:
        raise SystemExit(f"git clone failed: {res.stderr.strip()}")


# --------------------------------------------------------------------------- static tools

def finding(tool, severity, category, title, path="", line=None, detail="", rule=""):
    return {"tool": tool, "severity": severity, "category": category, "title": title.strip(),
            "path": path, "line": line, "detail": detail.strip(), "rule": rule}


def rel(path: str, root: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(root))
    except ValueError:
        return path.removeprefix("./")


def scan_semgrep(root: Path, raw: Path, config: str) -> list[dict]:
    args = ["semgrep", "scan", "--json", "--quiet", "--metrics", "off", "--timeout", "30"]
    for c in config.split(","):
        args += ["--config", c.strip()]
    res = run(args + ["."], cwd=root, timeout=3600)
    (raw / "semgrep.json").write_text(res.stdout)
    if res.returncode != 0 and not res.stdout.strip():
        raise RuntimeError(res.stderr.strip()[:200] or f"exit {res.returncode}")
    data = json.loads(res.stdout or "{}")
    sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cat = "security" if meta.get("category", "security") == "security" or meta.get("cwe") else "quality"
        out.append(finding("semgrep", sev.get(extra.get("severity"), "low"), cat,
                           extra.get("message", "").split("\n")[0][:220], r.get("path", ""),
                           r.get("start", {}).get("line"), rule=r.get("check_id", "").rsplit(".", 1)[-1]))
    return out


def scan_bandit(root: Path, raw: Path) -> list[dict]:
    if not has_files(root, {".py"}):
        raise Skipped("no Python files")
    excludes = ",".join(f"./{d}" for d in EXCLUDE_DIRS) + ",./tests,./test"
    res = run(["bandit", "-r", ".", "-f", "json", "-q", "-x", excludes], cwd=root)
    (raw / "bandit.json").write_text(res.stdout)
    if res.returncode not in (0, 1) and not res.stdout.strip():
        raise RuntimeError(res.stderr.strip()[:200] or f"exit {res.returncode}")
    data = json.loads(res.stdout or "{}")
    sev = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    return [finding("bandit", sev.get(r.get("issue_severity"), "low"), "security", r.get("issue_text", ""),
                    rel(r.get("filename", ""), root), r.get("line_number"), rule=r.get("test_id", ""))
            for r in data.get("results", [])
            # Low-confidence + low-severity bandit hits are mostly noise.
            if not (r.get("issue_severity") == "LOW" and r.get("issue_confidence") == "LOW")]


def scan_ruff(root: Path, raw: Path) -> list[dict]:
    if not has_files(root, {".py"}):
        raise Skipped("no Python files")
    res = run(["ruff", "check", "--isolated", "--select", RUFF_SELECT, "--config", "lint.mccabe.max-complexity=12",
               "--exclude", ",".join(EXCLUDE_DIRS), "--output-format", "json", "--exit-zero", "."], cwd=root)
    (raw / "ruff.json").write_text(res.stdout)
    if res.returncode != 0 and not res.stdout.strip():
        raise RuntimeError(res.stderr.strip()[:200] or f"exit {res.returncode}")
    out = []
    for r in json.loads(res.stdout or "[]"):
        code = r.get("code") or ""
        bug = code.startswith(RUFF_BUG_PREFIXES)
        fix = (r.get("fix") or {}).get("message") or ""
        out.append(finding("ruff", "medium" if bug else "low", "bug" if bug else "simplify", r.get("message", ""),
                           rel(r.get("filename", ""), root), (r.get("location") or {}).get("row"), fix, code))
    return out


def scan_eslint(root: Path, raw: Path) -> list[dict]:
    if not has_files(root, JS_EXTS):
        raise Skipped("no JS/TS files")
    cfg = Path(__file__).resolve().parent / "eslint.config.mjs"
    eslint_bin = Path(shutil.which("eslint")).resolve()
    node_modules = next((p for p in eslint_bin.parents if p.name == "node_modules"), eslint_bin.parent.parent)
    env = {**os.environ, "SCANNER_ESLINT_NODE_MODULES": str(node_modules)}
    res = run(["eslint", "--no-config-lookup", "-c", str(cfg), "--format", "json",
               "--no-error-on-unmatched-pattern", "."], cwd=root, env=env)
    (raw / "eslint.json").write_text(res.stdout)
    if res.returncode not in (0, 1) and not res.stdout.strip():
        raise RuntimeError(res.stderr.strip()[:200] or f"exit {res.returncode}")
    out = []
    for file_res in json.loads(res.stdout or "[]"):
        path = rel(file_res.get("filePath", ""), root)
        for msg in file_res.get("messages", []):
            rule = msg.get("ruleId")
            if msg.get("fatal") or not rule:
                continue
            if rule in ESLINT_SECURITY_RULES:
                sev, cat = "high", "security"
            elif rule in ESLINT_SIMPLIFY_RULES:
                sev, cat = "low", "simplify"
            else:
                sev, cat = "medium", "bug"
            out.append(finding("eslint", sev, cat, msg.get("message", ""), path, msg.get("line"), rule=rule))
    return out


def scan_gitleaks(root: Path, raw: Path, history: bool) -> list[dict]:
    report = raw / "gitleaks.json"
    mode = ["git", "."] if history and (root / ".git").exists() else ["dir", "."]
    res = run(["gitleaks", *mode, "--report-format", "json", "--report-path", str(report), "--redact",
               "--exit-code", "0", "--no-banner", "--log-level", "error"], cwd=root, timeout=3600)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip()[:200] or f"exit {res.returncode}")
    data = json.loads(report.read_text() or "[]") if report.exists() else []
    return [finding("gitleaks", "critical", "secret", f"Possible secret: {r.get('Description') or r.get('RuleID')}",
                    r.get("File", ""), r.get("StartLine"),
                    f"commit {r['Commit'][:10]}" if r.get("Commit") else "", r.get("RuleID", ""))
            for r in data]


def cvss_to_sev(score: str | None) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "medium"
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"


def scan_osv(root: Path, raw: Path) -> list[dict]:
    res = run(["osv-scanner", "scan", "source", "-r", "--format", "json", "--verbosity", "error", "."],
              cwd=root, timeout=1800)
    (raw / "osv.json").write_text(res.stdout)
    if res.returncode == 128 or (not res.stdout.strip() and "no package sources found" in res.stderr.lower()):
        raise Skipped("no supported lockfiles found (e.g. Gradle needs dependency locking; "
                      "GitHub Dependabot may still report issues)")
    if res.returncode not in (0, 1) and not res.stdout.strip():
        raise RuntimeError(res.stderr.strip()[:200] or f"exit {res.returncode}")
    data = json.loads(res.stdout)
    out = []
    for result in data.get("results", []):
        src = rel(result.get("source", {}).get("path", ""), root)
        for pkg in result.get("packages", []):
            p = pkg.get("package", {})
            summaries = {v.get("id"): v.get("summary", "") for v in pkg.get("vulnerabilities", [])}
            for group in pkg.get("groups", []):
                ids = group.get("ids", [])
                main = next((i for i in ids if i.startswith(("GHSA", "CVE"))), ids[0] if ids else "")
                out.append(finding("osv-scanner", cvss_to_sev(group.get("max_severity")), "dependency",
                                   f"{p.get('name')} {p.get('version')} ({p.get('ecosystem')}): "
                                   f"{summaries.get(main) or main}", src, None,
                                   "Advisories: " + ", ".join(ids), main))
    return out


# --------------------------------------------------------------------------- AI review via PR-Agent

def code_files(root: Path, max_file_bytes: int) -> list[Path]:
    res = run(["git", "ls-files"], cwd=root) if (root / ".git").exists() else None
    if res and res.returncode == 0:
        candidates = [root / p for p in res.stdout.splitlines()]
    else:
        candidates = [p for p in root.rglob("*") if p.is_file()]
    files = []
    for p in candidates:
        r = p.relative_to(root).as_posix()
        if any(part in EXCLUDE_DIRS for part in Path(r).parts) or SKIP_FILE_RE.search(r):
            continue
        if p.is_symlink() or not (p.suffix.lower() in CODE_EXTS or p.name in CODE_NAMES) or not p.is_file():
            continue
        if 0 < p.stat().st_size <= max_file_bytes:
            files.append(p)
    return sorted(files)


def batches(files: list[Path], budget: int) -> list[list[Path]]:
    out, cur, size = [], [], 0
    for f in files:  # sorted paths keep related files together
        s = f.stat().st_size
        if cur and size + s > budget:
            out.append(cur)
            cur, size = [], 0
        cur.append(f)
        size += s
    return out + [cur] if cur else out


def ai_review(root: Path, out: Path, model: str, budget: int, max_batches: int) -> tuple[list[str], str]:
    """Run PR-Agent /review on batches of the codebase. Returns (markdown sections, status note)."""
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_AI_STUDIO__GEMINI_API_KEY")
    if not key:
        return [], "skipped: GEMINI_API_KEY is not set"
    if not have("pr-agent"):
        return [], "skipped: pr-agent is not installed (see install-tools.sh)"
    files = code_files(root, max_file_bytes=budget)
    if not files:
        return [], "skipped: no supported source files found"
    groups = batches(files, budget)
    note = f"{len(files)} files in {len(groups)} batch(es)"
    if len(groups) > max_batches:
        note += f"; only the first {max_batches} batches were reviewed (raise --max-ai-batches to cover the rest)"
        groups = groups[:max_batches]
    work = Path(tempfile.mkdtemp(prefix="scan-ai-"))
    try:
        return _run_ai_batches(work, root, out, groups, model, key, note)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _run_ai_batches(work: Path, root: Path, out: Path, groups: list[list[Path]],
                    model: str, key: str, note: str) -> tuple[list[str], str]:
    git = ["git", "-c", "user.name=scanner", "-c", "user.email=scanner@localhost", "-c", "commit.gpgsign=false"]
    run(["git", "init", "-q", "-b", "scan-base"], cwd=work)
    run(git + ["commit", "-q", "--allow-empty", "-m", "empty base"], cwd=work)
    env = {**os.environ,
           "GOOGLE_AI_STUDIO__GEMINI_API_KEY": key,
           "CONFIG__GIT_PROVIDER": "local",
           "CONFIG__MODEL": model,
           "CONFIG__FALLBACK_MODELS": "[]",
           "CONFIG__PUBLISH_OUTPUT_PROGRESS": "false",
           "CONFIG__USE_REPO_SETTINGS_FILE": "false",
           "CONFIG__USE_GLOBAL_SETTINGS_FILE": "false",
           "PR_REVIEWER__REQUIRE_TESTS_REVIEW": "false",
           "PR_REVIEWER__REQUIRE_ESTIMATE_EFFORT_TO_REVIEW": "false",
           "PR_REVIEWER__REQUIRE_TICKET_ANALYSIS_REVIEW": "false",
           "PR_REVIEWER__REQUIRE_SECURITY_REVIEW": "true",
           "PR_REVIEWER__PERSISTENT_FINDING_STATE": "false",
           "PR_REVIEWER__ENABLE_REVIEW_COVERAGE_FOOTER": "false",
           "PR_REVIEWER__ENABLE_LARGE_PR_CHUNKING": "true",
           "PR_REVIEWER__NUM_MAX_FINDINGS": "12",
           "PR_REVIEWER__EXTRA_INSTRUCTIONS": AI_INSTRUCTIONS}
    sections = []
    for i, group in enumerate(groups, 1):
        names = [f.relative_to(root).as_posix() for f in group]
        log(f"AI batch {i}/{len(groups)}: {len(names)} files")
        run(["git", "checkout", "-q", "-B", f"batch-{i}", "scan-base"], cwd=work)
        run(["git", "rm", "-rq", "--ignore-unmatch", "."], cwd=work)
        for f, name in zip(group, names, strict=True):
            dest = work / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, dest)
        run(["git", "add", "-A"], cwd=work)
        run(git + ["commit", "-q", "-m", f"Full-repo audit batch {i}"], cwd=work)
        review = out / "ai" / f"batch-{i:02d}.md"
        review.parent.mkdir(parents=True, exist_ok=True)
        res = run(["pr-agent", "--pr_url", "scan-base", "review"], cwd=work,
                  env={**env, "LOCAL__REVIEW_PATH": str(review)}, timeout=1800)
        (out / "ai" / f"batch-{i:02d}.log").write_text(res.stdout + res.stderr)
        body = review.read_text().strip() if review.exists() else ""
        hint = ""
        if res.returncode != 0 or not body:
            m = re.search(r"API key not valid|exceeded its monthly spending cap|quota|rate limit",
                          res.stdout + res.stderr, re.I)
            hint = m.group(0) if m else ""
            body = (f"⚠️ PR-Agent failed on this batch (exit code {res.returncode}{', ' + hint if hint else ''}); "
                    f"see `ai/batch-{i:02d}.log` in the report artifact.\n\n{body}")
        listed = ", ".join(f"`{n}`" for n in names[:15]) + (f" and {len(names) - 15} more" if len(names) > 15 else "")
        sections.append(f"### Batch {i}\n\n<details><summary>Files reviewed</summary>\n\n{listed}\n\n</details>\n\n"
                        + re.sub(r"^(#{1,2}) ", r"#\1## ", body, flags=re.M))
        if re.search(r"API key not valid|spending cap|quota", hint, re.I):
            note += f"; stopped after batch {i}: Gemini account problem ({hint}), fix the key/billing and re-run"
            break
    return sections, note


# --------------------------------------------------------------------------- report

def md_table(findings: list[dict], limit: int) -> str:
    rows = ["| Sev | Where | Finding | Tool / rule |", "|---|---|---|---|"]
    for f in findings[:limit]:
        where = f"`{f['path']}" + (f":{f['line']}`" if f["line"] else "`") if f["path"] else ""
        text = f["title"].replace("|", "\\|").replace("\n", " ")
        if f["detail"]:
            text += f"<br><sub>{f['detail'].replace('|', chr(92) + '|')[:200]}</sub>"
        rows.append(f"| {SEV_ICON[f['severity']]} {f['severity']} | {where} | {text} | {f['tool']} `{f['rule']}` |")
    if len(findings) > limit:
        rows.append(f"\n_…{len(findings) - limit} more in `findings.json`._")
    return "\n".join(rows)


def build_report(name: str, findings: list[dict], tool_status: dict, ai_sections: list[str], ai_note: str,
                 limit: int) -> str:
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["path"], f["line"] or 0))
    counts = Counter(f["severity"] for f in findings)
    by_cat = {c: [f for f in findings if f["category"] == c]
              for c in ["secret", "dependency", "security", "bug", "quality", "simplify"]}
    lines = [f"# Full repository scan: {name}", "",
             " · ".join(f"{SEV_ICON[s]} **{counts.get(s, 0)}** {s}" for s in SEVERITIES), "",
             "| Tool | Status |", "|---|---|"]
    lines += [f"| {t} | {s} |" for t, s in tool_status.items()]
    titles = {"secret": "🔑 Leaked secrets", "dependency": "📦 Vulnerable dependencies",
              "security": "🛡️ Security issues", "bug": "🐞 Likely bugs", "quality": "🧹 Code quality"}
    for cat, title in titles.items():
        if by_cat[cat]:
            lines += ["", f"## {title} ({len(by_cat[cat])})", "", md_table(by_cat[cat], limit)]
    simplify = by_cat["simplify"]
    if simplify:
        lines += ["", f"## ✂️ Code that can be simplified ({len(simplify)})", "",
                  "| Rule | Count | Example |", "|---|---|---|"]
        for (tool, rule), n in Counter((f["tool"], f["rule"]) for f in simplify).most_common(25):
            ex = next(f for f in simplify if f["tool"] == tool and f["rule"] == rule)
            title = ex["title"].replace("|", "\\|")
            lines.append(f"| {tool} `{rule}` | {n} | {title} (`{ex['path']}:{ex['line']}`) |")
        if any(f["tool"] == "ruff" for f in simplify):
            lines += ["", "_Many Ruff findings can be auto-fixed with "
                      "`ruff check --fix --select SIM,C4,UP,RET,PIE .`_"]
    lines += ["", "## 🤖 AI review (PR-Agent + Gemini)", "", f"_{ai_note}_", ""] + ai_sections
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="GitHub URL, owner/repo, any git URL, or a local directory")
    ap.add_argument("--out", default="scan-report", help="output directory (default: scan-report)")
    ap.add_argument("--name", help="display name for the report (default: the target)")
    ap.add_argument("--ref", help="branch or tag to scan (remote targets)")
    ap.add_argument("--history", action="store_true", help="clone full history and scan it for leaked secrets")
    ap.add_argument("--no-ai", action="store_true", help="skip the PR-Agent/Gemini review")
    ap.add_argument("--model", default=os.environ.get("SCAN_MODEL", "gemini/gemini-3.8-flash"),
                    help="LiteLLM model name for PR-Agent (default: gemini/gemini-3.8-flash)")
    ap.add_argument("--ai-batch-bytes", type=int, default=200_000, help="source bytes per AI batch")
    ap.add_argument("--max-ai-batches", type=int, default=10, help="cap on AI batches (cost control)")
    ap.add_argument("--semgrep-config", default="p/default", help="comma-separated Semgrep rulesets")
    ap.add_argument("--limit", type=int, default=150, help="max rows per report table")
    ap.add_argument("--fail-on", choices=SEVERITIES + ["never"], default="never",
                    help="exit 1 if any finding is at or above this severity")
    args = ap.parse_args()

    out = Path(args.out).resolve()
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    url, root = normalize_target(args.target)
    tmp = Path(tempfile.mkdtemp(prefix="scan-src-")) if url else None
    try:
        if url:
            root = tmp / "repo"
            log(f"cloning {url}")
            clone(url, root, args.ref, args.history)
        name = args.name or (args.target if url else root.name)

        tools = [("gitleaks", "secrets", lambda: scan_gitleaks(root, raw, args.history)),
                 ("osv-scanner", "dependency CVEs", lambda: scan_osv(root, raw)),
                 ("semgrep", "security (all languages)", lambda: scan_semgrep(root, raw, args.semgrep_config)),
                 ("bandit", "Python security", lambda: scan_bandit(root, raw)),
                 ("ruff", "Python bugs & simplification", lambda: scan_ruff(root, raw)),
                 ("eslint", "JS/TS bugs & simplification", lambda: scan_eslint(root, raw))]
        findings, status = [], {}
        for tool, label, fn in tools:
            if not have(tool):
                status[f"{tool} ({label})"] = "⚠️ not installed, skipped"
                continue
            log(f"running {tool}")
            try:
                got = fn()
                findings += got
                status[f"{tool} ({label})"] = f"✅ {len(got)} findings"
            except Skipped as e:
                status[f"{tool} ({label})"] = f"➖ {e}"
            except Exception as e:  # one broken tool should not sink the whole scan
                status[f"{tool} ({label})"] = f"❌ failed: {str(e)[:150]}"
                log(f"{tool} failed: {e}")

        ai_sections, ai_note = ([], "skipped (--no-ai)") if args.no_ai else \
            ai_review(root, out, args.model, args.ai_batch_bytes, args.max_ai_batches)
        status["pr-agent + Gemini (AI review)"] = ai_note

        report = build_report(name, findings, status, ai_sections, ai_note, args.limit)
        (out / "REPORT.md").write_text(report)
        (out / "findings.json").write_text(json.dumps(findings, indent=2))
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    log(f"done: {len(findings)} static findings -> {out / 'REPORT.md'}")

    if args.fail_on != "never":
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f["severity"]) <= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
