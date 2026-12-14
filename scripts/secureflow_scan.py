#!/usr/bin/env python3
"""SecureFlow scanner: runs every available scanner on the WHOLE project, then uploads and enforces the decision.

    python scripts/secureflow_scan.py                 # scan everything found, upload, exit 0/1/2
    python scripts/secureflow_scan.py --no-upload     # scan only, keep reports in .secureflow/
    python scripts/secureflow_scan.py --tools bandit,gitleaks,secureflow-iac --image myapp:ci

What it runs (each only if installed; the native IaC analyzer is always available):
    bandit          Python code          (whole tree, minus virtualenvs / --exclude)
    semgrep         Python/Flask rules bundled in scripts/ (offline); add registry packs with --semgrep-config p/python
    pip-audit       every requirements*.txt found
    gitleaks        secrets, working tree + git history
    trivy           container image      (only with --image)
    secureflow-iac  Dockerfile / docker-compose / GitHub Actions workflow checks (native, stdlib)

It runs IN CI, never on the SecureFlow backend. A tool that is installed but crashes or writes no valid
report is an integration error (exit 2, FAIL-CLOSED), exactly like a missing report.
A tool that is simply not installed is skipped with a notice; if your policy REQUIRES it, the server answers ERROR.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import secureflow_ci  # noqa: E402
import secureflow_iac  # noqa: E402

EXCLUDES = ["node_modules", ".venv", "venv", "env", ".git", ".secureflow", "__pycache__", ".tox", "site-packages", "dist", "build"]
ALL_TOOLS = ["bandit", "semgrep", "pip-audit", "gitleaks", "trivy", "secureflow-iac"]


def log(msg):
    print(f"[secureflow-scan] {msg}", file=sys.stderr, flush=True)


def version_of(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0].replace("bandit", "").replace("semgrep", "").strip(" ,")[:50] if text else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def count_files(root, exts, excludes):
    n = 0
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in excludes]
        n += sum(1 for f in files if f.endswith(exts))
    return n


def requirement_files(root, excludes):
    found = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in excludes]
        for f in files:
            if f.startswith("requirements") and f.endswith(".txt"):
                found.append(os.path.join(base, f))
    return sorted(found)


def all_pinned(files):
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.split("#")[0].strip()
                if s and not s.startswith(("-", "http")) and "==" not in s:
                    return False
    return True


def run_tool(name, cmd, out_path, timeout, cwd=None):
    """Return (ok, duration, note). Non-zero exit codes are normal for scanners that found issues."""
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    except subprocess.TimeoutExpired:
        return False, time.time() - t0, f"{name} timed out after {timeout}s"
    except OSError as exc:
        return False, time.time() - t0, f"{name} could not start ({exc.__class__.__name__})"
    dur = time.time() - t0
    if not os.path.isfile(out_path) or os.path.getsize(out_path) == 0:
        tail = " ".join((proc.stderr or proc.stdout or "").strip().splitlines()[-2:])[:300]
        return False, dur, f"{name} wrote no report (exit {proc.returncode}): {tail}"
    return True, dur, ""


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Run all scanners on the project and enforce the SecureFlow decision.")
    p.add_argument("--root", default=".")
    p.add_argument("--out", default=".secureflow", help="where reports are written")
    p.add_argument("--tools", default="auto", help=f"comma list or 'auto' (installed tools). Known: {', '.join(ALL_TOOLS)}")
    p.add_argument("--exclude", action="append", default=[], help="extra directory name to skip (repeatable)")
    p.add_argument("--image", help="container image to scan with Trivy (e.g. myapp:ci)")
    p.add_argument("--semgrep-config", action="append", default=None, help="semgrep ruleset or rules file, repeatable (default: bundled offline rules; e.g. p/python needs network)")
    p.add_argument("--timeout", type=int, default=900, help="per-tool timeout, seconds")
    p.add_argument("--no-upload", action="store_true", help="scan only; do not contact SecureFlow")
    p.add_argument("--web-scan", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--url", default=os.environ.get("SECUREFLOW_URL", ""))
    p.add_argument("--commit"), p.add_argument("--branch"), p.add_argument("--run-id"), p.add_argument("--run-attempt")
    args = p.parse_args(argv)

    root = os.path.abspath(args.root)
    out = os.path.abspath(args.out)
    excludes = set(EXCLUDES) | set(args.exclude)
    os.makedirs(out, exist_ok=True)
    explicit = args.tools != "auto"
    wanted = [t.strip() for t in args.tools.split(",") if t.strip()] if explicit else list(ALL_TOOLS)
    bad = [t for t in wanted if t not in ALL_TOOLS]
    if bad:
        log(f"ERROR: unknown tool(s): {', '.join(bad)}")
        return secureflow_ci.EXIT_ERROR

    reports, versions, metas, failures = [], {}, {}, []
    try:
        import secureflow_inventory
        inventory = secureflow_inventory.scan(root, excludes)
    except Exception as exc:  # noqa: BLE001 - inventory is advisory, never fatal
        log(f"inventory: skipped ({exc.__class__.__name__})")
        inventory = None
    has_python = inventory is None or inventory["total_files"] == 0 or "python" in {k.lower() for k in inventory["languages"]}
    if inventory:
        log("detected: " + (", ".join(f"{k} ({v['files']})" for k, v in sorted(inventory["languages"].items(), key=lambda kv: -kv[1]["files"])) or "no source files"))
    ex_csv = ",".join(sorted(excludes))

    def installed(binary, tool):
        if shutil.which(binary):
            return True
        log(f"{tool}: not installed, skipped" + (" (you asked for it explicitly: treating as an error)" if explicit else ""))
        if explicit:
            failures.append(f"{tool}: requested but not installed")
        return False

    if not has_python:
        # Not applicable, not a failure: the server swaps them for semgrep when no Python is present.
        dropped = [t for t in ("bandit", "pip-audit") if t in wanted]
        for t in dropped:
            log(f"{t}: not applicable (no Python code detected), skipped")
        wanted = [t for t in wanted if t not in ("bandit", "pip-audit")]
        # Semgrep replaces the Python-only scanners, but only when they were asked for: `--tools secureflow-iac` stays IaC-only.
        if dropped and "semgrep" not in wanted:
            wanted.append("semgrep")
    for tool in wanted:
        path = os.path.join(out, f"{tool}.json")
        if os.path.exists(path):
            os.remove(path)  # never reuse a stale report
        if tool == "bandit" and installed("bandit", tool):
            ok, dur, note = run_tool(tool, ["bandit", "-r", ".", "-f", "json", "-o", path, "-q", "-x", ",".join("./" + e for e in sorted(excludes))], path, args.timeout, cwd=root)
            versions[tool] = version_of(["bandit", "--version"])
            metas[tool] = {"files_scanned": count_files(root, (".py",), excludes), "target": os.path.basename(root), "command": "bandit -r . -f json"}
        elif tool == "semgrep" and installed("semgrep", tool):
            cfgs = args.semgrep_config or [os.path.join(HERE, "secureflow-semgrep-rules.yml"), os.path.join(HERE, "secureflow-semgrep-rules-multi.yml")]
            cmd = ["semgrep", "scan", "--json", "--output", path, "--metrics=off", "--quiet", "--disable-version-check"]
            for c in cfgs:
                cmd += ["--config", c]
            for e in sorted(excludes):
                cmd += ["--exclude", e]
            ok, dur, note = run_tool(tool, cmd + ["."], path, args.timeout, cwd=root)
            versions[tool] = version_of(["semgrep", "--version"])
            metas[tool] = {"target": os.path.basename(root), "command": "semgrep --config " + " --config ".join(os.path.basename(c) for c in cfgs)}
        elif tool == "pip-audit" and installed("pip-audit", tool):
            reqs = requirement_files(root, excludes)
            if not reqs:
                log("pip-audit: no requirements*.txt found, skipped")
                if explicit:
                    failures.append("pip-audit: requested but no requirements file found")
                continue
            if args.web_scan and not all_pinned(reqs):
                # pip-audit would resolve (= install, i.e. run build scripts of) untrusted packages: refuse on the server.
                log("pip-audit: requirements are not fully pinned; not resolved on the server (pin with == to audit them)")
                failures.append("pip-audit: requirements are not fully pinned (pin with == to audit them)")
                continue
            cmd = ["pip-audit", "-f", "json", "-o", path]
            if all_pinned(reqs):
                cmd += ["--no-deps", "--disable-pip"]
            for r in reqs:
                cmd += ["-r", os.path.relpath(r, root)]
            ok, dur, note = run_tool(tool, cmd, path, args.timeout, cwd=root)
            versions[tool] = version_of(["pip-audit", "--version"]).replace("pip-audit", "").strip()
            metas[tool] = {"files_scanned": len(reqs), "target": ", ".join(os.path.relpath(r, root) for r in reqs)[:200], "command": "pip-audit -r requirements*.txt"}
        elif tool == "gitleaks" and installed("gitleaks", tool):
            cmd = ["gitleaks", "detect", "--source", ".", "--report-format", "json", "--report-path", path, "--exit-code", "0", "--no-banner"]
            # Web workers write the raw report only inside a tmpfs workspace, then HMAC/redact
            # it before ingestion. CI/local scans keep Gitleaks' built-in redaction enabled.
            if not args.web_scan:
                cmd.append("--redact")
            if not os.path.isdir(os.path.join(root, ".git")):
                cmd.append("--no-git")
            ok, dur, note = run_tool(tool, cmd, path, args.timeout, cwd=root)
            versions[tool] = version_of(["gitleaks", "version"])
            metas[tool] = {"target": os.path.basename(root), "command": "gitleaks detect --redact"}
        elif tool == "trivy":
            if not installed("trivy", tool):
                continue
            if args.image:
                cmd = ["trivy", "image", "--format", "json", "--output", path, "--scanners", "vuln", "--quiet", args.image]
                target, command = args.image[:200], "trivy image --scanners vuln"
            else:
                # A web repository scan must not build or execute an untrusted Dockerfile.
                # Trivy filesystem mode inspects checked-out manifests and configuration only.
                cmd = ["trivy", "fs", "--format", "json", "--output", path, "--scanners", "vuln", "--quiet", root]
                target, command = os.path.basename(root), "trivy fs --scanners vuln"
            ok, dur, note = run_tool(tool, cmd, path, args.timeout)
            versions[tool] = version_of(["trivy", "--version"]).replace("Version:", "").strip()
            metas[tool] = {"target": target, "command": command}
        elif tool == "secureflow-iac":
            t0 = time.time()
            try:
                rep = secureflow_iac.run(root, excludes)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(rep, fh)
                ok, note = True, ""
                metas[tool] = {"files_scanned": len(rep["files"]), "target": os.path.basename(root), "command": "secureflow_iac.py"}
            except (SystemExit, OSError, ValueError) as exc:
                ok, note = False, f"secureflow-iac failed: {exc}"
            dur = time.time() - t0
            versions[tool] = secureflow_iac.VERSION
        else:
            continue
        if ok:
            metas.setdefault(tool, {})["duration_s"] = round(dur, 2)
            reports.append(f"{tool}={path}")
            log(f"{tool}: done in {dur:.1f}s")
        else:
            log(f"{tool}: FAILED" if args.web_scan else f"{tool}: FAILED - {note}")
            failures.append(f"{tool}: scanner failed to produce a valid report" if args.web_scan else note)

    meta_path = os.path.join(out, "meta.json")
    if inventory:
        metas["_inventory"] = inventory
    for scanner, version in versions.items():
        if version:
            metas.setdefault(scanner, {})["version"] = version
    # Keep partial results usable by web workers: failed tools become explicit fail-closed
    # client errors instead of discarding successful scanner reports. CI readers ignore this key.
    metas["_client_errors"] = [
        {
            "scanner": failure.split(":", 1)[0].strip().split()[0][:40],
            "error": (f"{failure.split(':', 1)[0].strip().split()[0]} scanner failed" if args.web_scan else failure[:500]),
        }
        for failure in failures
    ]
    with open(meta_path, "w", encoding="utf-8") as fh:
        json.dump(metas, fh, indent=2)

    if args.no_upload:
        log(f"reports in {out}: {', '.join(r.split('=')[0] for r in reports) or 'none'}")
        return secureflow_ci.EXIT_ERROR if failures or not reports else secureflow_ci.EXIT_PASS

    ci_args = []
    for r in reports:
        ci_args += ["--report", r]
    for t, v in versions.items():
        if v and any(r.startswith(t + "=") for r in reports):
            ci_args += ["--version", f"{t}={v}"]
    ci_args += ["--meta-file", meta_path]
    for flag in ("url", "commit", "branch", "run_id", "run_attempt"):
        val = getattr(args, flag)
        if val:
            ci_args += [f"--{flag.replace('_', '-')}", str(val)]
    if failures:
        # A tool that should have produced a report did not: tell the server (-> ERROR) instead of staying silent.
        for f in failures:
            name = f.split(":")[0].split()[0]
            ci_args += ["--report", f"{name}={os.path.join(out, 'MISSING-' + name + '.json')}"]
    return secureflow_ci.main(ci_args)


if __name__ == "__main__":
    sys.exit(main())
