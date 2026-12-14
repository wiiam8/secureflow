"""Detailed run report: one structure feeding the HTML report, the SARIF export and the CSV export.

Everything here is read-only and derived from what the run stored. No scanner is executed, and no
secret value exists in the database to leak (see docs/ARCHITECTURE.md).
"""
import csv
import hashlib
import io
from collections import Counter, defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__
from app.constants import CATEGORIES, SEVERITIES
from app.models import Finding, PipelineRun, Policy, RunFinding
from app.services.controls import CONTROLS, DISCLAIMER, GATE_CONTROLS, controls_for_category

CATEGORY_LABELS = {
    "code": "Source code",
    "dependency": "Dependencies",
    "secret": "Secrets",
    "container": "Container image",
    "config": "Infrastructure & pipeline configuration",
}

# Concise, rule-specific advice for the most common Bandit / Semgrep findings (matched on the rule id suffix).
CODE_FIX = {
    "B602": "Pass an argument list to subprocess and drop shell=True; never concatenate user input into a command.",
    "B605": "Avoid os.system/os.popen with dynamic input; use subprocess with an argument list.",
    "B607": "Use the absolute path of the executable instead of a partial path.",
    "B324": "Use SHA-256 or stronger (hashlib.sha256); use Argon2/bcrypt for passwords.",
    "B303": "Replace MD5/SHA1 with SHA-256 or stronger.",
    "B506": "Use yaml.safe_load instead of yaml.load.",
    "B608": "Use parameterised queries (placeholders) instead of building SQL strings.",
    "B105": "Move the credential out of the code (environment variable or secret manager) and rotate it.",
    "B106": "Move the credential out of the code (environment variable or secret manager) and rotate it.",
    "B107": "Remove the default password; require it from configuration.",
    "B201": "Never run Flask with debug=True outside local development.",
    "B104": "Bind to a specific interface, or put the app behind a reverse proxy/firewall.",
    "B101": "Do not rely on assert for runtime checks; raise explicit exceptions.",
    "B301": "Do not unpickle untrusted data; use JSON or another safe format.",
    "B113": "Set a timeout on every outgoing request.",
    "B310": "Validate the URL scheme before opening it.",
    "subprocess-shell-true": "Pass an argument list to subprocess and drop shell=True.",
    "os-system": "Use subprocess with an argument list instead of a shell string.",
    "eval-exec": "Remove eval/exec; parse data with a safe parser (json, ast.literal_eval).",
    "pickle-load": "Do not unpickle untrusted data; use JSON.",
    "yaml-unsafe-load": "Use yaml.safe_load.",
    "requests-verify-false": "Remove verify=False and fix certificate trust instead.",
    "weak-hash": "Use SHA-256 or stronger; use Argon2/bcrypt for passwords.",
    "debug-true": "Disable debug mode outside local development.",
    "sql-string-building": "Use parameterised queries (placeholders).",
    "render-template-string": "Render a static template and pass data as variables.",
    "bind-all-interfaces": "Bind to a specific interface or keep the service behind a reverse proxy.",
    "tempfile-mktemp": "Use tempfile.NamedTemporaryFile or mkstemp.",
    "jwt-no-verify": "Always verify the JWT signature and expected algorithms.",
}


def remediation_for(f: Finding) -> str:
    if f.remediation:
        return f.remediation
    if f.category == "dependency":
        pkg = (f.component or "").split("==")[0] or "the package"
        if f.fixed_version:
            return f"Upgrade {pkg} from {f.installed_version or 'the installed version'} to {f.fixed_version} (then re-run the pipeline)."
        return f"No fixed version is published yet for {pkg}: check for an alternative, add a mitigation, or record a time-boxed risk exception."
    if f.category == "secret":
        return ("Treat the credential as compromised: revoke and rotate it, remove it from the code AND from git history, "
                "and load it at runtime from an environment variable or secret manager.")
    if f.category == "container":
        return (f"Rebuild on an updated base image" + (f" or upgrade {f.component} to {f.fixed_version}." if f.fixed_version and f.component else "."))
    rule = f.rule_id or ""
    for key, text in CODE_FIX.items():
        if rule == key or rule.endswith("." + key):
            return text
    return "Review the flagged code and apply the scanner's guidance (see the reference)."


def _item(rf: RunFinding) -> dict:
    f = rf.finding
    return {
        "id": f.id,
        "title": f.title,
        "description": f.description,
        "scanner": f.scanner,
        "category": f.category,
        "rule": f.rule_id,
        "severity": rf.severity,
        "confidence": f.confidence,
        "risk": rf.risk_score,
        "factors": rf.factors,
        "location": f.location,
        "file": f.file_path,
        "line": f.line,
        "component": f.component,
        "installed": f.installed_version,
        "fixed": f.fixed_version,
        "reference": f.reference,
        "cwe": f.cwe,
        "lifecycle": rf.lifecycle,
        "status": f.status,
        "excepted": rf.excepted,
        "rules_triggered": rf.triggered_rules,
        "remediation": remediation_for(f),
        "controls": [c["id"] for c in controls_for_category(f.category)],
        "first_seen": f.first_seen,
        "seen_count": f.seen_count,
        "fingerprint": f.fingerprint,
    }


def build_report(db: Session, run: PipelineRun) -> dict:
    dec = run.decision
    policy = db.get(Policy, dec.policy_id) if dec and dec.policy_id else None
    rfs = list(db.scalars(select(RunFinding).where(RunFinding.run_id == run.id).order_by(RunFinding.risk_score.desc())))
    items = [_item(rf) for rf in rfs]

    matrix = {c: {s: 0 for s in SEVERITIES} for c in CATEGORIES}
    for i in items:
        matrix[i["category"]][i["severity"]] += 1
    groups = []
    for c in CATEGORIES:
        rows = [i for i in items if i["category"] == c]
        if rows:
            groups.append({"category": c, "label": CATEGORY_LABELS[c], "rows": rows, "max_risk": max(r["risk"] for r in rows),
                           "controls": [{"id": x["id"], **CONTROLS[x["id"]]} for x in controls_for_category(c)]})
    groups.sort(key=lambda g: -g["max_risk"])

    by_file: dict[str, list] = defaultdict(list)
    for i in items:
        by_file[i["file"] or i["component"] or "-"].append(i)
    hotspots = sorted(
        ({"where": k, "count": len(v), "max_risk": max(x["risk"] for x in v), "severity": min((x["severity"] for x in v), key=SEVERITIES.index)}
         for k, v in by_file.items()),
        key=lambda h: (-h["max_risk"], -h["count"]),
    )[:10]

    required = (policy.rules.get("required_scanners") if policy else None) or []
    got = {r.scanner: r for r in run.reports}
    coverage = [{"scanner": s, "present": s in got and got[s].status == "ok"} for s in required]

    summary = (dec.summary if dec else {}) or {}
    sev_counts = Counter(i["severity"] for i in items)
    digest = hashlib.sha256(
        "|".join(sorted(i["fingerprint"] for i in items)).encode() + f"{run.commit_sha}{dec.result if dec else ''}".encode()
    ).hexdigest()
    return {
        "generator": f"SecureFlow {__version__}",
        "disclaimer": DISCLAIMER,
        "run": run,
        "project": run.project,
        "decision": dec,
        "policy_rules": policy.rules if policy else {},
        "policy_version": dec.policy_version if dec else None,
        "findings": items,
        "groups": groups,
        "matrix": matrix,
        "severity_counts": {s: sev_counts.get(s, 0) for s in SEVERITIES},
        "hotspots": hotspots,
        "coverage": coverage,
        "scanners": list(run.reports),
        "summary": summary,
        "gate_controls": [{"id": c, **CONTROLS[c]} for c in GATE_CONTROLS],
        "digest": digest,
        "top": items[:5],
    }


# ---- exports ---------------------------------------------------------------------------------------
_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}


def to_sarif(db: Session, run: PipelineRun) -> dict:
    """SARIF 2.1.0, importable by GitHub code scanning and most security tools."""
    rep = build_report(db, run)
    rules: dict[str, dict] = {}
    results = []
    for i in rep["findings"]:
        rid = f"{i['scanner']}/{i['rule'] or 'unknown'}"
        rules.setdefault(rid, {"id": rid, "name": i["rule"] or "unknown", "shortDescription": {"text": i["title"][:200]},
                               "properties": {"category": i["category"], "cwe": i["cwe"] or ""}})
        res = {
            "ruleId": rid,
            "level": _LEVEL.get(i["severity"], "warning"),
            "message": {"text": f"{i['title']}. {i['remediation']}"[:1000]},
            "partialFingerprints": {"secureflow/v1": i["fingerprint"]},
            "properties": {"severity": i["severity"], "risk": i["risk"], "scanner": i["scanner"], "lifecycle": i["lifecycle"]},
        }
        if i["file"]:
            loc = {"artifactLocation": {"uri": i["file"]}}
            if i["line"]:
                loc["region"] = {"startLine": i["line"]}
            res["locations"] = [{"physicalLocation": loc}]
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "SecureFlow", "version": __version__, "informationUri": "https://github.com/",
                                       "rules": list(rules.values())}}, "results": results}],
    }


def _csv_safe(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(db: Session, run: PipelineRun) -> str:
    rep = build_report(db, run)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "risk", "category", "scanner", "rule", "title", "location", "component", "fixed_version", "cwe",
                "lifecycle", "status", "rules_triggered", "remediation"])
    for i in rep["findings"]:
        w.writerow([_csv_safe(x) for x in (i["severity"], i["risk"], i["category"], i["scanner"], i["rule"], i["title"], i["location"],
                                          i["component"], i["fixed"], i["cwe"], i["lifecycle"], i["status"], ",".join(i["rules_triggered"]),
                                          i["remediation"])])
    return buf.getvalue()
