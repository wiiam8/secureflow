"""Incident anticipation: from the scan history, estimate where this project is heading and what could go wrong next.

Everything here is explainable arithmetic over the platform's own data (no black box):
  * exposure series  = sum of risk scores of non-excepted findings per run, with a least-squares trend projected 14/30 days;
  * SLA forecast     = which findings will breach their remediation deadline in the next 7/14/30 days;
  * incident index   = 0-100 score built from named factors, each with its points and the reason;
  * scenarios        = likely incident types per finding category, with MITRE ATT&CK technique ids;
  * early warnings   = plain-language alerts (debt growing, regression, stale scans, repeated blocks...).
It estimates exposure, not probability of compromise: the label says "index" on purpose.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, PipelineRun, Project, RunFinding, utcnow
from app.services.findings import is_excepted
from app.services.policies import get_active_policy
from app.services.policy_engine import PolicyRules
from app.services.stats import active_findings, sla_status

ATTACK = {
    "secret": {"scenario": "Credential compromise", "technique": "T1552.001", "name": "Unsecured Credentials: Credentials In Files",
               "impact": "Attacker reuses the leaked key to reach cloud, database or third-party services as a legitimate identity."},
    "dependency": {"scenario": "Exploitation of a known vulnerable component", "technique": "T1195.001", "name": "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
                   "impact": "A public exploit for a library you ship gives remote code execution or data access; mass scanning finds it within days."},
    "code": {"scenario": "Application-level exploitation (injection, unsafe deserialisation)", "technique": "T1190", "name": "Exploit Public-Facing Application",
             "impact": "Insecure code paths are used to execute commands, read data or take over sessions."},
    "container": {"scenario": "Container breakout or privilege escalation", "technique": "T1611", "name": "Escape to Host",
                  "impact": "A vulnerable or over-privileged image lets an intruder leave the container and reach the host."},
    "config": {"scenario": "Abuse of pipeline or infrastructure misconfiguration", "technique": "T1195.002", "name": "Supply Chain Compromise: Compromise Software Supply Chain",
               "impact": "A mis-set workflow or Dockerfile lets a hostile change reach production or steal CI secrets."},
}


def _level(index: int) -> str:
    return "Critical" if index >= 75 else "High" if index >= 50 else "Moderate" if index >= 25 else "Low"


def _regression(xs: list[float], ys: list[float]) -> tuple[float, float] | None:
    n = len(xs)
    if n < 3 or max(xs) - min(xs) < 1e-6:
        return None
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return None
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    return slope, my - slope * mx


def _series(db: Session, project: Project, branch: str | None) -> list[dict]:
    q = select(PipelineRun).where(PipelineRun.project_id == project.id)
    if branch:
        q = q.where(PipelineRun.branch == branch)
    runs = list(db.scalars(q.order_by(PipelineRun.id.desc()).limit(30)).unique())
    runs.reverse()
    ids = [r.id for r in runs]
    risk: dict[int, float] = defaultdict(float)
    crit_high: dict[int, int] = defaultdict(int)
    if ids:
        for rid, score, sev, exc in db.execute(select(RunFinding.run_id, RunFinding.risk_score, RunFinding.severity, RunFinding.excepted).where(RunFinding.run_id.in_(ids))):
            if not exc:
                risk[rid] += float(score)
                if sev in ("Critical", "High"):
                    crit_high[rid] += 1
    out = []
    for r in runs:
        sm = (r.decision.summary or {}) if r.decision else {}
        out.append({"run_id": r.id, "at": r.received_at, "label": f"#{r.id}", "decision": r.decision.result if r.decision else "ERROR",
                    "exposure": round(risk[r.id], 1), "crit_high": crit_high[r.id], "total": sm.get("total", 0),
                    "new": sm.get("new", 0) + sm.get("reappeared", 0), "resolved": sm.get("resolved", 0)})
    return out


def project_forecast(db: Session, project: Project, branch: str | None = None, today=None) -> dict:
    now = utcnow()
    today = today or now.date()
    policy = PolicyRules.model_validate(get_active_policy(db, project).rules)
    branch = branch or project.default_branch
    series = _series(db, project, branch)
    if not series:
        series = _series(db, project, None)
        branch = None
    findings = [f for f in active_findings(db, project.id, branch) if f.status != "Resolved"]
    open_f = [f for f in findings if f.status in ("Open", "In Review") and not is_excepted(f, policy, today)]

    # ---- exposure trend --------------------------------------------------------------------
    projection: dict = {"insufficient": True, "points": [], "slope_per_day": 0.0}
    if series:
        t0 = series[0]["at"]
        xs = [(s["at"] - t0).total_seconds() / 86400 for s in series]
        reg = _regression(xs, [s["exposure"] for s in series])
        last_x = xs[-1]
        cur = series[-1]["exposure"]
        if reg:
            slope, icpt = reg
            pts = [{"days": d, "exposure": round(max(0.0, slope * (last_x + d) + icpt), 1)} for d in (7, 14, 30)]
            projection = {"insufficient": False, "points": pts, "slope_per_day": round(slope, 2)}
        else:
            projection = {"insufficient": True, "points": [{"days": d, "exposure": cur} for d in (7, 14, 30)], "slope_per_day": 0.0}
    current = series[-1]["exposure"] if series else 0.0
    p14 = next((p["exposure"] for p in projection["points"] if p["days"] == 14), current)
    growth14 = round(100 * (p14 - current) / current) if current else 0

    # ---- SLA forecast ---------------------------------------------------------------------
    sla = {"overdue": [], "d7": [], "d14": [], "d30": []}
    for f in findings:
        st = sla_status(f, policy, today)
        if not st:
            continue
        row = {"id": f.id, "title": f.title, "severity": f.severity, "due": st["due"], "days_left": st["days_left"], "location": f.location}
        bucket = "overdue" if st["overdue"] else "d7" if st["days_left"] <= 7 else "d14" if st["days_left"] <= 14 else "d30" if st["days_left"] <= 30 else None
        if bucket:
            sla[bucket].append(row)
    for b in sla.values():
        b.sort(key=lambda r: r["days_left"])

    # ---- incident index with named factors ------------------------------------------------
    by_cat_sev = defaultdict(int)
    for f in open_f:
        by_cat_sev[(f.category, f.severity)] += 1
    secrets = sum(v for (c, _), v in by_cat_sev.items() if c == "secret")
    crit = sum(v for (_, s), v in by_cat_sev.items() if s == "Critical")
    high_exposed = sum(v for (c, s), v in by_cat_sev.items() if s == "High" and c in ("dependency", "container"))
    fixable = [f for f in open_f if f.category in ("dependency", "container") and f.fixed_version]
    vuln_total = [f for f in open_f if f.category in ("dependency", "container")]
    last_run = None
    if series:
        last_run = db.get(PipelineRun, series[-1]["run_id"])
    regress = sum(1 for s in series[-1:] if False)
    reappeared = 0
    failed_scanners = 0
    if last_run is not None:
        reappeared = ((last_run.decision.summary or {}).get("reappeared", 0)) if last_run.decision else 0
        failed_scanners = sum(1 for r in last_run.reports if r.status != "ok")
    factors = []

    def add(key, label, pts, why):
        if pts > 0:
            factors.append({"key": key, "label": label, "points": int(round(pts)), "why": why})

    add("secrets", "Exposed credentials", 0 if not secrets else 25 + min(10, 5 * (secrets - 1)), f"{secrets} secret(s) detected in the repository: assume compromise.")
    add("critical", "Critical findings", 0 if not crit else 20 + min(10, 3 * (crit - 1)), f"{crit} open critical finding(s).")
    add("exposed", "High-severity vulnerable components", min(12, 3 * high_exposed), f"{high_exposed} high-severity issue(s) in dependencies or images (publicly known).")
    add("fixable", "Fixes available but not applied", 8 * len(fixable) / len(vuln_total) if vuln_total else 0, f"{len(fixable)} of {len(vuln_total)} vulnerabilities already have a fixed version.")
    add("sla", "Remediation deadlines missed", min(15, 3 * len(sla["overdue"])), f"{len(sla['overdue'])} finding(s) past their SLA.")
    add("regress", "Regressions (reappeared findings)", min(8, 4 * reappeared), f"{reappeared} finding(s) came back after being resolved.")
    if not projection["insufficient"] and growth14 > 5:
        add("trend", "Exposure trending up", min(8, growth14 / 5), f"Projected +{growth14}% exposure in 14 days.")
    if series and series[-1]["decision"] in ("BLOCK", "ERROR"):
        add("gate", "Latest run blocked", 5, f"Latest decision is {series[-1]['decision']}.")
    add("coverage", "Scanner coverage gaps", min(8, 4 * failed_scanners), f"{failed_scanners} scanner(s) failed in the latest run: blind spots.")
    credit = 0
    if not projection["insufficient"] and growth14 < -5:
        credit = 4
        factors.append({"key": "improving", "label": "Exposure trending down", "points": -4, "why": f"Projected {growth14}% exposure in 14 days."})
    index = max(0, min(100, sum(f["points"] for f in factors)))
    matrix = index / 100 * project.criticality
    rating = "Act now" if matrix >= 2.4 else "Plan this sprint" if matrix >= 1.4 else "Monitor"

    # ---- scenarios -------------------------------------------------------------------------
    scenarios = []
    for cat, info in ATTACK.items():
        group = [f for f in open_f if f.category == cat]
        if not group:
            continue
        risk = sum({"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}[f.severity] for f in group)
        scenarios.append({"category": cat, **info, "count": len(group), "likelihood": min(95, round(100 * risk / (risk + 12))),
                          "evidence": [f.title for f in sorted(group, key=lambda f: ["Critical", "High", "Medium", "Low", "Info"].index(f.severity))[:3]]})
    scenarios.sort(key=lambda s: -s["likelihood"])

    # ---- early warnings --------------------------------------------------------------------
    warn = []
    if secrets:
        warn.append({"level": "critical", "text": f"{secrets} exposed credential(s): rotate now, history rewriting alone does not undo a leak."})
    for r in sla["overdue"][:3]:
        warn.append({"level": "critical" if r["severity"] in ("Critical", "High") else "warning", "text": f"'{r['title']}' is {-r['days_left']} day(s) past its {r['severity']} deadline."})
    for r in [x for x in sla["d7"] if x["severity"] in ("Critical", "High")][:3]:
        warn.append({"level": "warning", "text": f"'{r['title']}' ({r['severity']}) will breach its SLA in {r['days_left']} day(s)."})
    recent = series[-3:]
    if len(recent) == 3 and sum(s["new"] - s["resolved"] for s in recent) > 0:
        warn.append({"level": "warning", "text": f"Security debt is growing: {sum(s['new'] for s in recent)} introduced vs {sum(s['resolved'] for s in recent)} resolved over the last 3 runs."})
    if reappeared:
        warn.append({"level": "warning", "text": f"{reappeared} finding(s) reappeared: a fix was reverted or never reached all branches."})
    if sum(1 for s in series[-5:] if s["decision"] in ("BLOCK", "ERROR")) >= 3:
        warn.append({"level": "warning", "text": "The gate blocked 3 of the last 5 runs: remediation capacity is below the rate of new findings."})
    if not projection["insufficient"] and growth14 > 20:
        warn.append({"level": "warning", "text": f"At the current trend, exposure grows {growth14}% in 14 days."})
    if series:
        age = (now - series[-1]["at"]).days
        if age >= 7:
            warn.append({"level": "warning", "text": f"No scan received for {age} days: new vulnerabilities are going undetected."})
    else:
        warn.append({"level": "info", "text": "No scan history yet: the forecast starts after the second run."})

    return {
        "branch": branch, "series": series, "projection": projection, "current_exposure": current, "growth14": growth14,
        "sla": sla, "index": index, "level": _level(index), "factors": sorted(factors, key=lambda f: -f["points"]), "improving_credit": credit,
        "rating": rating, "criticality": project.criticality, "scenarios": scenarios, "warnings": warn,
        "runs": len(series), "open": len(open_f),
    }
