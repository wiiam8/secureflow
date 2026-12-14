"""Read-side helpers for the dashboard (counts, trends, SLA)."""
from collections import Counter
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.constants import SEVERITIES
from app.models import Finding, PipelineRun, Project, RunFinding, utcnow
from app.services.findings import is_excepted
from app.services.policies import get_active_policy
from app.services.policy_engine import PolicyRules

ACTIVE_STATUSES = ("Open", "In Review", "Accepted")


def active_findings(db: Session, project_id: int, branch: str | None = None) -> list[Finding]:
    q = select(Finding).where(Finding.project_id == project_id, Finding.present.is_(True))
    if branch:
        q = q.where(Finding.branch == branch)
    return list(db.scalars(q))


def sla_status(finding: Finding, policy: PolicyRules, today=None) -> dict | None:
    """Remediation deadline = first_seen + SLA days of its severity. Excepted findings are paused."""
    today = today or utcnow().date()
    days = policy.sla_days.get(finding.severity)  # type: ignore[call-overload]
    if days is None or finding.status in ("Resolved",) or is_excepted(finding, policy, today):
        return None
    due = finding.first_seen.date() + timedelta(days=days)
    return {"due": due, "overdue": due < today, "days_left": (due - today).days}


def project_overview(db: Session, project: Project) -> dict:
    policy = PolicyRules.model_validate(get_active_policy(db, project).rules)
    today = utcnow().date()
    findings = active_findings(db, project.id)
    open_f = [f for f in findings if f.status in ("Open", "In Review")]
    by_sev = Counter(f.severity for f in open_f)
    by_cat = Counter(f.category for f in open_f)
    overdue = [f for f in findings if (s := sla_status(f, policy, today)) and s["overdue"]]

    runs = list(
        db.scalars(
            select(PipelineRun).where(PipelineRun.project_id == project.id).order_by(PipelineRun.id.desc()).limit(20)
        ).unique()
    )
    runs.reverse()
    trend = [
        {
            "label": f"#{r.id}",
            "decision": r.decision.result if r.decision else "ERROR",
            "total": (r.decision.summary or {}).get("total", 0) if r.decision else 0,
            "max_risk": (r.decision.summary or {}).get("max_risk", 0) if r.decision else 0,
        }
        for r in runs
    ]
    decisions = Counter(t["decision"] for t in trend)

    # ---- deeper analytics for the overview page -----------------------------------------------
    from app.constants import CATEGORIES

    matrix = {c: {s: 0 for s in SEVERITIES} for c in CATEGORIES}
    by_where: dict[str, list[Finding]] = {}
    for f in open_f:
        matrix[f.category][f.severity] += 1
        by_where.setdefault(f.file_path or (f.component or "-").split("==")[0], []).append(f)
    hotspots = sorted(
        ({"where": k, "count": len(v), "severity": min((x.severity for x in v), key=SEVERITIES.index)} for k, v in by_where.items()),
        key=lambda h: (SEVERITIES.index(h["severity"]), -h["count"]),
    )[:8]
    last = runs[-1] if runs else None
    top_risks = []
    if last is not None:
        for rf in db.scalars(select(RunFinding).where(RunFinding.run_id == last.id).order_by(RunFinding.risk_score.desc()).limit(6)):
            top_risks.append({"id": rf.finding_id, "title": rf.finding.title, "severity": rf.severity, "risk": rf.risk_score,
                              "location": rf.finding.location})
    stacked = []
    flow = []
    for r in runs:
        sm = (r.decision.summary or {}) if r.decision else {}
        bs = sm.get("by_severity", {})
        stacked.append({"label": f"#{r.id}", **{s: bs.get(s, 0) for s in SEVERITIES}})
        flow.append({"label": f"#{r.id}", "new": sm.get("new", 0), "resolved": sm.get("resolved", 0)})
    scanner_cov = []
    if last is not None:
        scanner_cov = [{"scanner": rp.scanner, "status": rp.status, "findings": rp.findings_count, "meta": rp.meta or {}}
                       for rp in last.reports]
    return {
        "matrix": matrix,
        "hotspots": hotspots,
        "top_risks": top_risks,
        "stacked": stacked,
        "flow": flow,
        "scanner_cov": scanner_cov,
        "policy": policy,
        "open_total": len(open_f),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "by_category": dict(by_cat),
        "overdue": len(overdue),
        "excepted": sum(1 for f in findings if is_excepted(f, policy, today)),
        "trend": trend,
        "decisions": dict(decisions),
        "last_run": runs[-1] if runs else None,
    }
