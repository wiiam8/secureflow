"""Business continuity (PCA/PRA) view of a software project, aligned with ISO 22301 and ISO/IEC 27001:2022 A.5.29-A.5.30.

What a security gate can honestly say about continuity: whether delivery is protected (gate integrity, detection coverage),
whether the stack is built to recover (health checks, pinned and supported images), whether recovery objectives and an owner
are defined and reviewed, and whether the team can keep up with remediation. It also generates runbooks sized on the
project's RTO/RPO, and checks that the release policy is as strict as the project's business criticality demands.
This is decision support, not a certification: it never claims conformity with ISO 22301.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import PipelineRun, Project, utcnow
from app.services.controls import CONTINUITY_CONTROLS, CONTROLS
from app.services.forecast import project_forecast
from app.services.policies import get_active_policy
from app.services.policy_engine import PolicyRules
from app.services.stats import active_findings

TIERS = {1: "Tier 1 · Supporting", 2: "Tier 2 · Important", 3: "Tier 3 · Business-critical", 4: "Tier 4 · Mission-critical"}
CATEGORY_OF = {"bandit": ["code"], "semgrep": ["code"], "pip-audit": ["dependency"], "gitleaks": ["secret"], "secureflow-iac": ["config"]}
RESILIENCE_RULES = {  # IaC rule -> (penalty, what it means for recovery)
    "DKR007": (25, "No HEALTHCHECK: an orchestrator cannot detect or restart a hung container."),
    "DKR002": (20, "Unpinned base image: a rebuild during an incident may pull a different, untested image."),
    "DKR106": (20, "Unpinned service image in compose: recovery can change behaviour."),
    "DKR011": (25, "End-of-life base image: no security patches, and a forced upgrade under pressure."),
    "DKR108": (20, "Database port published on all interfaces: widens the blast radius of an incident."),
    "DKR001": (10, "Container runs as root: a compromise has full control inside the container."),
}
WEIGHTS = {"gate": 25, "coverage": 20, "resilience": 20, "recovery": 20, "capacity": 15}
LABELS = {"gate": "Release-gate integrity", "coverage": "Detection coverage", "resilience": "Recovery-ready build",
          "recovery": "Recovery objectives & ownership", "capacity": "Remediation capacity"}


def _level(score: int) -> str:
    return "Resilient" if score >= 80 else "Managed" if score >= 60 else "Fragile" if score >= 40 else "At risk"


def _policy_alignment(project: Project, policy: PolicyRules) -> dict:
    blocks = policy.blocking_rules

    def blocks_high(categories: set[str] | None) -> bool:
        for r in blocks:
            if r.severity is not None and "High" not in r.severity and "Medium" not in r.severity:
                continue
            if r.severity is not None and "High" not in r.severity:
                continue
            if r.categories is None or (categories and categories <= set(r.categories)):
                return True
        return False

    tier = project.criticality
    if tier >= 4:
        need, cats = "High findings in any category should block the release.", None
    elif tier == 3:
        need, cats = "High findings in secrets, dependencies and containers should block the release.", {"secret", "dependency", "container"}
    else:
        return {"aligned": True, "message": f"{TIERS[tier]}: the standard policy (block Critical) is proportionate.", "suggestion": None}
    ok = blocks_high(cats)
    return {"aligned": ok, "message": (f"{TIERS[tier]}: policy is aligned. {need}" if ok else f"{TIERS[tier]}: policy is too permissive. {need}"),
            "suggestion": None if ok else {"description": f"High severity blocks ({TIERS[tier]})", "severity": ["High"], **({"categories": sorted(cats)} if cats else {})}}


def _playbook(scn: dict, project: Project) -> dict:
    rto, rpo = project.rto_hours, project.rpo_hours
    contain = max(0.5, round(rto * 0.1, 1))
    eradicate = max(1.0, round(rto * 0.4, 1))
    base = {
        "secret": ("Credential compromise", [
            ("Detect", "Confirm the exposed credential and its scope (which service, which permissions).", "Security officer"),
            ("Contain", "Revoke or rotate the credential at the provider; disable the affected account if rotation is not immediate.", "On-call engineer"),
            ("Eradicate", "Remove from code and git history; invalidate sessions and derived tokens; search for other copies (CI variables, images).", "Developer"),
            ("Recover", "Redeploy with the new secret from the secret manager; verify dependent services; restore data from backup if integrity is in doubt (RPO).", "Service owner"),
            ("Learn", "Add push protection and a pre-commit secret scan; run a short post-incident review.", "Security officer")]),
        "dependency": ("Known-vulnerability exploitation", [
            ("Detect", "Identify the affected component, versions and where it is deployed (SBOM / lock files).", "Security officer"),
            ("Contain", "Apply a virtual patch (WAF rule, feature flag, network restriction) while the fix is prepared.", "On-call engineer"),
            ("Eradicate", "Upgrade the package, rebuild and redeploy through the gate; verify the finding disappears.", "Developer"),
            ("Recover", "Check logs for exploitation indicators; restore from a clean backup if compromise is suspected.", "Service owner"),
            ("Learn", "Automate dependency updates and set a patch SLA per severity.", "Tech lead")]),
        "code": ("Application exploitation", [
            ("Detect", "Reproduce the weakness safely and determine whether it was exploited (logs, anomalies).", "Security officer"),
            ("Contain", "Disable the affected endpoint or feature; add input filtering at the edge.", "On-call engineer"),
            ("Eradicate", "Fix the root cause (parameterised queries, output encoding, safe parsing) and add a regression test.", "Developer"),
            ("Recover", "Redeploy, validate data integrity, restore the last good state within the RPO if data was altered.", "Service owner"),
            ("Learn", "Add the pattern to code review checklists and to the SAST rule set.", "Tech lead")]),
        "container": ("Container breakout / privilege escalation", [
            ("Detect", "Identify the image, its base and the privileges it runs with.", "Security officer"),
            ("Contain", "Isolate the node or workload; drop privileges and capabilities.", "On-call engineer"),
            ("Eradicate", "Rebuild on a patched, pinned base image running as a non-root user.", "Developer"),
            ("Recover", "Redeploy from a known-good image; verify health checks pass before returning traffic.", "Service owner"),
            ("Learn", "Enforce image pinning and a HEALTHCHECK in the Dockerfile standard.", "Tech lead")]),
        "config": ("Pipeline / infrastructure misconfiguration abuse", [
            ("Detect", "Identify the unsafe workflow or Dockerfile and what secrets or permissions it exposes.", "Security officer"),
            ("Contain", "Disable the workflow, rotate CI secrets, restrict token permissions.", "DevOps engineer"),
            ("Eradicate", "Pin actions to commit SHAs, set least-privilege permissions, remove untrusted-input execution.", "DevOps engineer"),
            ("Recover", "Rebuild and redeploy artifacts from a trusted commit; verify artifact integrity.", "Service owner"),
            ("Learn", "Keep SecureFlow's IaC check as a required scanner.", "Tech lead")]),
    }[scn["category"]]
    when = {"Detect": "immediately", "Contain": f"≤ {contain} h", "Eradicate": f"≤ {eradicate} h", "Recover": f"≤ {rto} h (RTO)", "Learn": "≤ 5 working days"}
    return {"title": base[0], "category": scn["category"], "technique": scn["technique"], "likelihood": scn["likelihood"],
            "phases": [{"phase": p, "action": a, "owner": o, "target": when[p]} for p, a, o in base[1]],
            "objectives": {"rto": rto, "rpo": rpo}}


GATE_OUTAGE = {
    "title": "SecureFlow gate unavailable (ERROR / API down)", "category": "gate", "technique": "", "likelihood": 0,
    "phases": [
        {"phase": "Detect", "action": "Pipeline fails with exit code 2 (integration error). Check the API health endpoint and the scanner logs.", "owner": "DevOps engineer", "target": "immediately"},
        {"phase": "Contain", "action": "Do not bypass the gate by default: fail-closed protects production. Freeze non-urgent releases.", "owner": "Tech lead", "target": "≤ 1 h"},
        {"phase": "Eradicate", "action": "Restore the API or the missing report and re-run the pipeline. For an urgent fix only: security officer approves a documented manual release with compensating scans run locally.", "owner": "Security officer", "target": "≤ 4 h"},
        {"phase": "Recover", "action": "Re-scan the released commit through the gate within 24 h and close the exception record.", "owner": "DevOps engineer", "target": "≤ 24 h"},
        {"phase": "Learn", "action": "Review availability of the gate; run a periodic restore test of its database backup.", "owner": "Tech lead", "target": "≤ 5 working days"}],
    "objectives": {},
}


def continuity(db: Session, project: Project, forecast: dict | None = None, today=None) -> dict:
    today = today or utcnow().date()
    forecast = forecast or project_forecast(db, project, today=today)
    policy = PolicyRules.model_validate(get_active_policy(db, project).rules)
    series = forecast["series"]
    last: PipelineRun | None = db.get(PipelineRun, series[-1]["run_id"]) if series else None
    findings = active_findings(db, project.id, forecast["branch"])
    open_f = [f for f in findings if f.status in ("Open", "In Review")]

    # gate integrity
    g = 0
    if series:
        g += 30
    if policy.blocking_rules:
        g += 25
    if len(policy.required_scanners) >= 2:
        g += 20
    if last is not None and (utcnow() - last.received_at).days <= 7:
        g += 25
    # detection coverage
    covered: set[str] = set()
    inv = (last.inventory or {}) if last is not None else {}
    if last is not None:
        for r in last.reports:
            if r.status != "ok":
                continue
            covered.update(CATEGORY_OF.get(r.scanner, []))
            if r.scanner == "trivy":
                covered.add("dependency")
                if "image" in ((r.meta or {}).get("command") or ""):
                    covered.add("container")
    cov = round(100 * len(covered) / 5)
    # recovery-ready build
    rules = {f.rule_id for f in open_f if f.scanner == "secureflow-iac"}
    penalties = [(r, *RESILIENCE_RULES[r]) for r in RESILIENCE_RULES if r in rules]
    res = max(0, 100 - sum(p for _, p, _ in penalties))
    # recovery objectives and ownership
    rec = 0
    rec += 25 if project.business_owner else 0
    rec += 35 if project.bcp_reviewed_at else 0
    if project.bcp_reviewed_at and (today - project.bcp_reviewed_at).days <= 90:
        rec += 40
    # remediation capacity
    overdue = len(forecast["sla"]["overdue"])
    cap = round(100 * (1 - overdue / len(open_f))) if open_f else 100
    if any(w["text"].startswith("Security debt is growing") for w in forecast["warnings"]):
        cap = max(0, cap - 20)

    parts = {"gate": g, "coverage": cov, "resilience": res, "recovery": rec, "capacity": cap}
    overall = round(sum(parts[k] * WEIGHTS[k] for k in parts) / sum(WEIGHTS.values()))

    recos = []
    if not project.business_owner:
        recos.append("Name a business owner for this service (ISO 22301 clause 5.3 roles and responsibilities).")
    if not project.bcp_reviewed_at:
        recos.append("Confirm the RTO/RPO with the business owner and mark the continuity profile as reviewed.")
    elif (today - project.bcp_reviewed_at).days > 90:
        recos.append("The continuity profile was last reviewed more than 90 days ago: review it and run a recovery exercise (ISO 22301 clause 8.5).")
    missing = [c for c in ("code", "dependency", "secret", "container", "config") if c not in covered]
    if missing:
        recos.append(f"Detection gaps: no successful scanner for {', '.join(missing)}.")
    for r, _, why in penalties:
        recos.append(f"{why} ({r})")
    if overdue:
        recos.append(f"{overdue} finding(s) are past their SLA: allocate remediation capacity before the next release.")
    pa = _policy_alignment(project, policy)
    if not pa["aligned"]:
        recos.append(pa["message"])

    playbooks = [_playbook(s, project) for s in forecast["scenarios"][:3]] + [GATE_OUTAGE]
    return {
        "score": overall, "level": _level(overall), "parts": [{"key": k, "label": LABELS[k], "score": parts[k], "weight": WEIGHTS[k]} for k in parts],
        "tier": TIERS.get(project.criticality, TIERS[2]), "criticality": project.criticality, "rto": project.rto_hours, "rpo": project.rpo_hours,
        "owner": project.business_owner, "reviewed": project.bcp_reviewed_at, "covered": sorted(covered),
        "resilience_issues": [{"rule": r, "why": w} for r, _, w in penalties], "policy_alignment": pa, "recommendations": recos,
        "playbooks": playbooks, "inventory": inv,
        "controls": [{"id": c, **CONTROLS[c]} for c in CONTINUITY_CONTROLS],
    }
