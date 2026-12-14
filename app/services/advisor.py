"""AI advisor: turns a run's findings into a prioritised, explained remediation plan.

Two layers, everything runs on your own machine (no API key, no cloud):

1. EXPERT SYSTEM (always on, offline, deterministic): groups findings into actions, estimates effort and the share of
   risk each action removes, orders them by risk reduction per effort, and *re-runs the real policy engine* on the
   remaining findings to show which actions move the decision from BLOCK to WARN to PASS ("path to green").
2. LOCAL LANGUAGE MODEL (optional, via Ollama on localhost or in Docker Compose): writes the executive summary, an
   attacker-chain narrative, a continuity note and per-action tips, and translates the whole plan into French, Spanish,
   Arabic or English. Data stays on the machine; even so only rule titles, severities, package names/versions and counts
   are given to the model - never code, never secret values, never file paths unless AI_SEND_PATHS=true.

The model can only add or translate text. Priorities, scores and the projected decision always come from the
deterministic engine, so the recommendation is reproducible and cannot be talked into lowering a risk.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Advisory, Policy, PipelineRun, Project, RunFinding, utcnow
from app.services.policy_engine import EvalItem, PolicyRules, evaluate
from app.services.report import remediation_for

EFFORT_WEIGHT = {"S": 1.0, "M": 2.0, "L": 4.0}
EFFORT_LABEL = {"S": "small (< 1 hour)", "M": "medium (about half a day)", "L": "large (planning needed)"}
SEV_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}

# What a developer should do, per weakness class. Short on purpose: concrete beats exhaustive.
CWE_GUIDE = {
    "CWE-78": "Never build shell commands from input. Use an argument list (no shell), validate against an allow-list.",
    "CWE-79": "Encode output for its context (HTML, attribute, JS) or use a template engine with auto-escaping; avoid innerHTML.",
    "CWE-89": "Use parameterised queries / an ORM. Never concatenate or format user input into SQL.",
    "CWE-94": "Remove dynamic code evaluation. Replace eval/exec with a parser or an explicit dispatch table.",
    "CWE-95": "Remove dynamic code evaluation. Replace eval/exec with a parser or an explicit dispatch table.",
    "CWE-22": "Resolve the path and verify it stays inside the allowed base directory; reject '..' and absolute paths.",
    "CWE-327": "Replace MD5/SHA-1/DES with SHA-256+ (hashing) or AES-GCM (encryption); use argon2/bcrypt for passwords.",
    "CWE-295": "Re-enable certificate verification; pin or trust a proper CA bundle instead of disabling checks.",
    "CWE-502": "Do not deserialise untrusted data with pickle/yaml.load/ObjectInputStream; use JSON or a strict allow-list.",
    "CWE-798": "Remove hard-coded credentials; load them from the environment or a secret manager and rotate them.",
    "CWE-352": "Add anti-CSRF tokens to state-changing requests and set SameSite cookies.",
    "CWE-918": "Validate outbound URLs against an allow-list and block internal address ranges (SSRF).",
    "CWE-611": "Disable external entities / DTD processing in the XML parser.",
    "CWE-732": "Apply least privilege to file and directory permissions (no world-writable files).",
}

SCENARIO_FOR_CATEGORY = {
    "secret": "Credential compromise",
    "dependency": "Supply-chain / known-vulnerability exploitation",
    "code": "Application-level exploitation",
    "container": "Container breakout or privilege escalation",
    "config": "Build-pipeline or infrastructure misconfiguration abuse",
}


# --------------------------------------------------------------------------------------- context
def _items(db: Session, run: PipelineRun) -> list[dict]:
    out = []
    for rf in db.scalars(select(RunFinding).where(RunFinding.run_id == run.id)):
        f = rf.finding
        out.append({
            "id": f.id, "title": f.title, "category": f.category, "severity": rf.severity, "scanner": f.scanner,
            "rule": f.rule_id or "", "file": f.file_path or "", "line": f.line, "component": (f.component or "").split("==")[0],
            "installed": f.installed_version or "", "fixed": f.fixed_version or "", "cwe": f.cwe or "",
            "risk": float(rf.risk_score), "lifecycle": rf.lifecycle, "excepted": rf.excepted, "location": f.location,
            "remediation": remediation_for(f), "first_seen": f.first_seen,
        })
    return out


def _effort(kind: str, n: int, has_fix: bool = True) -> str:
    if kind == "secret":
        return "M"
    if kind == "dependency":
        return "S" if has_fix else "L"
    if kind in ("config", "container"):
        return "S" if n <= 3 else "M"
    return "S" if n <= 3 else ("M" if n <= 10 else "L")


def _action(aid, kind, title, why, steps, items, effort, extra=None) -> dict:
    risk = round(sum(i["risk"] for i in items), 2)
    top = max((SEV_RANK[i["severity"]] for i in items), default=1)
    act = {
        "id": aid, "kind": kind, "title": title, "why": why, "steps": steps, "effort": effort,
        "effort_label": EFFORT_LABEL[effort], "finding_ids": [i["id"] for i in items], "count": len(items),
        "risk": risk, "severity": next(s for s, r in SEV_RANK.items() if r == top),
        "scanners": sorted({i["scanner"] for i in items}),
    }
    if extra:
        act.update(extra)
    return act


def _build_actions(items: list[dict]) -> list[dict]:
    actions: list[dict] = []
    live = [i for i in items if not i["excepted"]]

    secrets = [i for i in live if i["category"] == "secret"]
    if secrets:
        actions.append(_action(
            "secrets", "secret", f"Revoke and rotate {len(secrets)} exposed credential{'s' if len(secrets) != 1 else ''}",
            "A secret that reached the repository must be treated as compromised, whoever has read access: rotation is the only real fix.",
            ["Revoke / rotate each credential at its provider first (before touching git).",
             "Replace it in code by an environment variable or a secret manager reference.",
             "Purge it from git history (git filter-repo or BFG) and force-push, then ask collaborators to re-clone.",
             "Review the provider's access logs for use of the key since it was committed.",
             "Enable push protection / a pre-commit gitleaks hook so it cannot happen again."],
            secrets, _effort("secret", len(secrets)),
            {"locations": [i["location"] for i in secrets][:5]}))

    deps = defaultdict(list)
    for i in live:
        if i["category"] in ("dependency", "container") and i["component"]:
            deps[i["component"]].append(i)
    for comp, group in sorted(deps.items(), key=lambda kv: -sum(x["risk"] for x in kv[1]))[:6]:
        fixed = sorted({g["fixed"] for g in group if g["fixed"]})
        installed = group[0]["installed"]
        if fixed:
            target = fixed[-1].split(",")[-1].strip()
            title = f"Upgrade {comp} {installed} → {target}".replace("  ", " ")
            steps = [f"Bump {comp} to {target} (or later) in the manifest and lock file.",
                     "Run the test suite; check the changelog for breaking changes.", "Re-run the pipeline to confirm the findings disappear."]
            has_fix = True
        else:
            title = f"Mitigate {comp}: no fixed version published"
            steps = [f"Check whether {comp} has a maintained fork or alternative.", "Disable or isolate the vulnerable feature, add input filtering at the boundary.",
                     "If the risk must be carried, record a time-boxed exception with an owner."]
            has_fix = False
        actions.append(_action(f"dep:{comp}", "dependency", title,
                               f"{len(group)} known vulnerabilit{'ies' if len(group) != 1 else 'y'} in one package: a single upgrade clears them all.",
                               steps, group, _effort("dependency", len(group), has_fix), {"component": comp, "to": fixed[-1] if fixed else "", "installed": installed,
                                "cves": sorted({g["rule"] for g in group if g["rule"]})[:6]}))
    listed = {c for c, _ in sorted(deps.items(), key=lambda kv: -sum(x["risk"] for x in kv[1]))[:6]}
    leftovers = [i for c, g in deps.items() if c not in listed for i in g]
    if leftovers:
        actions.append(_action("dep:other", "dependency", f"Upgrade {len({i['component'] for i in leftovers})} other vulnerable packages",
                               "Lower-ranked packages; batch them in a single dependency-update change.",
                               ["Run your package manager's audit/update command.", "Re-run the pipeline."], leftovers, "M"))

    for kind in ("code", "config"):
        groups = defaultdict(list)
        for i in live:
            if i["category"] == kind:
                groups[i["rule"] or i["title"]].append(i)
        for rule, group in sorted(groups.items(), key=lambda kv: -sum(x["risk"] for x in kv[1]))[:6]:
            first = group[0]
            guide = CWE_GUIDE.get(first["cwe"], "")
            files = sorted({g["file"] for g in group if g["file"]})
            steps = [first["remediation"]] + ([guide] if guide and guide not in first["remediation"] else [])
            steps.append("Add a regression test or a CI check for the fixed pattern.")
            label = "Fix" if kind == "code" else "Harden"
            actions.append(_action(f"{kind}:{rule}", kind, f"{label}: {first['title']}",
                                   f"{len(group)} occurrence{'s' if len(group) != 1 else ''}" + (f" across {len(files)} file{'s' if len(files) != 1 else ''}" if files else "") + ".",
                                   steps, group, _effort(kind, len(group)), {"cwe": first["cwe"], "rule": rule, "locations": [g["location"] for g in group][:5],
                                    "guide": guide}))

    total = sum(a["risk"] for a in actions) or 1.0
    for a in actions:
        a["risk_share"] = round(100 * a["risk"] / total)
        a["score"] = a["risk"] / EFFORT_WEIGHT[a["effort"]] * (1 + 0.15 * SEV_RANK[a["severity"]])
    # Secrets first (always), then by risk removed per unit of effort.
    actions.sort(key=lambda a: (a["kind"] != "secret", -a["score"]))
    for n, a in enumerate(actions, 1):
        a["rank"] = n
        a["priority"] = "P1" if n <= 3 or a["severity"] == "Critical" else ("P2" if n <= 7 else "P3")
    return actions


def _path_to_green(db: Session, run: PipelineRun, items: list[dict], actions: list[dict]) -> list[dict]:
    """Re-run the real policy on what would remain after the first k actions."""
    if run.decision is None or run.decision.policy_id is None:
        return []
    pol = db.get(Policy, run.decision.policy_id)
    if pol is None:
        return []
    policy = PolicyRules.model_validate(pol.rules)

    def decide(removed: set[int]) -> str:
        eval_items = [EvalItem(finding_id=i["id"], title=i["title"], severity=i["severity"], category=i["category"], scanner=i["scanner"],
                               risk=i["risk"], location=i["location"], excepted=i["excepted"])
                      for i in items if i["id"] not in removed]
        return evaluate(policy, eval_items).decision

    path, removed = [], set()
    now = decide(removed)
    path.append({"after": 0, "decision": now, "label": "Current state"})
    for k, a in enumerate(actions[:8], 1):
        removed |= set(a["finding_ids"])
        path.append({"after": k, "decision": decide(removed), "label": a["title"]})
    return path


def _summary(project: Project, run: PipelineRun, actions: list[dict], path: list[dict], items: list[dict]) -> str:
    dec = run.decision.result if run.decision else "ERROR"
    live = [i for i in items if not i["excepted"]]
    crit = sum(1 for i in live if i["severity"] == "Critical")
    high = sum(1 for i in live if i["severity"] == "High")
    new = sum(1 for i in live if i["lifecycle"] in ("new", "reappeared"))
    if dec == "ERROR":
        return ("The decision is ERROR: at least one report was missing or invalid, so SecureFlow fails closed. Fix the integration problem first "
                "(see the reasons), then re-run; recommendations below describe the findings that were successfully parsed.")
    if not live:
        return f"No open findings: {project.name} is clean for this run. Keep the gate on, and keep scanner coverage complete."
    s = f"{dec}: {len(live)} open finding(s), {crit} critical and {high} high; {new} introduced or re-introduced by this change."
    if actions:
        s += f" Top priority: {actions[0]['title']}."
    flip = next((p for p in path[1:] if p["decision"] != path[0]["decision"]), None)
    if flip and path[0]["decision"] in ("BLOCK", "WARN"):
        s += f" Completing the first {flip['after']} action(s) would move the decision to {flip['decision']}."
    return s


def _coverage_gaps(run: PipelineRun, items: list[dict]) -> list[dict]:
    ok = {r.scanner for r in run.reports if r.status == "ok"}
    langs = set((run.inventory or {}).get("languages", {}))
    gaps = []
    if "trivy" not in ok:
        gaps.append({"title": "No Trivy report", "advice": "Add Trivy (fs and image) to cover dependencies of every language and your container image."})
    if "gitleaks" not in ok:
        gaps.append({"title": "No secret scan", "advice": "Run Gitleaks so credentials never reach production unnoticed."})
    if "secureflow-iac" not in ok:
        gaps.append({"title": "No pipeline/Docker configuration check", "advice": "Enable the SecureFlow IaC analyzer for Dockerfile, compose and GitHub Actions workflows."})
    if langs - {"Python"} and "semgrep" not in ok:
        gaps.append({"title": "Non-Python code without Semgrep", "advice": "Semgrep is the code analyzer for JavaScript, Java, Go, PHP, Ruby and C#: install it for these languages."})
    return gaps


def expert_plan(db: Session, run: PipelineRun) -> dict:
    project = run.project
    items = _items(db, run)
    actions = _build_actions(items)
    path = _path_to_green(db, run, items, actions)
    live = [i for i in items if not i["excepted"]]
    introduced = sorted((i for i in live if i["lifecycle"] in ("new", "reappeared")), key=lambda i: -i["risk"])[:5]
    plan = {
        "summary": _summary(project, run, actions, path, items),
        "actions": actions,
        "path_to_green": path,
        "introduced": [{"id": i["id"], "title": i["title"], "severity": i["severity"], "lifecycle": i["lifecycle"], "location": i["location"]} for i in introduced],
        "coverage_gaps": _coverage_gaps(run, items),
        "scenarios": sorted(
            ({"category": c, "scenario": SCENARIO_FOR_CATEGORY[c], "count": sum(1 for i in live if i["category"] == c), "risk": round(sum(i["risk"] for i in live if i["category"] == c), 1)}
             for c in SCENARIO_FOR_CATEGORY if any(i["category"] == c for i in live)), key=lambda s: -s["risk"]),
        "narrative": "", "attack_narrative": "", "continuity_note": "", "explanations": {},
        "generated_at": utcnow().isoformat(timespec="seconds"),
    }
    return plan


# ------------------------------------------------------------------------------------ LLM layer
_PROBE: dict = {"at": 0.0, "ok": False, "why": ""}


def _ollama(path: str, body: dict | None, timeout: float) -> dict:
    url = settings.ollama_url.rstrip("/") + path
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), method="GET" if body is None else "POST",
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (operator-configured local endpoint)
        return json.loads(resp.read().decode())


def local_model_status(force: bool = False) -> tuple[bool, str]:
    """(ready, human reason). Cached 20 s so pages stay fast when the model server is absent."""
    if settings.ai_provider != "ollama":
        return False, "Local model disabled (AI_PROVIDER)."
    now = time.monotonic()
    if not force and now - _PROBE["at"] < 20:
        return _PROBE["ok"], _PROBE["why"]
    try:
        tags = _ollama("/api/tags", None, 2.0)
        names = [m.get("name", "") for m in tags.get("models", [])]
        base = settings.ai_model.split(":")[0]
        ok = any(n == settings.ai_model or n.split(":")[0] == base and ":" not in settings.ai_model for n in names)
        why = f"Local model {settings.ai_model} ready." if ok else f"Ollama is running but model '{settings.ai_model}' is missing: run  ollama pull {settings.ai_model}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        ok, why = False, "No local model server found. Start Ollama (docker compose --profile ai up -d) to enable the language model."
    _PROBE.update(at=now, ok=ok, why=why)
    return ok, why


def llm_available() -> bool:
    return local_model_status()[0]


ACTION_LIMIT = 4  # the top actions get a full written explanation; each one is a separate small request


def _context(project: Project, run: PipelineRun, plan: dict) -> dict:
    return {
        "project_criticality_1_to_4": project.criticality, "rto_hours": project.rto_hours, "rpo_hours": project.rpo_hours,
        "decision": run.decision.result if run.decision else "ERROR", "languages": list(((run.inventory or {}).get("languages") or {}))[:8],
        "path_to_green": [{"after": p["after"], "decision": p["decision"]} for p in plan["path_to_green"][:5]],
        "scenarios": [{"scenario": s["scenario"], "count": s["count"]} for s in plan["scenarios"][:4]],
        "top_actions": [a["title"] if a["kind"] != "secret" else "Rotate exposed credentials" for a in plan["actions"][:ACTION_LIMIT]],
    }


def _action_payload(project: Project, run: PipelineRun, a: dict) -> dict:
    """Everything the model may know about ONE action: facts the rule engine verified, never code, paths or secret values."""
    d = {
        "kind": a["kind"], "title": a["title"] if a["kind"] != "secret" else "Rotate exposed credentials", "severity": a["severity"],
        "findings": a["count"], "effort": a["effort_label"], "share_of_total_risk_percent": a.get("risk_share"),
        "engine_reason": a["why"], "engine_steps": a["steps"],
        "project": {"criticality_1_to_4": project.criticality, "rto_hours": project.rto_hours, "rpo_hours": project.rpo_hours,
                    "current_decision": run.decision.result if run.decision else "ERROR"},
    }
    if a["kind"] == "dependency":
        d.update(package=a.get("component", ""), installed_version=a.get("installed", ""), fixed_version=a.get("to", ""), cve_ids=a.get("cves", []))
    if a["kind"] in ("code", "config"):
        d.update(cwe=a.get("cwe", ""), rule=a.get("rule", ""), engine_guidance=a.get("guide", ""))
        if settings.ai_send_paths:
            d["locations"] = a.get("locations", [])
    return d


# kept for tests/tools: the full minimised view of what may leave the rule engine
def _minimised(project: Project, run: PipelineRun, plan: dict) -> dict:
    return {**_context(project, run, plan), "actions": [_action_payload(project, run, a) for a in plan["actions"][:ACTION_LIMIT]]}


NARRATIVE_SYSTEM = (
    "You are a senior DevSecOps and business-continuity advisor running locally. You receive a minimal summary of a software "
    "project's security scan, computed by a rule engine. Use only the facts given; never invent findings, versions, CVE ids or numbers. "
    "Reply with ONE JSON object and nothing else, with keys: executive_summary (60-90 words, plain language for a manager: what state "
    "the project is in, the single most important thing to do, and what happens to the pipeline decision once done), attack_narrative "
    "(50-80 words: how an attacker could chain the listed weaknesses; describe the path, no exploit code), continuity_note (40-70 words: "
    "what this means for service continuity given the criticality tier, RTO and RPO, and what to do first to protect recovery)."
)
ACTION_SYSTEM = (
    "You are a senior DevSecOps engineer explaining ONE remediation action to a student developer who is not a security expert. "
    "Use only the facts given; never invent CVE ids, versions, file names or numbers. Be specific and concrete, no filler. "
    "Reply with ONE JSON object and nothing else, with keys: "
    "explanation (2-3 sentences: what the weakness is, in plain words), "
    "abuse (1-2 sentences: how an attacker would realistically exploit it, no exploit code), "
    "impact (1-2 sentences: what this means for THIS project given its criticality tier, RTO/RPO and current decision), "
    "fix (an array of 3-5 short, ordered, actionable steps; include the exact command or code pattern when the facts allow it, "
    "e.g. the pip upgrade command with the fixed version), "
    "verify (1 sentence: how to confirm it is fixed, e.g. re-run the pipeline and what should disappear), "
    "tip (1 sentence: how to avoid it next time). Do not contradict engine_steps; you may make them more concrete."
)


def _clip(v, n):
    return v.strip()[:n] if isinstance(v, str) else ""


def _extract_json(text: str) -> dict:
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    start, end = text.find("{"), text.rfind("}")
    data = json.loads(text[start:end + 1])
    if not isinstance(data, dict):
        raise ValueError("not an object")
    return data


def parse_narrative(text: str) -> dict:
    data = _extract_json(text)
    out = {"narrative": _clip(data.get("executive_summary"), 900), "attack_narrative": _clip(data.get("attack_narrative"), 800),
           "continuity_note": _clip(data.get("continuity_note"), 700)}
    if not any(out.values()):
        raise ValueError("empty narrative")
    return out


def parse_action(text: str) -> dict:
    """One action's explanation. Unknown keys are dropped, every field is length-capped."""
    data = _extract_json(text)
    fix = data.get("fix")
    if isinstance(fix, str):
        fix = [x for x in re.split(r"\n+|(?<=\.)\s+(?=\d+[.)] )", fix) if x.strip()]
    steps = [re.sub(r"^\s*(?:\d+[.)]|[-*•])\s*", "", x).strip()[:300] for x in (fix or []) if isinstance(x, str) and x.strip()][:6]
    out = {"explanation": _clip(data.get("explanation"), 700), "abuse": _clip(data.get("abuse"), 500), "impact": _clip(data.get("impact"), 500),
           "fix": steps, "verify": _clip(data.get("verify"), 400), "tip": _clip(data.get("tip"), 400)}
    out = {k: v for k, v in out.items() if v}
    if not out.get("explanation") and not out.get("fix"):
        raise ValueError("empty explanation")
    return out


def call_ollama(payload: dict, system: str = NARRATIVE_SYSTEM, num_predict: int = 450, timeout: int = 900) -> str:
    body = {"model": settings.ai_model, "stream": False, "format": "json", "keep_alive": "30m",
            "options": {"temperature": 0.2, "num_ctx": 3072, "num_predict": num_predict},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}]}
    return _ollama("/api/chat", body, timeout).get("message", {}).get("content", "")


_LLM_ERRORS = (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, json.JSONDecodeError)


def enrich_with_llm(project: Project, run: PipelineRun, plan: dict, progress=None) -> tuple[dict, str]:
    """One small request for the summary, then one per top action (each fits a CPU-only machine's time budget).
    `progress(step, total, label)` is called before each request. Whatever succeeded is kept; on total failure the
    expert plan is returned unchanged. The model only adds text: priorities, scores and the projected decision are the engine's."""
    top = plan["actions"][:ACTION_LIMIT]
    total = 1 + len(top)
    extra: dict = {}
    explanations: dict = {}
    errors: list[str] = []
    if progress:
        progress(1, total, "executive summary")
    try:
        extra.update(parse_narrative(call_ollama(_context(project, run, plan), NARRATIVE_SYSTEM, 420)))
    except _LLM_ERRORS as exc:
        errors.append(f"summary: {exc.__class__.__name__}")
    for n, a in enumerate(top, 2):
        if progress:
            progress(n, total, a["title"] if a["kind"] != "secret" else "exposed credentials")
        try:
            explanations[a["id"]] = parse_action(call_ollama(_action_payload(project, run, a), ACTION_SYSTEM, 650))
        except _LLM_ERRORS as exc:
            errors.append(f"{a['id'].split(':')[0]}: {exc.__class__.__name__}")
    if explanations:
        extra["explanations"] = explanations
    if not any(extra.get(k) for k in ("narrative", "attack_narrative", "continuity_note", "explanations")):
        return plan, "Local model did not answer (" + ", ".join(errors or ["empty answer"]) + "); showing the expert-system plan"
    note = ("Partial answer from the local model (" + ", ".join(errors) + ")") if errors else ""
    return {**plan, **extra}, note


# ----------------------------------------------------------------------------------- persistence
def get_advisory(db: Session, run: PipelineRun) -> Advisory | None:
    return db.scalar(select(Advisory).where(Advisory.run_id == run.id))


def ensure_advisory(db: Session, run: PipelineRun, *, use_llm: bool = False, force: bool = False, progress=None) -> Advisory:
    adv = get_advisory(db, run)
    if adv is not None and not force and not (use_llm and adv.provider == "expert-system" and llm_available()):
        return adv
    plan = expert_plan(db, run)
    provider, model, err = "expert-system", "", ""
    if use_llm and llm_available():
        new_plan, err = enrich_with_llm(run.project, run, plan, progress)
        if new_plan is not plan:  # at least part of the model's answer was usable
            plan, provider, model = new_plan, "ollama", settings.ai_model
    if adv is None:
        adv = Advisory(run_id=run.id)
        db.add(adv)
    adv.provider, adv.model, adv.content, adv.error, adv.created_at = provider, model, plan, err[:300], utcnow()
    db.flush()
    return adv
