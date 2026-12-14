"""AI advisor (expert system + mocked LLM), incident forecast, business continuity, multi-language applicability."""
import json
import pytest
from datetime import date, timedelta

from app.database import SessionLocal
from app.models import PipelineRun, Project
from app.services import advisor
from app.services.continuity import continuity
from app.services.forecast import project_forecast
from tests.conftest import CLEAN, load
from tests.test_ingest import LEAK, clean_gitleaks

REPORTS = lambda: {"bandit": load("bandit_real.json"), "gitleaks": clean_gitleaks(), "pip-audit": load("pip_audit_real.json")}  # noqa: E731


def test_ingest_returns_ranked_recommendations_secret_first(pipeline):
    body = pipeline.run(REPORTS()).json()
    recs = body["recommendations"]
    assert recs and recs[0]["rank"] == 1 and recs[0]["priority"] == "P1"
    assert "secret" in recs[0]["title"].lower() or "credential" in recs[0]["title"].lower() or "rotate" in recs[0]["title"].lower()


def test_clean_run_has_no_recommendations_and_stays_pass(pipeline):
    body = pipeline.run(CLEAN).json()
    assert body["decision"] == "PASS" and body["recommendations"] == []


def test_path_to_green_reaches_non_block(pipeline):
    rid = pipeline.run(REPORTS()).json()["run_id"]
    with SessionLocal() as db:
        run = db.get(PipelineRun, rid)
        plan = advisor.ensure_advisory(db, run).content
    assert plan["path_to_green"][-1]["decision"] != "BLOCK"


def _fake_model(sent):
    def fake(payload, system=advisor.NARRATIVE_SYSTEM, num_predict=450, timeout=900):
        sent.append(json.dumps(payload))
        if system == advisor.NARRATIVE_SYSTEM:
            return json.dumps({"executive_summary": "Fix the secrets first.", "attack_narrative": "Chain.", "continuity_note": "RTO matters."})
        return json.dumps({"explanation": f"About {payload['title']}.", "abuse": "Attacker abuses it.", "impact": "Hurts uptime.",
                           "fix": ["1. Step one", "- Step two", "Step three"], "verify": "Re-run.", "tip": "Pin versions.", "evil": "dropped"})
    return fake


def test_local_model_writes_per_action_explanations_minimised_and_falls_back(pipeline, monkeypatch):
    rid = pipeline.run(REPORTS()).json()["run_id"]
    sent = []
    monkeypatch.setattr(advisor.settings, "ai_provider", "ollama")
    monkeypatch.setattr(advisor, "local_model_status", lambda force=False: (True, "ok"))
    monkeypatch.setattr(advisor, "call_ollama", _fake_model(sent))
    steps = []
    with SessionLocal() as db:
        run = db.get(PipelineRun, rid)
        expert = advisor.expert_plan(db, run)
        adv = advisor.ensure_advisory(db, run, use_llm=True, force=True, progress=lambda n, t, label: steps.append((n, t)))
        c = adv.content
        assert adv.provider == "ollama" and c["narrative"].startswith("Fix the secrets")
        n_expected = min(len(expert["actions"]), advisor.ACTION_LIMIT)
        assert len(c["explanations"]) == n_expected
        ex = next(iter(c["explanations"].values()))
        assert ex["fix"] == ["Step one", "Step two", "Step three"] and "evil" not in ex and ex["verify"]
        # the model never changes what the engine decided
        assert [a["id"] for a in c["actions"]] == [a["id"] for a in expert["actions"]]
        assert c["path_to_green"] == expert["path_to_green"]
        db.commit()
    assert len(sent) == 1 + n_expected and steps[-1] == (1 + n_expected, 1 + n_expected)
    assert all("aaaabbbbccccdddd" not in p and ".py" not in p for p in sent)

    def half(payload, system=advisor.NARRATIVE_SYSTEM, num_predict=450, timeout=900):
        if system != advisor.NARRATIVE_SYSTEM:
            raise TimeoutError("slow cpu")
        return json.dumps({"executive_summary": "ok", "attack_narrative": "", "continuity_note": ""})

    monkeypatch.setattr(advisor, "call_ollama", half)
    with SessionLocal() as db:
        adv = advisor.ensure_advisory(db, db.get(PipelineRun, rid), use_llm=True, force=True)
        assert adv.provider == "ollama" and adv.content["narrative"] == "ok" and "Partial" in adv.error

    def boom(payload, system=advisor.NARRATIVE_SYSTEM, num_predict=450, timeout=900):
        raise OSError("down")

    monkeypatch.setattr(advisor, "call_ollama", boom)
    with SessionLocal() as db:
        adv = advisor.ensure_advisory(db, db.get(PipelineRun, rid), use_llm=True, force=True)
        assert adv.provider == "expert-system" and adv.error and adv.content["actions"]


def test_action_parser_handles_string_fix_and_rejects_empty():
    out = advisor.parse_action(json.dumps({"explanation": "e", "fix": "1. First\n2. Second"}))
    assert out["fix"] == ["First", "Second"]
    with pytest.raises(ValueError):
        advisor.parse_action("{}")


def test_background_job_runs_and_reports_progress(pipeline, monkeypatch):
    from app.services import advisor_jobs
    rid = pipeline.run(REPORTS()).json()["run_id"]
    monkeypatch.setattr(advisor.settings, "ai_provider", "ollama")
    monkeypatch.setattr(advisor, "local_model_status", lambda force=False: (True, "ok"))
    monkeypatch.setattr(advisor, "call_ollama", _fake_model([]))
    assert advisor_jobs.state(rid)["state"] == "idle"
    advisor_jobs.run_now(rid)
    st = advisor_jobs.state(rid)
    assert st["state"] == "done" and st["provider"] == "ollama"
    with SessionLocal() as db:
        assert advisor.get_advisory(db, db.get(PipelineRun, rid)).content["explanations"]


def test_local_model_status_when_server_absent(monkeypatch):
    monkeypatch.setattr(advisor.settings, "ai_provider", "ollama")
    monkeypatch.setattr(advisor.settings, "ollama_url", "http://127.0.0.1:1")
    ok, why = advisor.local_model_status(force=True)
    assert ok is False and "ollama" in why.lower()




def test_forecast_needs_history_then_projects(pipeline):
    pipeline.run(REPORTS(), run_id=1)
    with SessionLocal() as db:
        f = project_forecast(db, db.get(Project, 1))
        assert f["projection"]["insufficient"] is True and f["index"] > 0
        assert any(x["key"] == "secrets" for x in f["factors"])
        assert {s["technique"] for s in f["scenarios"]} >= {"T1552.001"}
    pipeline.run(CLEAN, run_id=2)
    pipeline.run(REPORTS(), run_id=3)
    with SessionLocal() as db:
        f = project_forecast(db, db.get(Project, 1))
        assert f["runs"] == 3 and f["projection"]["points"]


def test_continuity_scores_and_policy_alignment(pipeline):
    pipeline.run(REPORTS())
    with SessionLocal() as db:
        p = db.get(Project, 1)
        c0 = continuity(db, p)
        assert 0 <= c0["score"] <= 100 and c0["playbooks"][-1]["category"] == "gate"
        assert any("owner" in r.lower() for r in c0["recommendations"])
        p.business_owner, p.bcp_reviewed_at, p.criticality = "Dr. X", date.today() - timedelta(days=5), 4
        c1 = continuity(db, p)
        assert c1["parts"][3]["score"] == 100
        assert c1["policy_alignment"]["aligned"] is False and c1["policy_alignment"]["suggestion"]


def test_non_python_project_requires_semgrep_not_bandit(pipeline):
    inv = {"languages": {"JavaScript": {"files": 3, "lines": 90}}, "ecosystems": ["npm"], "manifests": ["package.json"], "total_files": 3}
    sem = load("semgrep_real.json")
    ok = pipeline.run({"semgrep": sem, "gitleaks": []}, inventory=inv).json()
    assert ok["decision"] != "ERROR"
    miss = pipeline.run({"gitleaks": []}, inventory=inv).json()
    assert miss["decision"] == "ERROR" and any("semgrep" in r["message"] for r in miss["reasons"])
    # same payload without inventory (Python assumed) still needs bandit: fail-closed
    assert pipeline.run({"semgrep": sem, "gitleaks": []}).json()["decision"] == "ERROR"


def test_python_detected_with_display_name_keeps_python_scanners(pipeline):
    inv = {"languages": {"Python": {"files": 2, "lines": 40}, "Go": {"files": 1, "lines": 9}}, "ecosystems": [], "manifests": [], "total_files": 3}
    assert pipeline.run({"gitleaks": []}, inventory=inv).json()["decision"] == "ERROR"  # bandit still required
