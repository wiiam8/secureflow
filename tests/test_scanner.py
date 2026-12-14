"""SecureFlow's native IaC analyzer, its adapter, and the scan orchestrator."""
import datetime as dt
import json
import sys
from pathlib import Path

import pytest

from app.database import SessionLocal
from app.models import Finding, ScanReport
from app.services.adapters import ADAPTERS, AdapterError, AdapterOptions
from tests.conftest import CLEAN, load

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import secureflow_iac as iac  # noqa: E402
import secureflow_scan as scan  # noqa: E402

TODAY = dt.date(2026, 12, 3)
BAD_DOCKERFILE = """FROM python:3.9-slim-buster
ENV DB_PASSWORD=hunter2-very-secret
ARG API_TOKEN=tok_abcdef123456
ADD https://example.org/tool.sh /tool.sh
RUN curl -sSL https://example.org/i.sh | sh && chmod 777 /app
COPY . .
EXPOSE 22
CMD ["python", "app.py"]
"""
BAD_COMPOSE = """services:
  db:
    image: postgres:latest
    privileged: true
    environment:
      POSTGRES_PASSWORD: plaintext-pass
    ports:
      - "5432:5432"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"""
BAD_WORKFLOW = """name: ci
on:
  pull_request_target:
jobs:
  build:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/deploy@main
      - run: echo "title is ${{ github.event.pull_request.title }}"
      - run: |
          curl -s https://x.example/i.sh | bash
          echo ${{ secrets.TOKEN }}
    env:
      API_TOKEN: abc123literal
"""


def write(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def run_iac(tmp_path):
    return iac.run(str(tmp_path), iac.DEFAULT_EXCLUDES, TODAY)


def rules(report):
    return {f["rule_id"] for f in report["findings"]}


# ---- analyzer ------------------------------------------------------------------------------------
def test_dockerfile_rules(tmp_path):
    write(tmp_path, "Dockerfile", BAD_DOCKERFILE)
    r = run_iac(tmp_path)
    assert {"DKR001", "DKR003", "DKR004", "DKR005", "DKR007", "DKR009", "DKR011", "DKR012", "DKR014"} <= rules(r)
    assert "DKR002" not in rules(r)  # the tag is pinned (even if old)
    eol = [f for f in r["findings"] if f["rule_id"] == "DKR011"]
    assert len(eol) == 2  # python 3.9 AND debian buster, reported separately


def test_secret_values_never_leave_the_analyzer(tmp_path):
    write(tmp_path, "Dockerfile", BAD_DOCKERFILE)
    write(tmp_path, "docker-compose.yml", BAD_COMPOSE)
    write(tmp_path, ".github/workflows/ci.yml", BAD_WORKFLOW)
    blob = json.dumps(run_iac(tmp_path))
    for secret in ("hunter2-very-secret", "tok_abcdef123456", "plaintext-pass", "abc123literal"):
        assert secret not in blob
    assert "DB_PASSWORD" in blob and "POSTGRES_PASSWORD" in blob and "API_TOKEN" in blob


def test_compose_rules(tmp_path):
    write(tmp_path, "docker-compose.yml", BAD_COMPOSE)
    assert {"DKR101", "DKR103", "DKR106", "DKR107", "DKR108"} <= rules(run_iac(tmp_path))


def test_workflow_rules(tmp_path):
    write(tmp_path, ".github/workflows/ci.yml", BAD_WORKFLOW)
    r = run_iac(tmp_path)
    assert {"GHA001", "GHA002", "GHA004", "GHA005", "GHA006", "GHA007", "GHA009", "GHA011", "GHA012"} <= rules(r)
    sev = {f["rule_id"]: f["severity"] for f in r["findings"]}
    assert sev["GHA004"] == "High" and sev["GHA005"] == "High"  # PR head checkout + injection


def test_unpinned_base_image(tmp_path):
    write(tmp_path, "Dockerfile", "FROM python\nUSER a\nHEALTHCHECK CMD true\n")
    assert "DKR002" in rules(run_iac(tmp_path))


def test_clean_files_have_no_serious_findings(tmp_path):
    write(tmp_path, ".dockerignore", ".git\n")
    write(tmp_path, "Dockerfile", "FROM python:3.12-slim@sha256:" + "a" * 64 + "\nCOPY . .\nUSER app\nHEALTHCHECK CMD true\n")
    write(tmp_path, ".github/workflows/ci.yml", "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                                               "      - uses: actions/checkout@" + "b" * 40 + "\n        with:\n          persist-credentials: false\n      - run: echo hi\n")
    assert run_iac(tmp_path)["findings"] == []


def test_eol_depends_on_the_date(tmp_path):
    write(tmp_path, "Dockerfile", "FROM python:3.10-slim\nUSER app\nHEALTHCHECK CMD true\n")
    before = iac.run(str(tmp_path), set(), dt.date(2026, 6, 1))
    after = iac.run(str(tmp_path), set(), dt.date(2026, 12, 3))
    assert "DKR011" not in rules(before) and "DKR011" in rules(after)


def test_excluded_dirs_are_skipped(tmp_path):
    write(tmp_path, "node_modules/x/Dockerfile", "FROM python\n")
    assert run_iac(tmp_path)["files"] == []


# ---- adapter -------------------------------------------------------------------------------------
def test_adapter_on_real_report():
    res = ADAPTERS["secureflow-iac"].parse(load("secureflow_iac_real.json"), AdapterOptions())
    assert res.findings and all(f.category == "config" and f.scanner == "secureflow-iac" for f in res.findings)
    assert len({f.fingerprint for f in res.findings}) == len(res.findings)
    assert any(f.remediation for f in res.findings)


@pytest.mark.parametrize("bad", [[], {"tool": "other", "findings": []}, {"tool": "secureflow-iac"},
                                 {"tool": "secureflow-iac", "findings": [{"rule_id": "X"}]}])
def test_adapter_is_strict(bad):
    with pytest.raises(AdapterError):
        ADAPTERS["secureflow-iac"].parse(bad, AdapterOptions())


def test_fingerprint_survives_line_shift(tmp_path):
    write(tmp_path, "Dockerfile", "FROM python:3.12-slim\nENV API_TOKEN=abc\nUSER app\n")
    a = ADAPTERS["secureflow-iac"].parse(run_iac(tmp_path), AdapterOptions()).findings
    write(tmp_path, "Dockerfile", "# comment\n# comment\nFROM python:3.12-slim\nENV API_TOKEN=abc\nUSER app\n")
    b = ADAPTERS["secureflow-iac"].parse(run_iac(tmp_path), AdapterOptions()).findings
    assert {f.fingerprint for f in a} == {f.fingerprint for f in b}


# ---- through the API -----------------------------------------------------------------------------
def with_iac(report):
    return {**CLEAN, "secureflow-iac": report}


def test_iac_findings_flow_to_decision_and_dashboard_data(pipeline):
    r = pipeline.run(with_iac(load("secureflow_iac_real.json")))
    body = r.json()
    assert body["decision"] == "WARN"  # High EOL image => W1, nothing blocks
    assert body["summary"]["by_category"].get("config", 0) >= 3
    with SessionLocal() as db:
        f = db.query(Finding).filter(Finding.scanner == "secureflow-iac").first()
        assert f.category == "config" and f.remediation


def test_malformed_iac_report_is_an_error(pipeline):
    assert pipeline.run(with_iac({"tool": "secureflow-iac"})).json()["decision"] == "ERROR"


def test_scan_meta_is_stored(client, project):
    pid, headers = project
    body = {"ci_run_id": "9", "commit_sha": "abc1234", "branch": "main", "reports": [
        {"scanner": "bandit", "report": {"results": []}, "meta": {"duration_s": 1.5, "files_scanned": 12, "target": "app"}},
        {"scanner": "gitleaks", "report": []}]}
    assert client.post("/api/v1/ingest", json=body, headers=headers).json()["decision"] == "PASS"
    with SessionLocal() as db:
        m = db.query(ScanReport).filter_by(scanner="bandit").one().meta
    assert m == {"duration_s": 1.5, "files_scanned": 12, "target": "app"}


def test_scan_meta_rejects_unknown_keys(client, project):
    body = {"ci_run_id": "9", "commit_sha": "abc1234", "branch": "main",
            "reports": [{"scanner": "bandit", "report": {"results": []}, "meta": {"evil": "x"}}]}
    assert client.post("/api/v1/ingest", json=body, headers=project[1]).status_code == 422


# ---- orchestrator --------------------------------------------------------------------------------
def test_scan_no_upload_native_only(tmp_path, monkeypatch):
    write(tmp_path, "Dockerfile", "FROM python:3.12-slim\nUSER a\nHEALTHCHECK CMD true\n")
    out = tmp_path / "out"
    rc = scan.main(["--root", str(tmp_path), "--out", str(out), "--tools", "secureflow-iac", "--no-upload"])
    assert rc == 0 and (out / "secureflow-iac.json").is_file()
    meta = json.loads((out / "meta.json").read_text())
    assert meta["secureflow-iac"]["files_scanned"] == 1


def test_scan_unknown_tool_is_an_error(tmp_path):
    assert scan.main(["--root", str(tmp_path), "--tools", "nope", "--no-upload"]) == 2


def test_scan_trivy_defaults_to_safe_filesystem_mode(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(scan.shutil, "which", lambda binary: True)
    monkeypatch.setattr(scan, "version_of", lambda command: "test-version")
    def fake_run_tool(name, command, out_path, timeout, cwd=None):
        calls.append(command)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump({"SchemaVersion": 2, "Results": []}, fh)
        return True, 0.1, ""
    monkeypatch.setattr(scan, "run_tool", fake_run_tool)
    rc = scan.main(["--root", str(tmp_path), "--out", str(tmp_path / "o"), "--tools", "trivy", "--no-upload"])
    assert rc == 0
    assert calls and calls[0][:2] == ["trivy", "fs"]


def test_scan_never_reuses_a_stale_report(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "secureflow-iac.json").write_text('{"stale": true}')
    scan.main(["--root", str(tmp_path), "--out", str(out), "--tools", "secureflow-iac", "--no-upload"])
    assert json.loads((out / "secureflow-iac.json").read_text())["tool"] == "secureflow-iac"


def test_scan_upload_fail_closed_when_server_down(tmp_path, monkeypatch):
    write(tmp_path, "Dockerfile", "FROM python:3.12-slim\nUSER a\nHEALTHCHECK CMD true\n")
    monkeypatch.setenv("SECUREFLOW_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("SECUREFLOW_TOKEN", "sf_x")
    monkeypatch.setenv("GITHUB_SHA", "abc1234")
    monkeypatch.setenv("GITHUB_REF_NAME", "main")
    rc = scan.main(["--root", str(tmp_path), "--out", str(tmp_path / "o"), "--tools", "secureflow-iac"])
    assert rc == 2


def test_iac_only_request_does_not_pull_in_semgrep(tmp_path, monkeypatch):
    """`--tools secureflow-iac` must stay IaC-only even without Python code and without semgrep installed (CI runners)."""
    monkeypatch.setattr(scan.shutil, "which", lambda b: None)
    write(tmp_path, "Dockerfile", "FROM python:3.12-slim\nUSER a\nHEALTHCHECK CMD true\n")
    rc = scan.main(["--root", str(tmp_path), "--out", str(tmp_path / "out"), "--tools", "secureflow-iac", "--no-upload"])
    assert rc == 0
