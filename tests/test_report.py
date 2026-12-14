"""Detailed report, SARIF/CSV exports, theme assets and CSP-safety of the new front end."""
import csv
import io
import json
import re

import pytest

from app.models import Finding
from app.services.report import _csv_safe, remediation_for
from tests.conftest import CLEAN, load, make_user
from tests.test_web import leak, populated, web_login  # noqa: F401


def test_report_page_has_every_section(populated):
    html = populated.get("/runs/1/report").text
    for s in ("Executive summary", "Scan coverage", "Analysis", "Findings in detail", "Policy applied", "Control mapping", "How to fix"):
        assert s in html, s
    assert "BLOCK" in html and "Print / Save as PDF" in html
    assert "7c9e2f41ab8d03e65f1a9b4c7d2e8f30" not in html  # the secret value never reaches the report
    assert " style=" not in html and "onclick=" not in html


def test_report_gives_actionable_fixes(populated):
    html = populated.get("/runs/1/report").text
    assert "Upgrade " in html  # dependency with a known fixed version
    assert "revoke and rotate" in html.lower()  # secret


def test_sarif_is_valid_and_secret_free(populated):
    r = populated.get("/runs/1/report.sarif")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    s = r.json()
    assert s["version"] == "2.1.0" and s["runs"][0]["tool"]["driver"]["name"] == "SecureFlow"
    res = s["runs"][0]["results"]
    assert res and all(x["ruleId"] and x["level"] in ("error", "warning", "note") and x["partialFingerprints"] for x in res)
    assert "7c9e2f41ab8d03e65f1a9b4c7d2e8f30" not in r.text


def test_csv_export_and_formula_injection_guard(populated):
    r = populated.get("/runs/1/findings.csv")
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][0] == "severity" and len(rows) > 5
    assert _csv_safe("=cmd|' /C calc'!A0").startswith("'") and _csv_safe("+1").startswith("'") and _csv_safe("ok") == "ok"


def test_exports_are_audited(populated):
    populated.get("/runs/1/report.sarif")
    populated.get("/runs/1/findings.csv")
    page = populated.get("/projects/1/audit").text
    assert "report.exported" in page


def test_report_respects_project_membership(client, pipeline):
    pipeline.run(CLEAN)
    make_user("dev1", "developer", "Dev-Password-12345")
    web_login(client, "dev1", "Dev-Password-12345")
    assert client.get("/runs/1/report").status_code == 404
    assert client.get("/runs/1/report.sarif").status_code == 404
    assert client.get("/runs/1/findings.csv").status_code == 404


def test_report_requires_login(client):
    assert client.get("/runs/1/report", follow_redirects=False).status_code == 303


def test_remediation_fallbacks():
    f = Finding(category="dependency", component="flask==2.0.1", installed_version="2.0.1", fixed_version="2.3.2", rule_id="X", remediation="")
    assert "Upgrade flask from 2.0.1 to 2.3.2" in remediation_for(f)
    f.fixed_version = None
    assert "No fixed version" in remediation_for(f)
    f2 = Finding(category="code", rule_id="B602", remediation="")
    assert "shell=True" in remediation_for(f2)
    f3 = Finding(category="code", rule_id="secureflow.python.eval-exec", remediation="")
    assert "eval" in remediation_for(f3)


def test_native_remediation_wins():
    f = Finding(category="config", rule_id="DKR001", remediation="Add USER.")
    assert remediation_for(f) == "Add USER."


def test_orbit_data_and_theme_assets(populated):
    html = populated.get("/runs/1").text
    m = re.search(r'id="scene-data">(.*?)</script>', html, re.S)
    data = json.loads(m.group(1))
    assert data["decision"] == "BLOCK" and data["nodes"] and {"id", "t", "s", "r", "c"} <= set(data["nodes"][0])
    assert "7c9e2f41ab8d03e65f1a9b4c7d2e8f30" not in m.group(1)
    for path in ("/static/js/theme.js", "/static/js/scene.js", "/static/js/app.js", "/static/css/theme.css",
                 "/static/fonts/inter-latin-400-normal.woff2", "/static/fonts/cormorant-garamond-latin-700-normal.woff2"):
        assert populated.get(path).status_code == 200, path


def test_theme_toggle_present_on_login_and_app(populated, client):
    assert "data-theme-toggle" in populated.get("/").text
    populated.post("/logout", data={"csrf_token": re.search(r'name="csrf_token" value="([^"]+)"', populated.get("/").text).group(1)})
    login = populated.get("/login").text
    assert "data-theme-toggle" in login and "login-scene" in login


def test_all_pages_are_csp_clean_with_new_theme(populated):
    csp = populated.get("/").headers["content-security-policy"]
    assert "'unsafe-inline'" not in csp and "script-src 'self'" in csp
    for p in ["/", "/projects/1", "/runs/1", "/runs/1/report", "/findings/1", "/projects/1/settings"]:
        h = populated.get(p).text
        assert " style=" not in h and "<style" not in h and "onclick=" not in h and "javascript:" not in h, p
