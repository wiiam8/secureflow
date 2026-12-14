"""Web layer for advisor / resilience / upload scan: access control, CSRF, CSP cleanliness, archive safety."""
import io
import re
import zipfile

import pytest

from app.config import settings
from app.database import SessionLocal
from app.models import Project, WebScanJob
from app.services import archive
from tests.conftest import make_user
from tests.test_web import populated, token, web_login  # noqa: F401


def zip_bytes(files: dict[str, bytes], extra=None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
        if extra:
            extra(z)
    return buf.getvalue()


def test_new_pages_render_and_are_csp_clean(populated):
    for p in ["/", "/runs/1/advisor", "/runs/1/advisor.json", "/projects/1/outlook", "/projects/1/scan", "/welcome"]:
        r = populated.get(p)
        assert r.status_code == 200, p
        if p.endswith(".json"):
            assert r.json()["plan"]["actions"]
            continue
        h = r.text
        assert " style=" not in h and "<style" not in h and "onclick=" not in h, p
    assert "Prioritised actions" in populated.get("/runs/1/advisor").text
    assert "Incident-likelihood index" in populated.get("/projects/1/outlook").text


def test_welcome_is_public_and_login_page_mentions_it(client):
    assert client.get("/welcome").status_code == 200
    assert "/welcome" in client.get("/login").text


def test_continuity_profile_is_privileged_only_and_validated(populated, client):
    t = token(client, "/projects/1/outlook")
    r = client.post("/projects/1/continuity", data={"csrf_token": t, "criticality": 4, "rto_hours": 2, "rpo_hours": 1, "business_owner": "Dr X", "reviewed": "1"})
    assert r.status_code == 303
    with SessionLocal() as db:
        p = db.get(Project, 1)
        assert (p.criticality, p.rto_hours, p.rpo_hours, p.business_owner) == (4, 2, 1, "Dr X") and p.bcp_reviewed_at
    bad = client.post("/projects/1/continuity", data={"csrf_token": t, "criticality": 9, "rto_hours": 0, "rpo_hours": 1})
    assert bad.status_code == 303
    with SessionLocal() as db:
        assert db.get(Project, 1).criticality == 4
    assert client.post("/projects/1/continuity", data={"criticality": 1}).status_code == 403  # no CSRF


def test_developer_cannot_scan_or_edit_continuity_or_call_llm(populated, client):
    make_user("dev", "developer")
    with SessionLocal() as db:
        from app.models import ProjectMember, User
        uid = db.query(User).filter_by(username="dev").one().id
        db.add(ProjectMember(project_id=1, user_id=uid))
        db.commit()
    t = token(client, "/")
    client.post("/logout", data={"csrf_token": t})
    web_login(client, "dev", "Password-12345")
    assert client.get("/runs/1/advisor").status_code == 200  # can read advice for own project
    assert "Regenerate" not in client.get("/runs/1/advisor").text and "Refresh plan" not in client.get("/runs/1/advisor").text
    t = token(client, "/projects/1/outlook")
    assert client.get("/projects/1/scan").status_code == 403
    assert client.post("/projects/1/continuity", data={"csrf_token": t, "criticality": 4}).status_code == 403
    assert client.post("/runs/1/advisor", data={"csrf_token": t}).status_code == 403
    z = zip_bytes({"a.py": b"print(1)"})
    assert client.post("/projects/1/scan/upload", data={"csrf_token": t}, files={"project_zip": ("p.zip", z)}).status_code == 403


def test_upload_queues_job_and_stores_no_original_path(populated, client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path / "up"))
    t = token(client, "/projects/1/scan")
    z = zip_bytes({"src/app.js": b"eval(x)"})
    r = client.post("/projects/1/scan/upload", data={"csrf_token": t}, files={"project_zip": ("../../evil name.zip", z, "application/zip")})
    assert r.status_code == 303, r.text[:200]
    with SessionLocal() as db:
        job = db.query(WebScanJob).one()
        assert job.source == "upload" and job.archive_name == "evil name.zip" and job.repository_url.startswith("upload:")
    assert len(list((tmp_path / "up").iterdir())) == 1
    notzip = client.post("/projects/1/scan/upload", data={"csrf_token": t}, files={"project_zip": ("x.zip", b"hello world", "application/zip")})
    assert notzip.status_code == 422
    assert client.post("/projects/1/scan/upload", data={"csrf_token": t}, files={"project_zip": ("x.txt", z)}).status_code == 422


# ---- archive safety ----------------------------------------------------------------------------
@pytest.fixture
def up(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path / "up"))
    return tmp_path


def store(data: bytes) -> str:
    aid = archive.new_archive_id()
    archive.save_stream(iter([data]), aid)
    return aid


def test_extract_ok(up):
    n = archive.safe_extract(store(zip_bytes({"a/b.py": b"x=1", "c.js": b"1"})), str(up / "out"))
    assert n == 2 and (up / "out/a/b.py").read_text() == "x=1"


@pytest.mark.parametrize("name", ["../evil.py", "/etc/passwd", "a/../../evil", "C:/x.py"])
def test_extract_rejects_unsafe_paths(up, name):
    with pytest.raises(archive.ArchiveError):
        archive.safe_extract(store(zip_bytes({name: b"x"})), str(up / "out"))
    assert not (up / "evil.py").exists()


def test_extract_rejects_symlink(up):
    def add_link(z):
        zi = zipfile.ZipInfo("link")
        zi.create_system = 3
        zi.external_attr = (0o120777) << 16
        z.writestr(zi, "/etc/passwd")
    with pytest.raises(archive.ArchiveError):
        archive.safe_extract(store(zip_bytes({"a.py": b"1"}, add_link)), str(up / "out"))


def test_extract_limits_and_cleanup(up, monkeypatch):
    monkeypatch.setattr(settings, "max_unpacked_files", 2)
    with pytest.raises(archive.ArchiveError):
        archive.safe_extract(store(zip_bytes({f"{i}.py": b"1" for i in range(5)})), str(up / "o1"))
    monkeypatch.setattr(settings, "max_unpacked_files", 100)
    monkeypatch.setattr(settings, "max_unpacked_bytes", 100)
    with pytest.raises(archive.ArchiveError):
        archive.safe_extract(store(zip_bytes({"big.txt": b"0" * 5000})), str(up / "o2"))
    monkeypatch.setattr(settings, "max_upload_bytes", 10)
    with pytest.raises(archive.ArchiveError):
        store(zip_bytes({"a": b"1" * 100}))
    aid = archive.new_archive_id()
    with pytest.raises(archive.ArchiveError):
        archive.save_stream(iter([b"not a zip"]), aid)
    assert not archive.archive_path(aid).exists()  # failed uploads leave nothing behind
    with pytest.raises(archive.ArchiveError):
        archive.archive_path("../../etc/passwd")


def test_advisor_page_shows_ai_explanation_and_has_no_language_picker(populated):
    from app.models import Advisory
    with SessionLocal() as db:
        adv = db.query(Advisory).filter_by(run_id=1).first()
        if adv is None:
            populated.get("/runs/1/advisor")
            adv = db.query(Advisory).filter_by(run_id=1).one()
        first = adv.content["actions"][0]
        adv.content = {**adv.content, "explanations": {first["id"]: {
            "explanation": "Plain explanation XYZ.", "abuse": "Abuse path.", "impact": "Impact here.",
            "fix": ["Do step one", "Do step two"], "verify": "Re-run the pipeline.", "tip": "Pin versions."}}}
        db.commit()
    h = populated.get("/runs/1/advisor").text
    assert "Plain explanation XYZ." in h and "Do step two" in h and "AI explanation" in h
    assert "Generate with the local model" in h and 'name="lang"' not in h and "rtl" not in h
