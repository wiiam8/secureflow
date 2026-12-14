"""Single-purpose worker for on-demand GitHub scans. It never executes repository code."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from sqlalchemy import select

from app.config import settings
from app.database import SessionLocal
from app.models import WebScanJob, utcnow
from app.schemas import ClientError, IngestPayload, Inventory, ReportIn, ScanMeta
from app.services import archive
from app.services.github_repos import decrypt_github_token, normalize_github_url, validate_branch
from app.services.ingest import process_ingest
from app.models import Project

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "scripts" / "secureflow_scan.py"
POLL_SECONDS = 3
CLONE_TIMEOUT = 300
SCAN_TIMEOUT = 5400
GITLEAKS_DROP = {"Secret", "Match", "Author", "Email", "Message", "Date"}


def _sanitize_gitleaks(report: object, project_id: int) -> object:
    """Remove secret material and create a stable, project-scoped HMAC fingerprint."""
    if not isinstance(report, list):
        return report
    key = hmac.new(settings.secret_key.encode(), f"secureflow-web-gitleaks:{project_id}".encode(), hashlib.sha256).digest()
    clean = []
    for item in report:
        if not isinstance(item, dict):
            clean.append(item)
            continue
        secret = str(item.get("Secret") or "")
        safe = {k: v for k, v in item.items() if k not in GITLEAKS_DROP}
        if secret:
            safe["SecretFingerprint"] = hmac.new(key, secret.encode(), hashlib.sha256).hexdigest()[:16]
        clean.append(safe)
    return clean


def claim_job() -> int | None:
    with SessionLocal() as db:
        q = select(WebScanJob).where(WebScanJob.status == "queued").order_by(WebScanJob.created_at, WebScanJob.id).limit(1)
        try:
            job = db.scalar(q.with_for_update(skip_locked=True, of=WebScanJob))
        except Exception:
            job = db.scalar(q)
        if job is None:
            return None
        job.status = "cloning"
        job.progress = 5
        job.message = "Preparing an isolated checkout"
        job.started_at = utcnow()
        db.commit()
        return job.id


def _set_job(job_id: int, **values) -> None:
    with SessionLocal() as db:
        job = db.get(WebScanJob, job_id)
        if job is None:
            return
        for key, value in values.items():
            setattr(job, key, value)
        db.commit()


def _clone(repository_url: str, branch_name: str, destination: str, token: str | None) -> str:
    repo_url = normalize_github_url(repository_url)
    branch = validate_branch(branch_name)
    env = os.environ.copy()
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "https"})
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
        env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
    cmd = ["git", "clone", "--depth", "1", "--single-branch", "--no-recurse-submodules", "--branch", branch, "--", repo_url, destination]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=CLONE_TIMEOUT)
    if proc.returncode:
        # Never persist or display raw Git output: it can contain sensitive remote details.
        raise RuntimeError("Repository checkout failed. Check the URL, branch, and read-only GitHub token permissions.")
    rev = subprocess.run(["git", "-C", destination, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=20)
    if rev.returncode or len(rev.stdout.strip()) not in (40, 64):
        raise RuntimeError("Could not determine the checked-out commit.")
    return rev.stdout.strip()


def _run_scan(job_id: int) -> None:
    with SessionLocal() as db:
        job = db.get(WebScanJob, job_id)
        if job is None:
            return
        # Copy only the encrypted value; the raw credential exists only in this worker's memory.
        encrypted = job.private_token_enc
        project_id = job.project_id
        repo_url = job.repository_url
        branch = job.branch
        source = job.source
        archive_name = job.archive_name
        upload_digest = job.commit_sha

    with tempfile.TemporaryDirectory(prefix=f"secureflow-scan-{job_id}-") as work:
        checkout = os.path.join(work, "repository")
        output = os.path.join(work, "reports")
        os.makedirs(output, mode=0o700)
        if source == "upload":
            archive_id = repo_url.removeprefix("upload:")
            try:
                _set_job(job_id, status="cloning", progress=10, message="Unpacking the uploaded archive safely")
                archive.safe_extract(archive_id, checkout)
                commit = upload_digest
            except archive.ArchiveError as exc:
                raise RuntimeError(str(exc)) from exc
            finally:
                archive.delete_archive(archive_id)  # the uploaded file never outlives the scan
            repo_url = f"upload:{archive_name}"
        else:
            token = decrypt_github_token(encrypted)
            try:
                commit = _clone(repo_url, branch, checkout, token)
            finally:
                token = None
                _set_job(job_id, private_token_enc=None)

        _set_job(job_id, status="scanning", progress=25, message="Repository checked out; running all available scanners", commit_sha=commit)
        cmd = ["python", str(SCANNER), "--root", checkout, "--out", output, "--no-upload", "--web-scan", "--timeout", "900"]
        try:
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=SCAN_TIMEOUT)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Security scan exceeded the maximum execution time.") from exc
        meta_path = os.path.join(output, "meta.json")
        try:
            with open(meta_path, encoding="utf-8") as fh:
                metas = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("Scanner metadata was missing or invalid.") from exc
        client_errors = [ClientError(**item) for item in metas.pop("_client_errors", [])]
        raw_inventory = metas.pop("_inventory", None)
        try:
            inventory = Inventory(**raw_inventory) if isinstance(raw_inventory, dict) else None
        except Exception:  # noqa: BLE001 - inventory is advisory
            inventory = None
        if proc.returncode != 0 and not client_errors:
            client_errors.append(ClientError(scanner="scanner-orchestrator", error="Scanner orchestration returned a failure code."))

        reports = []
        for name in ("bandit", "semgrep", "pip-audit", "gitleaks", "trivy", "secureflow-iac"):
            path = os.path.join(output, f"{name}.json")
            if not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"The {name} report was invalid.") from exc
            if name == "gitleaks":
                raw = _sanitize_gitleaks(raw, project_id)
                # Replace the raw report immediately; the workspace itself is also tmpfs-backed.
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(raw, fh)
            meta = metas.get(name) or {}
            reports.append(ReportIn(
                scanner=name, version=str(meta.get("version") or "")[:50], report=raw,
                meta=ScanMeta(**{k: v for k, v in meta.items() if k in ScanMeta.model_fields}),
            ))
        if not reports and not client_errors:
            client_errors.append(ClientError(scanner="scanner-orchestrator", error="No scanner reports were generated."))

        with SessionLocal() as db:
            job = db.get(WebScanJob, job_id)
            project = db.get(Project, project_id)
            if job is None or project is None:
                raise RuntimeError("Scan job or project no longer exists.")
            payload = IngestPayload(
                ci_provider="secureflow-web",
                ci_run_id=f"webscan-{job_id}",
                ci_run_attempt=1,
                commit_sha=commit,
                branch=branch,
                event="manual",
                repository=repo_url,
                reports=reports,
                client_errors=client_errors,
                inventory=inventory,
            )
            outcome = process_ingest(db, project, None, payload)
            job.status = "completed"
            job.progress = 100
            job.message = f"Assessment completed: {outcome.decision.result}"
            job.run_id = outcome.run.id
            job.commit_sha = commit
            job.finished_at = utcnow()
            job.error = ""
            db.commit()


def main() -> None:
    if not SCANNER.is_file():
        raise SystemExit(f"Scanner script not found: {SCANNER}")
    with SessionLocal() as db:
        interrupted = list(db.scalars(select(WebScanJob).where(WebScanJob.status.in_(("cloning", "scanning")))))
        for job in interrupted:
            job.status = "failed"
            job.progress = 100
            job.message = "Worker restarted before the assessment completed"
            job.error = "The scan worker restarted. Submit the assessment again."
            job.private_token_enc = None
            job.finished_at = utcnow()
        db.commit()
    print("[secureflow-worker] waiting for repository scan jobs", flush=True)
    while True:
        job_id = claim_job()
        if job_id is None:
            time.sleep(POLL_SECONDS)
            continue
        try:
            print(f"[secureflow-worker] processing job {job_id}", flush=True)
            _run_scan(job_id)
            print(f"[secureflow-worker] completed job {job_id}", flush=True)
        except Exception as exc:  # job failure is visible to the requesting user; worker stays alive
            safe_error = str(exc)[:1000] if isinstance(exc, (RuntimeError, ValueError)) else f"Internal worker error ({type(exc).__name__})."
            _set_job(job_id, status="failed", progress=100, message="Security assessment failed", error=safe_error, finished_at=utcnow(), private_token_enc=None)
            print(f"[secureflow-worker] job {job_id} failed: {type(exc).__name__}", flush=True)


if __name__ == "__main__":
    main()
