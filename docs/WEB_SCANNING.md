# On-demand GitHub repository scanning

SecureFlow supports authenticated, user-initiated scans of repositories hosted on `github.com`.
The web interface queues a durable `web_scan_jobs` record; a separate worker performs checkout and scanning. Existing CI/CD report ingestion remains available and uses the same normalization, finding reconciliation, risk scoring, policy evaluation, and report pages.

## Start the stack

Build and start **all** services (not only `api`, because the worker is a separate service):

```powershell
docker compose up -d --build
```

The API applies Alembic migrations at startup. The worker waits for the API health check before starting. Check worker logs with:

```powershell
docker compose logs -f worker
```

## Submit a scan

1. Sign in to SecureFlow and open an existing project.
2. Select **Scan GitHub repository**.
3. Enter `https://github.com/owner/repository`, the branch, and submit.
4. For a private repository, supply a fine-grained GitHub PAT with **Contents: Read-only** access to that repository. Public repositories need no token.
5. The scan page polls the worker status and links to the normal SecureFlow run and report pages when finished.

The token is encrypted in the database while queued using a key derived from `SECRET_KEY`, passed to Git only for checkout, and cleared from the job as soon as checkout finishes. Keep `SECRET_KEY` stable while private-repository jobs are queued. Never place tokens in repository URLs. The worker's checkout and raw Gitleaks report live in a RAM-backed temporary filesystem; Gitleaks output is HMAC-fingerprinted and redacted before ingestion, and secret values are not persisted in the database or worker logs.

## Scanner coverage

The worker runs the existing scanner orchestrator against the checked-out tree:

- Bandit: Python source analysis
- Semgrep: bundled static-analysis rules
- Gitleaks: secrets in the checked-out tree and shallow Git history (depth 1)
- pip-audit: Python requirements files
- Trivy filesystem mode: dependency vulnerability inspection without building or running an untrusted image
- SecureFlow IaC: Dockerfile, Compose, and GitHub Actions configuration checks

Trivy image scanning remains available to CI callers that provide `--image`. The web scanner deliberately does not build images or execute Dockerfiles from submitted repositories.

## Operational and security notes

- Only HTTPS URLs on `github.com` are accepted; SSH URLs, arbitrary hosts, ports, URL credentials, and query strings are rejected.
- Private repository credentials are never included in URLs, logs, or reports. Use a narrowly scoped read-only PAT and revoke it if exposed.
- The worker uses a shallow clone, no submodules, a bounded checkout timeout, scanner timeouts, a RAM-backed 2 GiB temporary workspace, and container CPU/memory/PID limits. Each user may have at most two scans queued or running.
- Repository content is treated as untrusted input. The worker does not run project scripts or start project containers.
- The worker is intentionally a single service instance in the supplied Compose configuration. If scaling it, retain row-lock-based job claiming and configure resource/network isolation per worker.
- For production, apply outbound network controls at the host/container network layer, keep Docker and scanner images patched, use HTTPS for the dashboard, and consider a GitHub App installation flow instead of user-supplied PATs.
- Scanner coverage depends on the ecosystems and manifest formats supported by the included scanners. A missing or failed scanner must not be interpreted as a clean scan.
