# SecureFlow

**A DevSecOps decision layer.** Your pipeline runs the scanners (Bandit, Semgrep, pip-audit, Gitleaks, Trivy, built-in IaC checks).
SecureFlow **normalises** their reports, **scores** the risk (R = S × C × E), applies a **versioned policy** and returns an explainable
**PASS / WARN / BLOCK** to the pipeline, which fails on BLOCK. On top of the decision it adds:

- **AI advisor**: ranked fixes per scan, a proven "path to green", a plain-language explanation of every top fix written by a **local language model** (what it is, how it can be abused, impact on your project, exact fix steps, how to verify; no API key, nothing leaves your machine).
- **Incident anticipation**: explainable incident-likelihood index, exposure forecast, SLA-breach alerts, MITRE ATT&CK scenarios.
- **Business continuity**: criticality, RTO/RPO, readiness score, generated incident playbooks, ISO 22301 / 27001 / NIST CSF mapping.
- **Any project, any language**: Python, JavaScript/TypeScript, Java, Go, PHP, Ruby, C#, Docker, GitHub Actions. With CI, or without (upload a ZIP).

> Fail-closed: a missing or invalid report, an unreachable API, a bad token → **ERROR** (exit 2). Never PASS.
> Secret values are never stored or displayed (fingerprint + location only) and never sent to any AI.

*ENSA Marrakech · PFS 2026-27 · Wiam Baba, Malika Elaantri · supervisor Pr. Wissam Abbass.*

Docs: [scanner](docs/SCANNER.md) · [architecture](docs/ARCHITECTURE.md) · [risk model](docs/RISK_MODEL.md) · [GRC](docs/GRC.md) · [operations](docs/OPERATIONS.md) · [web scanning](docs/WEB_SCANNING.md)

---

## 1. Quick start (Docker, recommended)

You need **Docker Desktop** and **Git**. About 4 GB of free disk (more with the AI model).

```bash
git clone https://github.com/wiiam8/secureflow.git
cd secureflow
cp .env.example .env        # Windows PowerShell: copy .env.example .env
```

Edit `.env` and set **three** values (never commit this file, it is git-ignored):

```
POSTGRES_PASSWORD=choose-a-password
SECRET_KEY=any-random-string-of-at-least-32-characters
ADMIN_PASSWORD=choose-an-admin-password
```

Start everything:

```bash
docker compose up -d --build
```

Open **http://localhost:8000** and sign in as `admin` with your `ADMIN_PASSWORD`.
(If you left it empty, a random one is printed once: `docker compose logs api | grep "First administrator"`.)

> After every `git pull` or new zip, run `docker compose up -d --build` again, otherwise the old image keeps running.

### Without Docker (SQLite, quickest for development)
```bash
./scripts/dev.sh            # Python 3.11+; Windows: use WSL
# -> http://localhost:8000   login: admin / ChangeMe-Admin-123
```

---

## 2. Turn on the AI (local model, no key)

The advisor works out of the box with its built-in **expert system** (deterministic, offline). To also get the language model (a full explanation per fix), add a local model with Ollama. It runs in Docker next to SecureFlow:

```bash
docker compose --profile ai up -d --build
docker compose exec ollama ollama pull qwen2.5:3b      # one time, about 2 GB
```

Then:

1. Open a project → a run → **AI recommendations**.
2. The status line must say **"Local model qwen2.5:3b ready"** (green dot).
3. Click **Generate with the local model**. It starts in the background and writes, for the executive summary and each of the top 4 actions: what the weakness is, how it can be abused, why it matters for *your* project (criticality, RTO/RPO), concrete fix steps, how to check it worked and how to avoid it next time. On a CPU this takes **one to a few minutes** (a banner shows progress and the page refreshes by itself). You can leave the page and come back.

Notes:
- Better quality: `AI_MODEL=qwen2.5:7b` in `.env` (needs about 8 GB RAM), then `docker compose exec ollama ollama pull qwen2.5:7b` and `docker compose up -d`.
- The model only adds text; the rule engine's own checklist stays visible next to it. **Priorities, scores and the BLOCK/WARN/PASS projection always come from the rule engine.**
- The model only receives titles, severities, package names and counts. Never code, secret values or file paths.
- Turn it off with `AI_PROVIDER=none` (expert-system plan only).

**Troubleshooting**

| Symptom | Fix |
|---|---|
| Status line is orange: "No local model server found" | `docker compose --profile ai up -d`, check `docker compose ps` shows `ollama` running |
| "model ... is missing" | `docker compose exec ollama ollama pull qwen2.5:3b` |
| Page looks old / no explanation box | You are running an old image: `docker compose --profile ai up -d --build` |
| "Partial answer" or "did not answer (TimeoutError)" | The CPU is slow: the first request loads the model into RAM. Try again, give Docker Desktop more CPUs/RAM (Settings → Resources), or use a smaller model |
| Explanations are vague or wrong | A 3B model is small; try `qwen2.5:7b`. The rule-engine plan is always correct and is what the decision uses |

---

## 3. Use it in 5 minutes

1. **New project** (name, repository URL, default branch).
2. Open the project → **Settings → Generate token** (shown once; copy it).
3. Scan something, three ways:

**a) From GitHub Actions (the real pipeline).** Push the contents of `demo-target/` (an intentionally vulnerable Flask app with fake secrets) to a new repository, then in that repo add the secrets `SECUREFLOW_URL` and `SECUREFLOW_TOKEN` (Settings → Secrets and variables → Actions). Push a commit: the workflow runs every scanner, uploads, and **fails with BLOCK**. Fix the issues and push again → PASS/WARN.

GitHub-hosted runners cannot reach `localhost`. Pick one: a **Cloudflare quick tunnel** (`docker compose --profile tunnel up -d`, then `docker compose logs tunnel | grep trycloudflare`, use that URL as `SECUREFLOW_URL` and `BASE_URL`), a VPS with HTTPS, or a self-hosted runner.

**b) From your machine, any folder, any language** (needs the scanners installed: `pip install bandit semgrep pip-audit`, optionally Gitleaks and Trivy):
```bash
export SECUREFLOW_URL=http://localhost:8000 SECUREFLOW_TOKEN=sf_xxx     # PowerShell: $env:SECUREFLOW_URL="..."
python scripts/secureflow_scan.py --root path/to/project --commit abc1234 --branch main
echo $?     # 0 PASS/WARN · 1 BLOCK · 2 ERROR
```
The script detects the languages, runs the applicable scanners (Bandit and pip-audit only when there is Python code, Semgrep rules for JS/TS, Java, Go, PHP, Ruby, C#), and prints the decision and the top AI actions.

**c) From the dashboard, no CI at all** (administrators and security officers): project → **Run security scan** → either a **GitHub repository** (public or private) or **Upload a project (ZIP)**. The `worker` container does the scan. See [docs/WEB_SCANNING.md](docs/WEB_SCANNING.md).

4. Open the run: decision and reasons, radar, scanners, **AI recommendations**, full report, SARIF, CSV, evidence JSON.
5. Open the project → **Resilience**: incident index, forecast, scenarios, continuity profile (criticality, RTO/RPO, owner) and playbooks.

### Roles

| Role | Can |
|---|---|
| **Administrator** | everything; users and project members |
| **Security officer** | all projects, tokens, policy, accept risks, server-side scans, continuity profile, run the AI model |
| **Developer** | only their projects; read advice; flag findings "In Review"; cannot accept risks or scan on the server |

### Policy
Settings tab, JSON, validated and versioned. Default: Critical blocks; High in secrets/dependencies blocks; High/Medium warns; `required_scanners: ["bandit","gitleaks"]` (a missing required scanner = ERROR). For a project without Python, Bandit and pip-audit are replaced by Semgrep automatically. Accepting a risk needs a justification and an expiry (max 90 days) and is never allowed for secrets.

---

## 4. Tests
```bash
pip install -r requirements-dev.txt
python -m pytest -q                       # 228 tests, SQLite
TEST_DATABASE_URL=postgresql://user:pw@host/emptydb python -m pytest -q   # same suite on PostgreSQL (drops tables!)
```
The repository's own workflow (`.github/workflows/ci.yml`) runs them and scans the repo with SecureFlow's scanner.

## 5. Configuration (`.env`)

| Variable | Meaning | Default |
|---|---|---|
| `POSTGRES_PASSWORD`, `SECRET_KEY`, `ADMIN_PASSWORD` | required secrets | none |
| `BASE_URL`, `COOKIE_SECURE`, `ENVIRONMENT` | public URL, HTTPS cookies, `production` hardens startup and hides API docs | local dev |
| `AI_PROVIDER` | `ollama` or `none` | `ollama` |
| `AI_MODEL` | local model name | `qwen2.5:3b` |
| `OLLAMA_URL` | model server | `http://ollama:11434` in Compose |
| `AI_SEND_PATHS` | also give file paths (never secret locations) to the model | `false` |
| `UPLOAD_DIR`, `MAX_UPLOAD_BYTES` | ZIP upload scans | `./uploads`, 50 MB |

## 6. Push this project to GitHub (maintainers)
```bash
git init -b main
git add .
git status                  # check that .env is NOT listed
git commit -m "SecureFlow v1.2"
git remote add origin https://github.com/wiiam8/secureflow.git
git push -u origin main
```
Never commit `.env`, tokens or real secrets. The `demo-target/` folder contains **fake** secrets on purpose.

---

## 6. Honest status: read before presenting

**Verified in the build environment:** 194 tests pass on SQLite **and** PostgreSQL 16; Alembic `0001 ⇄ 0002 ⇄ base` on PostgreSQL;
a live server driven by the real scanner on the demo app with **real** Bandit 1.9.4, Semgrep, pip-audit 2.10.1 (live PyPI advisories) and Gitleaks 8.18.4
(BLOCK, wrong token → exit 2, explicit missing tool → exit 2, replay → same decision); every page rendered in headless Chromium, light and dark, with no console or CSP errors.

**Not verified (could not be run there), so test these first:**
- `docker compose up` and the **Docker image build**: the sandbox's Docker daemon could not reach Docker Hub, so nothing was pulled or built. The compose files pass `docker compose config` only.
- `docker-compose.prod.yml` + Caddy HTTPS (needs a real domain).
- The GitHub Actions workflows on real GitHub runners (YAML is valid; tool versions and the Gitleaks URL to be confirmed).
- **Trivy**: adapter tested only on a hand-written sample; no real image scan was run.
- Semgrep community packs (`--semgrep-config p/python`): only the bundled rules were run.
- Visual design was checked at desktop width (1280/1440 px) only; mobile layout was not reviewed on a device.

**Known limitations (good material for the report's "perspectives"):**
- Same issue reported by two scanners (e.g. Bandit and Semgrep on `shell=True`) appears as two findings; no cross-scanner dedup.
- pip-audit/Gitleaks give no severity, so it comes from the policy (default High).
- The native IaC analyzer is line/indent based, not a full parser.
- Login rate limit is in-memory, per process (run one worker). Local accounts only (no SSO). Sessions are signed cookies (8 h).
- Python + Docker + GitHub Actions only (the agreed scope).

## Status of the v1.2 features

**Verified:** 230 automated tests (SQLite); migration 0004 up and down; the scan script on a mixed-language project with real Bandit, Semgrep and pip-audit; the multi-language Semgrep rules (24 findings, 0 errors); archive safety (zip-slip, symlinks, zip bombs, size caps); all pages rendered in headless Chromium, light and dark, with no console or CSP errors.

**Not verified in the build sandbox (test these on your machine):** the live local language model (tested with a stand-in only; quality of the written explanations depends on the model), Docker build and compose, a real GitHub Actions run, Trivy and Gitleaks execution, HTTPS via Caddy, mobile layout.

**Scope note:** multi-language scanning, ZIP-upload scanning and server-side scanning extend the original "Python + Docker + GitHub Actions, scanners only in CI" scope. They are optional extensions, restricted to administrators and security officers, and documented as such.

**Perspectives:** cross-scanner de-duplication, a larger local model or fine-tuned model for remediation text, ML trained on the scan history for the incident index, SSO, per-language IaC analyzers (Kubernetes, Terraform), automatic fix pull requests.
