# SecureFlow scanner

`scripts/secureflow_scan.py` is the one command a pipeline runs. It scans the **whole repository**, uploads every
report to SecureFlow and exits with the decision. It runs **in CI** (never on the SecureFlow backend) and is plain
Python standard library, so it needs no install.

```bash
python scripts/secureflow_scan.py                       # scan everything found, upload, exit 0/1/2
python scripts/secureflow_scan.py --no-upload           # scan only; reports stay in .secureflow/
python scripts/secureflow_scan.py --tools bandit,gitleaks,secureflow-iac --exclude tests
python scripts/secureflow_scan.py --image myapp:ci      # also run Trivy on a built image
```

| Tool | What it covers | Needs |
|---|---|---|
| `bandit` | Python code (whole tree) | `pip install bandit` |
| `semgrep` | Python/Flask rules bundled in `scripts/secureflow-semgrep-rules.yml` (work offline); add packs with `--semgrep-config p/python` | `pip install semgrep` |
| `pip-audit` | every `requirements*.txt` found | `pip install pip-audit` (uses the PyPI advisory API) |
| `gitleaks` | secrets in files and git history (`--redact`) | the Gitleaks binary |
| `trivy` | container image (only with `--image`) | the Trivy binary + a built image |
| `secureflow-iac` | **native**: Dockerfile, docker-compose, GitHub Actions workflows | nothing |

Behaviour that matters:
- **Fail-closed.** A tool that is installed but crashes or writes no valid report is reported to the server, which answers `ERROR` (exit 2). A tool that is simply not installed is skipped with a notice; if your policy *requires* it, the server answers `ERROR` ("required scanner report is missing"). `--tools x` makes `x` mandatory.
- **No secrets leave the runner.** Gitleaks runs with `--redact`; the CI client also drops `Secret`, `Match`, `Author`, `Email`, `Message`, `Date` and replaces the secret by a keyed hash. The native analyzer reports variable *names* only.
- **Relative paths.** Tools run from the repository root, so findings carry `app/main.py:16`, never a runner path; fingerprints are stable across machines.
- **Stale reports are never reused** (the output folder is cleaned per tool).
- Each report carries how it ran (duration, files scanned, target); this appears in the dashboard and in the report page.

## Native IaC analyzer (`scripts/secureflow_iac.py`)

Stdlib-only, deterministic, no network. Category `config`. Severities below are the defaults; some depend on context.

**Dockerfile**: `DKR001` runs as root (Medium) · `DKR002` unpinned base image (Medium) · `DKR003` ADD remote URL (Medium) / ADD instead of COPY (Low) ·
`DKR004` `curl | sh` (Medium) · `DKR005` hardcoded secret in ENV/ARG (High) · `DKR007` no HEALTHCHECK (Info) · `DKR009` SSH port exposed (Medium) ·
`DKR010` `--trusted-host` (Medium) · `DKR011` **end-of-life base image** (High; Python, Debian, Ubuntu, Node, checked against today's date) ·
`DKR012` `chmod 777` (Medium) · `DKR013` sudo (Low) · `DKR014` `COPY . .` without `.dockerignore` (Low).

**docker-compose**: `DKR101` privileged (High) · `DKR102` host network/PID/IPC (Medium) · `DKR103` Docker socket mounted (High) ·
`DKR104` SYS_ADMIN/ALL capabilities (High) · `DKR105` seccomp/AppArmor unconfined (High) · `DKR106` unpinned image (Low) ·
`DKR107` hardcoded secret in environment (High) · `DKR108` database port published on all interfaces (Medium).

**GitHub Actions**: `GHA001` action not pinned to a commit SHA (Medium; Low for `actions/*`, `github/*`) · `GHA002` no `permissions:` block (Medium) ·
`GHA003` `write-all` (High) · `GHA004` `pull_request_target` (Medium; High when it checks out PR code) · `GHA005` **script injection** via
`github.head_ref` / PR title / body / commit message in a `run:` step (High) · `GHA006` `curl | sh` (Medium) · `GHA007` secret echoed (High) ·
`GHA009` self-hosted runner (Medium on PR triggers) · `GHA010` unsecure commands re-enabled (High) · `GHA011` hardcoded secret in env (High) ·
`GHA012` checkout keeps the token (Low).

Limits, stated honestly: the checks are line/indent based (no full YAML or Dockerfile parser), so exotic formatting can hide a finding
(false negatives are possible; we prefer that to guessing). It does not replace Trivy/Checkov for deep IaC coverage.
