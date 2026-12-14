# Changelog

## 1.2.0 — 2026-12-13

### AI advisor (per scan)
- Every run gets a ranked action plan (P1-P3, effort, share of risk, fix steps) and a proven **path to green**: the real policy is re-evaluated on the findings that would remain after each action.
- Deterministic, offline expert system by default. Optional local language model through Ollama, writing a structured explanation per top action (what, abuse, project impact, fix steps, verification, tip) as one small request each, with step progress (`AI_PROVIDER=ollama`, default `qwen2.5:3b`, Compose profile `ai`): no API key, no cloud. Writes summaries and tips and translates the plan (EN/FR/ES/AR, RTL for Arabic); only titles, severities, package names and counts are given to it; it cannot change priorities or the projected decision; any failure falls back to the expert plan. Generation runs in a background job in two small requests (summary, then top actions), so slow CPUs do not time out; the page polls and refreshes itself.
- Top actions are returned by the ingest API and printed in the CI log and GitHub step summary.

### Incident anticipation
- Explainable 0-100 incident-likelihood index with named factors, least-squares exposure projection (+7/+14/+30 days), SLA breach forecast, MITRE ATT&CK-mapped scenarios and early warnings.

### Business continuity
- Per-project criticality tier, RTO/RPO, business owner and review date; readiness score; RTO-timed incident playbooks; policy-alignment check by criticality; mapping to ISO 22301, ISO 27001 A.5.29/A.5.30 and NIST CSF RC.RP/RS.MA. Decision support, not certification.

### Any project, any language
- Technology inventory (languages, ecosystems, manifests) sent with each scan. Multi-language offline Semgrep rule pack (JS/TS, Java, Go, PHP, Ruby, C#). Python-only scanners are skipped when no Python exists and Semgrep becomes required instead (still fail-closed).
- Projects without CI: ZIP upload scan (size caps, zip-slip, symlink and zip-bomb protection, archive deleted after the scan). Server-side scans restricted to administrators and security officers.

### Interface
- New black/glow bento skin (pill navigation, hero glow, KPI tiles, sparklines, charts), public presentation page `/welcome`, live scan page.
- Migration `0004`.

### Fixes
- API docs disabled in production; `pip-audit` refuses unpinned requirements in server scans.

## 1.1.0 — 2026-12-03

### Interface
- Replaced the basic navigation bar with a responsive command-center shell and workspace sidebar.
- Added a burgundy/champagne visual system with dark and light themes.
- Added a responsive portfolio overview with live database-backed project and finding totals.
- Added a canvas-rendered, animated 3D-style security-orbit visual that requires no third-party runtime library.
- Restyled cards, tables, forms, tabs, decision states, severity labels, and authentication surfaces.
- Added reduced-motion support and a persistent theme preference.

### Platform hardening
- Production configuration now requires a 32-character `SECRET_KEY`, `COOKIE_SECURE=true`, an HTTPS `BASE_URL`, and an explicitly configured admin password of at least 16 characters.
- Kept the restrictive Content Security Policy; the redesigned interface does not rely on inline scripts, inline styles, or remote runtime assets.

### Verification
- 158 automated tests pass on SQLite.
- Python source compilation and JavaScript syntax checks pass.
- Docker build, PostgreSQL deployment, and a real GitHub Actions run remain deployment-environment checks.
