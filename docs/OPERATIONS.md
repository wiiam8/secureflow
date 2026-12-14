# Operating SecureFlow

## Production checklist
1. Copy `.env.example` to `.env`; set strong `POSTGRES_PASSWORD`, `SECRET_KEY` (`python -c "import secrets; print(secrets.token_urlsafe(32))"`),
   `ENVIRONMENT=production`, `SECUREFLOW_DOMAIN`. Leave `ADMIN_PASSWORD` empty to get a random one printed once in the logs.
2. DNS: point `SECUREFLOW_DOMAIN` at the host; open ports 80 and 443.
3. `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build`
   (Caddy gets the HTTPS certificate automatically; the API is not published on the host.)
4. Sign in, **change the admin password**, create projects and tokens, add `SECUREFLOW_URL` and `SECUREFLOW_TOKEN` to each repository's Actions secrets.

In `ENVIRONMENT=production` the app refuses to start with the default `SECRET_KEY`, `COOKIE_SECURE=false`, or an example admin password.
HSTS is sent when `COOKIE_SECURE=true`.

> The production overlay and the Docker image build could not be run in the build sandbox (no registry access). Run steps 3-4 once before the defense.

## Backups and restore
```bash
docker compose exec -T db pg_dump -U secureflow secureflow | gzip > secureflow-$(date +%F).sql.gz
gunzip -c secureflow-2026-12-10.sql.gz | docker compose exec -T db psql -U secureflow secureflow
```
Back up before every upgrade. The database holds findings, decisions, policy versions and the audit trail (no secret values, no raw reports).

## Upgrade
`git pull && docker compose up -d --build` : the entrypoint runs `alembic upgrade head` (current head: `0002`).

## Tokens
Rotate by generating a new token in *Settings*, updating the repository secret, then revoking the old one. A revoked or wrong token makes the pipeline fail with `ERROR` (fail-closed).

## Scaling notes
The login rate limiter is in memory: run one worker (default) or put a limiter in front. Sessions are signed cookies (8 h).
