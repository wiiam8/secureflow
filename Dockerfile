FROM python:3.12-slim

ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.77.0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 TRIVY_CACHE_DIR=/tmp/trivy-cache HOME=/tmp/secureflow-home SEMGREP_SEND_METRICS=off
WORKDIR /srv

RUN apt-get update \
 && apt-get install -y --no-install-recommends git curl ca-certificates tar gzip \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install -r requirements.txt \
 && pip install 'bandit>=1.7,<2' 'semgrep>=1.90,<2' 'pip-audit>=2.7,<3'

RUN set -eu; \
 arch="$(dpkg --print-architecture)"; \
 case "$arch" in amd64) garch="linux_x64"; tarch="Linux-64bit" ;; arm64) garch="linux_arm64"; tarch="Linux-ARM64" ;; *) echo "Unsupported architecture: $arch"; exit 1 ;; esac; \
 gfile="gitleaks_${GITLEAKS_VERSION}_${garch}.tar.gz"; \
 curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${gfile}" -o /tmp/gitleaks.tar.gz; \
 curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" -o /tmp/gitleaks_checksums.txt; \
 grep "${gfile}$" /tmp/gitleaks_checksums.txt | sed "s|${gfile}$|/tmp/gitleaks.tar.gz|" | sha256sum -c -; \
 tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks; \
 tfile="trivy_${TRIVY_VERSION}_${tarch}.tar.gz"; \
 curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${tfile}" -o /tmp/trivy.tar.gz; \
 curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" -o /tmp/trivy_checksums.txt; \
 grep "${tfile}$" /tmp/trivy_checksums.txt | sed "s|${tfile}$|/tmp/trivy.tar.gz|" | sha256sum -c -; \
 tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
 chmod 0755 /usr/local/bin/gitleaks /usr/local/bin/trivy; \
 rm -f /tmp/gitleaks.tar.gz /tmp/gitleaks_checksums.txt /tmp/trivy.tar.gz /tmp/trivy_checksums.txt

COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
COPY scripts ./scripts
COPY docker-entrypoint.sh ./
RUN chmod +x docker-entrypoint.sh \
 && useradd --system --no-create-home secureflow \
 && mkdir -p /tmp/trivy-cache /tmp/secureflow-home \
 && chown -R secureflow /srv /tmp/trivy-cache /tmp/secureflow-home
USER secureflow

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status==200 else 1)"
ENTRYPOINT ["./docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
