# CodeGuardian AI - analysis-mcp: Semgrep, Bandit, Ruff, pip-audit and Gitleaks behind MCP.
# Scanned code is never executed; give this app no outbound access beyond PyPI/OSV for pip-audit.
FROM python:3.12-slim
ARG GITLEAKS_VERSION=8.24.3
ARG SEMGREP_VERSION=1.189.0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 DATA_DIR=/data WORK_DIR=/work \
    SEMGREP_SEND_METRICS=off PATH="/opt/semgrep/bin:${PATH}"
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && \
    curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks && \
    apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
# Semgrep in its own virtualenv so its pinned dependencies never clash with the MCP SDK
RUN python -m venv /opt/semgrep-venv && /opt/semgrep-venv/bin/pip install "semgrep==${SEMGREP_VERSION}" && \
    mkdir -p /opt/semgrep/bin && ln -s /opt/semgrep-venv/bin/semgrep /opt/semgrep/bin/semgrep
WORKDIR /app
COPY requirements/ requirements/
RUN pip install -r requirements/analysis.txt
COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/
COPY mcp_servers/analysis_mcp/ mcp_servers/analysis_mcp/
RUN useradd --uid 10001 --create-home appuser && mkdir -p /data /work && chown -R appuser /app /data /work
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "mcp_servers/analysis_mcp/server.py"]
