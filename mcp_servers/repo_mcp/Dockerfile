# CodeGuardian AI - repo-mcp (MCP server, streamable HTTP). Build context: repository root.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 DATA_DIR=/data WORK_DIR=/work ALLOW_LOCAL_PATHS=false
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements/ requirements/
RUN pip install -r requirements/base.txt
COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/
COPY mcp_servers/repo_mcp/ mcp_servers/repo_mcp/
COPY evaluation/seeded_repo/ evaluation/seeded_repo/
RUN useradd --uid 10001 --create-home appuser && mkdir -p /data /work && chown -R appuser /app /data /work
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "mcp_servers/repo_mcp/server.py"]
