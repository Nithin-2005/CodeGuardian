# CodeGuardian AI - github-mcp (PR files, diff, check runs, reviews). Build context: repository root.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 DATA_DIR=/data
WORKDIR /app
COPY requirements/ requirements/
RUN pip install -r requirements/github.txt
COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/
COPY mcp_servers/github_mcp/ mcp_servers/github_mcp/
RUN useradd --uid 10001 --create-home appuser && mkdir -p /data && chown -R appuser /app /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "mcp_servers/github_mcp/server.py"]
