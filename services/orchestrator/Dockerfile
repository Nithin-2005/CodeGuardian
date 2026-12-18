# CodeGuardian AI - orchestrator (API, webhook, LangGraph workflow, UI). Build context: repository root.
#   az acr build -r $ACR -t orchestrator:$GIT_SHA -f services/orchestrator/Dockerfile .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DATA_DIR=/data WORK_DIR=/work
WORKDIR /app
COPY requirements/ requirements/
RUN pip install -r requirements/orchestrator.txt
COPY common/ common/
COPY rag/ rag/
COPY services/__init__.py services/
COPY services/orchestrator/ services/orchestrator/
COPY services/report_agent/ services/report_agent/
COPY evaluation/ evaluation/
RUN useradd --uid 10001 --create-home appuser && mkdir -p /data /work && chown -R appuser /app /data /work
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "services.orchestrator.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-access-log"]
