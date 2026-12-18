# CodeGuardian AI - report_validator_agent (A2A service). Build context: repository root.
#   az acr build -r $ACR -t report_validator_agent:$GIT_SHA -f services/report_validator_agent/Dockerfile .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DATA_DIR=/data WORK_DIR=/work
WORKDIR /app
COPY requirements/ requirements/
RUN pip install -r requirements/report_validator.txt
COPY common/ common/
COPY rag/ rag/
COPY services/__init__.py services/
COPY services/report_validator_agent/ services/report_validator_agent/

RUN useradd --uid 10001 --create-home appuser && mkdir -p /data /work && chown -R appuser /app /data /work
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "services.report_validator_agent.a2a_server:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-access-log"]
