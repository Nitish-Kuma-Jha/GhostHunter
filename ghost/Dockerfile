FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
RUN useradd -m -u 10002 ghost && mkdir -p /data && chown ghost /data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ghost_informer ./ghost_informer
USER ghost
ENV GHOST_DB=/data/ghost.db GHOST_OUTBOX_FILE=/data/ghost_alerts.jsonl GHOST_HEARTBEAT_FILE=/data/ghost.heartbeat
EXPOSE 9000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:9000/health')"
CMD ["uvicorn", "ghost_informer.server:app", "--host", "0.0.0.0", "--port", "9000", "--workers", "1"]
