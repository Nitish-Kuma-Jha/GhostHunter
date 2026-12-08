FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN useradd -m -u 10001 sentinelx
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend ./backend
COPY frontend ./frontend
COPY migrations ./migrations
COPY alembic.ini .
COPY data ./data
RUN mkdir -p /app/models && chown -R sentinelx /app/models
USER sentinelx
WORKDIR /app/backend
ENV SENTINELX_ENV=production SENTINELX_MODELS_DIR=/app/models
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/health')"
# Single worker: the live hub and detector windows are in-process (see docs/ARCHITECTURE.md)
CMD ["sh", "-c", "cd /app && alembic upgrade head && cd backend && uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1 --proxy-headers"]
