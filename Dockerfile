FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENTOS_ENV=production \
    AGENTOS_HOST=0.0.0.0 \
    AGENTOS_PORT=8765 \
    AGENTOS_DB_PATH=/data/agentos.db \
    AGENTOS_OPEN_BROWSER=false

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --system agentos \
    && useradd --system --gid agentos --no-create-home --shell /usr/sbin/nologin agentos \
    && mkdir -p /data \
    && chown agentos:agentos /data

COPY --chown=agentos:agentos agentos ./agentos
COPY --chown=agentos:agentos static ./static
COPY --chown=agentos:agentos run.py worker.py ./

USER agentos
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health/live', timeout=3)" || exit 1

CMD ["python", "-P", "run.py"]

