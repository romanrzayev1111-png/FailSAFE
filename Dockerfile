# FailSafe container image.
# Default: the offline demo (cached DNS, no outbound queries) on port 8765.
#   docker build -t failsafe .
#   docker run --rm -p 8765:8765 failsafe
# Live DNS: docker run --rm -p 8765:8765 -e FAILSAFE_OFFLINE= -v failsafe-data:/data failsafe
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    FAILSAFE_OFFLINE=1 \
    FAILSAFE_DB_PATH=/data/failsafe.db

WORKDIR /srv/failsafe

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app/ app/
COPY fixtures/ fixtures/
COPY scripts/ scripts/

# unprivileged user; the database lives in /data (mount a volume to keep it)
RUN useradd --create-home --uid 10001 failsafe \
    && mkdir -p /data \
    && chown failsafe:failsafe /data
USER failsafe
VOLUME ["/data"]

EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/scan', timeout=4)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8765"]
