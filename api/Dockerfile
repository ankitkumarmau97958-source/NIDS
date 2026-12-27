FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv

COPY api/requirements.txt /srv/requirements.txt
RUN pip install -r /srv/requirements.txt

COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY storage/schemas /srv/schemas
COPY api/app /srv/app

RUN useradd --system --uid 10001 nids && mkdir -p /custom && chown nids /custom
USER nids

EXPOSE 8000
HEALTHCHECK --interval=5s --timeout=3s --retries=20 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1
# keep-alive above any poller or proxy idle time: at the default 5 s, a client polling every ~5 s races the
# server closing the connection and gets "server disconnected without a response"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--timeout-keep-alive", "75"]
