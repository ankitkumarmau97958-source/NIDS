# Sensor agent sidecar (v1.5): fleet registration, heartbeats, custom-ruleset sync. Same deps as fleet.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 NIDS_SRC=/srv
WORKDIR /srv
RUN pip install --timeout 120 --retries 10 "grpcio==1.86.1" "protobuf>=7.35.1,<8" "psycopg[binary]>=3.2,<4"
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY sensor/agent.py /srv/agent.py
CMD ["python", "/srv/agent.py"]
