FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
RUN pip install --timeout 120 --retries 10 "grpcio==1.86.1" "protobuf>=7.35.1,<8" "psycopg[binary]>=3.2,<4"
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY services/fleet/fleet_mgr.py /srv/services/fleet/fleet_mgr.py
RUN useradd --system --uid 10005 fleet
USER fleet
EXPOSE 50051 8005
CMD ["python", "/srv/services/fleet/fleet_mgr.py"]
