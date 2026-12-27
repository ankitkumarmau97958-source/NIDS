FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
RUN pip install "confluent-kafka>=2.5,<3" "jsonschema>=4.22,<5"
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY storage/schemas /srv/schemas
COPY services/ingestor/ingestor.py /srv/ingestor.py
RUN useradd --system --uid 10002 ingest
USER ingest
EXPOSE 8001
CMD ["python", "/srv/ingestor.py"]
