FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
# identical to the TI image up to here, so the pip layer is shared from the build cache
RUN pip install "confluent-kafka>=2.5,<3" "jsonschema>=4.22,<5" "maxminddb>=2.6,<3" "psycopg[binary]>=3.2,<4"
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY storage/schemas /srv/schemas
COPY services/behavior/behavior_service.py /srv/services/behavior/behavior_service.py
RUN useradd --system --uid 10006 behavior
USER behavior
EXPOSE 8006
CMD ["python", "/srv/services/behavior/behavior_service.py"]
