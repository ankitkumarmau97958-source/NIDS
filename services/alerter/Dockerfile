FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
RUN pip install "confluent-kafka>=2.5,<3" "jsonschema>=4.22,<5" "maxminddb>=2.6,<3" "psycopg[binary]>=3.2,<4"
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY storage/schemas /srv/schemas

COPY services/alerter/alerter.py /srv/services/alerter/alerter.py
RUN useradd --system --uid 10005 alerter
USER alerter
EXPOSE 8004
CMD ["python", "/srv/services/alerter/alerter.py"]
