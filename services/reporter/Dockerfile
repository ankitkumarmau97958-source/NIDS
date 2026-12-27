# v3.4 reporter: scheduled and on-demand PDF reports (MTTD / MTTA / MTTR, ATT&CK heatmap) into PostgreSQL.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
RUN pip install "psycopg[binary]>=3.2,<4" "reportlab>=4.2,<6"
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY services/reporter/reporter.py /srv/services/reporter/reporter.py
RUN useradd --system --uid 10013 reporter
USER reporter
EXPOSE 8013
CMD ["python", "/srv/services/reporter/reporter.py"]
