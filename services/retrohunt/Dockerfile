# v4.4 retro-hunter: searches stored history for every new indicator; findings go to the detections topic.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
RUN pip install "confluent-kafka>=2.5,<3" "psycopg[binary]>=3.2,<4"
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY services/retrohunt/retrohunt.py /srv/services/retrohunt/retrohunt.py
RUN useradd --system --uid 10014 retrohunt
USER retrohunt
EXPOSE 8015
CMD ["python", "/srv/services/retrohunt/retrohunt.py"]
