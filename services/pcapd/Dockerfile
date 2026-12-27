# v3.2: one image, two roles - the capture sidecar (python -m nids_core.pcapring capture, in a sensor's network
# namespace, CAP_NET_RAW, runs as root) and pcapd (flow extraction over the rings, read-only mounts). Standard library only.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY services/pcapd/pcapd.py /srv/services/pcapd/pcapd.py
RUN useradd --system --uid 10011 pcapd
USER pcapd
EXPOSE 8011
CMD ["python", "/srv/services/pcapd/pcapd.py"]
