FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
# identical to the TI / mlscore images up to here, so these pip layers are shared from the build cache
RUN pip install "confluent-kafka>=2.5,<3" "jsonschema>=4.22,<5" "maxminddb>=2.6,<3" "psycopg[binary]>=3.2,<4"
COPY build/wheels /tmp/wheels
RUN pip install --no-index --find-links /tmp/wheels "onnxruntime==1.32.0" "numpy>=2,<3" && rm -rf /tmp/wheels
# no ONNX Runtime usage telemetry from a security sensor
ENV ORT_DISABLE_TELEMETRY=1
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY storage/schemas /srv/schemas
COPY models/host-anomaly/iforest.onnx models/host-anomaly/autoencoder.onnx models/host-anomaly/iforest_explainer.npz \
     models/host-anomaly/metadata.json /srv/models/host-anomaly/
COPY services/anomaly/anomaly_service.py /srv/services/anomaly/anomaly_service.py
RUN useradd --system --uid 10008 anomaly && mkdir -p /var/lib/nids/anomaly && chown anomaly /var/lib/nids/anomaly
USER anomaly
EXPOSE 8008
CMD ["python", "/srv/services/anomaly/anomaly_service.py"]
