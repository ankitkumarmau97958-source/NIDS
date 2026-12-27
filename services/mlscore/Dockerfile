FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
# identical to the TI image up to here, so the first pip layer is shared from the build cache
RUN pip install "confluent-kafka>=2.5,<3" "jsonschema>=4.22,<5" "maxminddb>=2.6,<3" "psycopg[binary]>=3.2,<4"
# onnxruntime + numpy from wheels fetched on the host (tools: see README v2.1), so a flaky link cannot break
# the image build halfway through a 28 MB download
COPY build/wheels /tmp/wheels
RUN pip install --no-index --find-links /tmp/wheels "onnxruntime==1.32.0" "numpy>=2,<3" && rm -rf /tmp/wheels
# no ONNX Runtime usage telemetry from a security sensor
ENV ORT_DISABLE_TELEMETRY=1
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY storage/schemas /srv/schemas
COPY models/flow-xgb/model.onnx models/flow-xgb/explainer.npz models/flow-xgb/metadata.json /srv/models/flow-xgb/
COPY services/mlscore/mlscore_service.py /srv/services/mlscore/mlscore_service.py
RUN useradd --system --uid 10007 mlscore && mkdir -p /var/lib/nids/mlscore && chown mlscore /var/lib/nids/mlscore
USER mlscore
EXPOSE 8007
CMD ["python", "/srv/services/mlscore/mlscore_service.py"]
