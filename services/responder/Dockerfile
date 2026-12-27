# v3.3 responder: applies approved blocks. One image, two roles: the responder (database, metrics, backends) and
# the nft agent (`python -m nids_core.responders agent`), which sits in the protected host's network namespace
# with no network I/O and applies the blocklist the responder writes to a shared volume. CAP_NET_ADMIN lives on
# the nft binary only (file capability); both run as an unprivileged user.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
RUN apt-get update && apt-get install -y --no-install-recommends nftables libcap2-bin \
    && setcap cap_net_admin+ep /usr/sbin/nft && apt-get purge -y libcap2-bin && rm -rf /var/lib/apt/lists/*
RUN pip install "psycopg[binary]>=3.2,<4"
COPY VERSION /srv/VERSION
COPY nids_core /srv/nids_core
COPY services/responder/responder.py /srv/services/responder/responder.py
RUN useradd --system --uid 10012 responder && mkdir /state && chown responder /state
USER responder
EXPOSE 8012
CMD ["python", "/srv/services/responder/responder.py"]
