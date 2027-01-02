FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

RUN groupadd --system --gid 10001 obs && \
    useradd --system --uid 10001 --gid obs --home-dir /nonexistent --shell /usr/sbin/nologin obs && \
    mkdir -p /app /data && \
    chown -R 10001:10001 /app /data

WORKDIR /app
COPY obs_hub.py /app/obs_hub.py
USER 10001:10001
ENTRYPOINT ["python", "-u", "/app/obs_hub.py"]
