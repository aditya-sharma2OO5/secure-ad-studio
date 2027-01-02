FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

RUN pip install --no-cache-dir pip-audit==2.10.1 && \
    groupadd --system --gid 10003 depscan && \
    useradd --system --uid 10003 --gid depscan --home-dir /nonexistent --shell /usr/sbin/nologin depscan && \
    mkdir -p /app && \
    chown -R 10003:10003 /app

WORKDIR /app
COPY scanner.py /app/scanner.py

USER 10003:10003
CMD ["python", "/app/scanner.py"]
