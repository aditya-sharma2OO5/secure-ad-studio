FROM mcr.microsoft.com/playwright/python:v1.58.0-noble@sha256:678457c4c323b981d8b4befc57b95366bb1bb6aa30057b1269f6b171e8d9975a

RUN pip install --no-cache-dir playwright==1.58.0 && \
    groupadd --system --gid 10002 synth && \
    useradd --system --uid 10002 --gid synth --create-home --shell /usr/sbin/nologin synth

WORKDIR /app
COPY monitor.py /app/monitor.py
RUN chown -R 10002:10002 /app

USER 10002:10002
ENTRYPOINT ["python", "-u", "/app/monitor.py"]
