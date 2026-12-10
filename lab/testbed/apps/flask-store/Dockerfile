# PYRE testbed app: Flask on Debian with a helper store service (apt + pip). Lab-only.
FROM debian:bookworm-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app app

COPY requirements.txt /app/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r /app/requirements.txt

COPY app.py /app/app.py

# Declared after the dependencies so both variants share the cached layers above.
ARG PYRE_VARIANT=vulnerable
ENV PYRE_VARIANT=${PYRE_VARIANT}

WORKDIR /app
USER app
CMD ["/opt/venv/bin/gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app:app"]
