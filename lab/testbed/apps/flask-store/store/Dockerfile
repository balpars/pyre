# PYRE testbed helper: a tiny key-value log over HTTP (Python stdlib). Lab-only.
FROM python:3.12-alpine
RUN adduser -D -u 10002 store && mkdir /data && chown store /data
COPY store.py /store.py
USER store
CMD ["python3", "-u", "/store.py"]
