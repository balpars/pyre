# PYRE gateway/sinkhole. The only NET_ADMIN container on the lab network.
# Forwards nothing to the outside: all TCP is REDIRECTed to a local listener,
# all DNS names (except lab names) resolve to the gateway's own IP.
FROM python:3.12.7-alpine3.20
RUN apk add --no-cache iptables openssl
COPY sinkhole.py entrypoint.sh /opt/pyre/
RUN chmod 0755 /opt/pyre/entrypoint.sh
LABEL org.opencontainers.image.title="pyre-gateway"
ENTRYPOINT ["/opt/pyre/entrypoint.sh"]
