#!/bin/sh
# Gateway in its own network namespace: TCP catch-all + wildcard DNS (sinkhole.py).
# Privileges: only NET_ADMIN (iptables) and NET_BIND_SERVICE (:53).
set -eu

GW_IP="$(ip -4 -o addr show dev eth0 | awk '{split($4, a, "/"); print a[1]; exit}')"
[ -n "$GW_IP" ] || { echo '{"kind":"error","detail":"no eth0 IPv4"}'; exit 1; }

# All incoming TCP -> local listener (the original destination is read with SO_ORIGINAL_DST).
iptables -t nat -A PREROUTING -i eth0 -p tcp -j REDIRECT --to-ports 15001
# DNS sent to hard-coded resolvers (e.g. 8.8.8.8:53) should come to us too.
iptables -t nat -A PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 53

# A throwaway self-signed certificate for this run: TLS clients that do not verify it show their
# request in clear text; the others give up after the ClientHello.
export PYRE_TLS_CERT=/tmp/pyre-tls.crt PYRE_TLS_KEY=/tmp/pyre-tls.key
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=pyre-sinkhole" \
  -keyout "$PYRE_TLS_KEY" -out "$PYRE_TLS_CERT" >/dev/null 2>&1 \
  || { echo '{"kind":"error","detail":"could not create the TLS certificate"}'; unset PYRE_TLS_CERT PYRE_TLS_KEY; }

exec python3 -u /opt/pyre/sinkhole.py "$GW_IP"
