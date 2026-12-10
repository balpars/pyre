# PYRE researcher box: a realistic developer machine that
# runs the PoC. amd64; same digest on both machines.
# Honeytokens are NOT baked into the image: regenerated for every run and planted at run time.
# The lab marker (/etc/pyre-lab) is deliberately ABSENT, so a PoC probing its environment
# does not notice the sandbox.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      ca-certificates curl wget git netcat-openbsd openssh-client unzip less vim-tiny \
      python3 python3-pip python3-venv python3-requests \
      openjdk-8-jdk-headless openjdk-11-jdk-headless maven \
      golang-go ruby nodejs npm \
 && rm -rf /var/lib/apt/lists/* \
 && userdel -r ubuntu 2>/dev/null || true \
 && useradd -m -u 1000 -s /bin/bash alice \
 && mkdir -p /work && chown alice:alice /work

USER alice
WORKDIR /work
CMD ["sleep", "infinity"]
