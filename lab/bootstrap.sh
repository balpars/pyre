#!/usr/bin/env bash
# PYRE lab bootstrap — Ubuntu 24.04 (shared by VirtualBox pyre-lab and Lima).
# As root, idempotent. Usage: sudo lab/bootstrap.sh [repo-root]
# Steps that are already done are skipped (packages installed, images present and built from the
# same sources), so on the prebuilt lab image (lab/image/) it finishes in seconds and needs no network.
set -euo pipefail

REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
TETRAGON_IMAGE="quay.io/cilium/tetragon:v1.8.0"
POLICY_DIR=/etc/pyre/tetragon/policies
EXPORT_DIR=/var/log/pyre/tetragon
PREPULL_IMAGES=(
  "busybox:1.36.1-musl"
  "vulhub/httpd:2.4.49"
)

log() { printf '[bootstrap] %s\n' "$*"; }

# An image is fetched or built only when it is missing; a built image carries the hash of its
# build directory, so a changed Dockerfile is rebuilt.
have_image() { docker image inspect "$1" >/dev/null 2>&1; }
pull_once() {  # image [platform]
  if have_image "$1"; then log "  $1: present"; return; fi
  docker pull -q ${2:+--platform "$2"} "$1" >/dev/null
}
build_once() {  # tag dir [platform]
  local hash
  hash=$(cd "$2" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16)
  if [[ "$(docker image inspect -f '{{ index .Config.Labels "pyre.src" }}' "$1" 2>/dev/null)" == "$hash" ]]; then
    log "  $1: up to date"; return
  fi
  # One retry: a package mirror that drops a download fails the whole build (apt exit code 4).
  docker build -q ${3:+--platform "$3"} --label "pyre.src=$hash" -t "$1" "$2" >/dev/null \
    || { log "  $1: build failed, trying once more"; docker build -q ${3:+--platform "$3"} --label "pyre.src=$hash" -t "$1" "$2" >/dev/null; }
}

[[ $EUID -eq 0 ]] || { echo "root required: sudo $0" >&2; exit 1; }
. /etc/os-release
[[ "$ID" == "ubuntu" ]] || { echo "only Ubuntu is supported ($ID)" >&2; exit 1; }
[[ -e /sys/kernel/btf/vmlinux ]] || { echo "no BTF: /sys/kernel/btf/vmlinux" >&2; exit 1; }

log "lab marker: /etc/pyre-lab"
cat >/etc/pyre-lab <<EOF
# This machine is a PYRE lab. Lab commands (doctor, real detonation) run only while
# this file exists. Do not copy it to a developer machine.
host=$(hostname)
created=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF

PACKAGES=(ca-certificates curl gnupg tcpdump iproute2 jq python3-venv python3-pip)
export DEBIAN_FRONTEND=noninteractive
if dpkg -s "${PACKAGES[@]}" >/dev/null 2>&1; then
  log "packages: already installed"
else
  log "packages"
  apt-get update -qq
  apt-get install -y -qq "${PACKAGES[@]}" >/dev/null
fi

if ! command -v docker >/dev/null; then
  log "docker-ce (official repo)"
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    >/etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
fi
systemctl enable --now docker >/dev/null

# The gateway uses REDIRECT in its own namespace; a container cannot load modules.
log "netfilter modules (for REDIRECT)"
printf '%s\n' nf_nat xt_REDIRECT iptable_nat >/etc/modules-load.d/pyre.conf
for m in nf_nat xt_REDIRECT iptable_nat; do modprobe "$m" || true; done

# Copy Fail (CVE-2026-31431): through AF_ALG's algif_aead an unprivileged process in any container
# can corrupt the page cache of a file it can only read and become root on this VM. Nothing in the
# lab needs the module; a Copy Fail target runs in a microVM with its own kernel. `pyre doctor`
# checks this (copy_fail_guard).
log "kernel: block algif_aead (Copy Fail)"
printf '%s\n' "install algif_aead /bin/false" >/etc/modprobe.d/pyre-lab.conf
modprobe -r algif_aead 2>/dev/null || true

log "Tetragon policies -> $POLICY_DIR"
install -d -m 0755 "$POLICY_DIR" "$EXPORT_DIR"
rm -f "$POLICY_DIR"/*.yaml
cp "$REPO"/lab/tetragon/policies/*.yaml "$POLICY_DIR"/

# Events without a container id (host processes: dockerd, runc, iptables, udev) were ~72% of the
# export after the policy filters and are never used: normalize maps events by container only.
log "Tetragon ($TETRAGON_IMAGE)"
pull_once "$TETRAGON_IMAGE"
docker rm -f tetragon >/dev/null 2>&1 || true
docker run -d --name tetragon --restart unless-stopped \
  --pid=host --cgroupns=host --privileged \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf:ro \
  -v "$POLICY_DIR":/etc/tetragon/tetragon.tp.d:ro \
  -v "$EXPORT_DIR":/var/log/tetragon \
  "$TETRAGON_IMAGE" \
  --export-filename /var/log/tetragon/tetragon.log \
  --export-file-max-size-mb 200 \
  --export-file-rotation-interval 0s \
  --export-denylist '{"container_id":["^$"]}' >/dev/null

log "gateway image (pyre/gateway:dev)"
build_once pyre/gateway:dev "$REPO"/lab/images/gateway

log "researcher box image (pyre/researcher:dev, amd64)"
build_once pyre/researcher:dev "$REPO"/lab/images/researcher linux/amd64

log "pre-pulled images (amd64: researcher box and target have the same digest on every machine)"
for img in "${PREPULL_IMAGES[@]}"; do pull_once "$img" linux/amd64; done

# On the prebuilt image everything above takes a second, and the lab check that follows would run
# before the eBPF programs are loaded.
log "waiting for Tetragon"
for _ in $(seq 1 60); do
  if docker logs tetragon 2>&1 | grep -c "Listening for events" >/dev/null; then ready=1; break; fi
  sleep 1
done
[[ -n "${ready:-}" ]] || { echo "Tetragon did not start: docker logs tetragon" >&2; exit 1; }

log "done: $(docker --version)"
