#!/usr/bin/env bash
# Runs as root inside the image build VM (lab/image/build.sh), right before the VM is turned into the
# prebuilt lab image. It removes everything that belongs to this one machine or to the person who
# built it, so every lab created from the image starts as a new machine:
#   - the build user and its home (Lima creates the user of whoever runs the lab on first boot)
#   - cloud-init state, the cloud-init seed (it holds the build user's ssh key), machine-id
#   - ssh host keys (cloud-init makes new ones on first boot)
#   - containers, logs, runs, caches, the lab marker (bootstrap writes it again)
# Docker, Tetragon, the lab images and the Python wheelhouse (/opt/pyre/wheels) stay.
# Ends by trimming the disk (freed blocks become holes, so the image stays small) and powering off.
set -uo pipefail

BUILD_USER="${1:?usage: clean-guest.sh <build-user>}"
log() { printf '[clean] %s\n' "$*"; }
sleep 3 # let the ssh session that started this return

log "containers, networks, volumes, build cache"
docker ps -aq | xargs -r docker rm -f >/dev/null
docker network prune -f >/dev/null
docker volume prune -af >/dev/null
docker builder prune -af >/dev/null
docker image prune -f >/dev/null
systemctl stop docker docker.socket containerd 2>/dev/null

log "lab state and caches"
rm -f /etc/pyre-lab
rm -rf /var/lib/pyre /var/log/pyre/tetragon/* /tmp/* /var/tmp/*
apt-get clean
rm -rf /var/lib/apt/lists/* /root/.cache /root/.bash_history /root/.lesshst

log "build user: $BUILD_USER"
pkill -KILL -u "$BUILD_USER" 2>/dev/null
userdel -f -r "$BUILD_USER" 2>/dev/null
rm -rf "/home/$BUILD_USER" "/home/$BUILD_USER.linux"
rm -f /etc/sudoers.d/90-lima-users /etc/sudoers.d/90-cloud-init-users "/var/lib/systemd/linger/$BUILD_USER"

log "cloud-init, machine identity, ssh host keys"
cloud-init clean --logs --seed --machine-id --configs all >/dev/null 2>&1 \
  || { cloud-init clean --logs --seed >/dev/null 2>&1; truncate -s 0 /etc/machine-id; }
rm -f /var/lib/dbus/machine-id /etc/ssh/ssh_host_*
echo pyre-lab >/etc/hostname
for f in passwd shadow group gshadow subuid subgid; do  # the "-" backups still list the build user
  [[ -e "/etc/$f" ]] && cp -p "/etc/$f" "/etc/$f-"
done

# Logs last, so the cleanup's own lines (and the build VM's name) go too.
log "logs"
systemctl stop rsyslog syslog.socket 2>/dev/null
journalctl --rotate >/dev/null 2>&1
journalctl --vacuum-time=1s >/dev/null 2>&1
rm -rf /var/log/journal/*/*
find /var/log -type f \( -name '*.gz' -o -name '*.[0-9]' -o -name '*.old' \) -delete
find /var/log -type f -exec truncate -s 0 {} +

log "trim and power off"
sync
fstrim -av
systemctl poweroff
