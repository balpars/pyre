#!/usr/bin/env bash
# Builds the prebuilt lab image: a Lima VM disk with Docker, Tetragon, the lab images and the Python
# packages already installed. Creating or resetting a lab from it needs one download and no network
# after that (lab/image/README.md). Run on the machine that builds releases, from the repo root.
#
#   bash lab/image/build.sh            # macOS on Apple Silicon -> dist/lab-image/pyre-lab-arm64-<date>.qcow2
#
# Needs Lima 2.x and qemu-img (`brew install qemu`). The image is built from the committed tree
# (`git archive HEAD`), so local-only files (corpus-local/, runs/) never go into it.
set -euo pipefail

NAME=pyre-lab-image-build
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/dist/lab-image"
log() { printf '\n== %s\n' "$*"; }

case "$(uname -s)/$(uname -m)" in
  Darwin/arm64) ARCH=arm64; TEMPLATE=lab/lima/pyre-lab-mac.yaml ;;
  Linux/x86_64) ARCH=amd64; TEMPLATE=lab/lima/pyre-lab-linux.yaml ;;
  *) echo "build.sh: unsupported host $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac
command -v limactl >/dev/null || { echo "build.sh: Lima is not installed" >&2; exit 1; }
command -v qemu-img >/dev/null || { echo "build.sh: qemu-img is missing (brew install qemu)" >&2; exit 1; }
cd "$ROOT"
[[ -z "$(git status --porcelain -- lab pyproject.toml)" ]] \
  || { echo "build.sh: commit lab/ and pyproject.toml first (the image is built from HEAD)" >&2; exit 1; }

COMMIT=$(git rev-parse --short HEAD)
DATE=$(date -u +%Y%m%d)
FILE="pyre-lab-$ARCH-$DATE.qcow2"
mkdir -p "$OUT"
sh_in() { limactl shell --workdir / "$NAME" -- "$@"; }

log "Fresh build VM ($NAME, from $TEMPLATE, 24 GiB disk; the lab grows it on first boot)"
limactl delete --force "$NAME" >/dev/null 2>&1 || true
# A neutral user: nothing of the person who builds the image (name, home) lands on its disk.
limactl create --tty=false --name "$NAME" --set '.disk = "24GiB" | .user.name = "pyrebuild"' "$TEMPLATE"
limactl start --tty=false "$NAME"

log "Copy the committed tree ($COMMIT)"
git archive HEAD | sh_in bash -c 'rm -rf /tmp/pyre-src && mkdir /tmp/pyre-src && tar -xf - -C /tmp/pyre-src'

log "Bootstrap: Docker, Tetragon, lab images"
sh_in sudo bash /tmp/pyre-src/lab/bootstrap.sh /tmp/pyre-src

log "Python wheelhouse (/opt/pyre/wheels) for an offline code sync"
sh_in bash -c 'set -e
python3 -m venv /tmp/wv
/tmp/wv/bin/pip install -q --upgrade pip
/tmp/wv/bin/pip wheel -q -w /tmp/wheels "/tmp/pyre-src[dev]" hatchling editables
rm -f /tmp/wheels/pyre-*.whl
sudo install -d -m 0755 /opt/pyre
sudo rm -rf /opt/pyre/wheels && sudo mv /tmp/wheels /opt/pyre/wheels
sudo chown -R root:root /opt/pyre/wheels
ls /opt/pyre/wheels | wc -l'
sh_in sudo bash -c "printf 'commit=%s\nbuilt=%s\narch=%s\n' $COMMIT $DATE $ARCH > /opt/pyre/image-info"

log "Remove the build user, machine identity and logs, trim, power off"
sh_in sudo install -m 0755 /tmp/pyre-src/lab/image/clean-guest.sh /root/clean-guest.sh
sh_in sudo systemd-run --unit pyre-image-clean --collect bash /root/clean-guest.sh "$(sh_in id -un)"
for _ in $(seq 1 120); do
  st=$(limactl list --format '{{.Status}}' "$NAME" 2>/dev/null || true)
  [[ "$st" == "Stopped" ]] && break
  sleep 5
done
[[ "$st" == "Stopped" ]] || limactl stop "$NAME"

log "Convert to a compressed qcow2: $OUT/$FILE"
qemu-img convert -p -O qcow2 -c -o compression_type=zstd "$HOME/.lima/$NAME/disk" "$OUT/$FILE"
log "Check the image holds nothing of this machine or its user"
# The patterns stay on this machine: they are only searched for, never written anywhere.
RAW="$OUT/.scan.raw"
qemu-img convert -O raw "$OUT/$FILE" "$RAW"
PATTERNS=("/home/$USER" "$USER.linux" "$USER.guest" "/Users/$USER" "$(hostname -s)")
EMAIL=$(git config user.email || true); [[ -n "$EMAIL" ]] && PATTERNS+=("$EMAIL")
for pub in "$HOME"/.lima/_config/user.pub "$HOME"/.ssh/*.pub; do
  [[ -f "$pub" ]] && PATTERNS+=("$(cut -d' ' -f2 "$pub" | cut -c1-40)")
done
FOUND=0
for pat in "${PATTERNS[@]}"; do
  [[ ${#pat} -ge 6 ]] || continue
  if LC_ALL=C grep -a -q -F -- "$pat" "$RAW"; then echo "found on the image: a ${#pat}-character pattern (${pat:0:4}...)"; FOUND=1; fi
done
rm -f "$RAW"
if [[ $FOUND -ne 0 ]]; then
  rm -f "$OUT/$FILE"
  echo "build.sh: the image still holds data of this machine; not keeping it" >&2
  limactl delete --force "$NAME" >/dev/null
  exit 1
fi
echo "nothing found"
( cd "$OUT" && shasum -a 256 "$FILE" > "$FILE.sha256" )
SIZE=$(stat -f %z "$OUT/$FILE" 2>/dev/null || stat -c %s "$OUT/$FILE")
limactl delete --force "$NAME" >/dev/null

log "Done"
cat "$OUT/$FILE.sha256"
printf 'size: %s bytes, commit %s\n' "$SIZE" "$COMMIT"
echo "Entry for lab/image/images.yaml:"
printf '  %s:\n    file: %s\n    sha256: %s\n    size: %s\n    commit: %s\n' \
  "$ARCH" "$FILE" "$(cut -d' ' -f1 "$OUT/$FILE.sha256")" "$SIZE" "$COMMIT"
