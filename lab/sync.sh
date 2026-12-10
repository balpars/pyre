#!/usr/bin/env bash
# Copies the working tree to the lab VM (temporary non-git path; after the first commit
# it switches to the bare-repo + ssh push path). Host -> guest, one way.
# Usage: lab/sync.sh [ssh-host]
#   Lima (Mac and Linux): ~/.lima/pyre-lab/ssh.config is used automatically if present (host: lima-pyre-lab).
#   Other:                the host from ~/.ssh/config (default: pyre-lab).
# Works with GNU tar (Linux) and bsdtar (Mac); COPYFILE_DISABLE only matters on Mac.
set -euo pipefail

SSH=(ssh)
LIMA_SSH_CONFIG="$HOME/.lima/pyre-lab/ssh.config"
if [[ $# -eq 0 && -f "$LIMA_SSH_CONFIG" ]]; then
  SSH=(ssh -F "$LIMA_SSH_CONFIG")
  HOST=lima-pyre-lab
else
  HOST="${1:-pyre-lab}"
fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Remote side: `sudo pyre doctor` can leave root-owned __pycache__; take ownership back first.
REMOTE='set -e
sudo -n chown -R "$(id -u):$(id -g)" ~/pyre ~/pyre.new 2>/dev/null || true
rm -rf ~/pyre.new && mkdir -p ~/pyre.new && tar -xf - -C ~/pyre.new
if [ -d ~/pyre/.venv ]; then mv ~/pyre/.venv ~/pyre.new/.venv; fi
# The run store is not in git: keep the runs made in the lab across syncs.
if [ -d ~/pyre/runs ]; then mv ~/pyre/runs ~/pyre.new/runs; fi
rm -rf ~/pyre && mv ~/pyre.new ~/pyre
cd ~/pyre
# A fresh Ubuntu cloud image has no python3-venv; a half-built venv has no pip, so rebuild it.
if [ ! -x .venv/bin/pip ]; then
  rm -rf .venv
  if ! python3 -m venv .venv >/dev/null 2>&1; then
    echo "installing python3-venv"
    rm -rf .venv
    sudo -n apt-get update -qq
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv >/dev/null
    python3 -m venv .venv
  fi
fi
.venv/bin/pip install -q -e ".[dev]"
echo "synced: $(hostname):~/pyre"'

# Deleted but not yet committed files stay in the list; only files that exist go to tar.
# corpus-local/ is git-ignored (samples that must not be published) but the lab needs it.
{ git ls-files -co --exclude-standard -z; git ls-files -oi --exclude-standard -z -- corpus-local; } \
  | while IFS= read -r -d '' f; do if [[ -e "$f" ]]; then printf '%s\0' "$f"; fi; done \
  | COPYFILE_DISABLE=1 tar --no-xattrs --null -T - -cf - | "${SSH[@]}" "$HOST" "$REMOTE"
