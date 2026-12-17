#!/usr/bin/env bash
# Copies the working tree to the lab VM (temporary non-git path; after the first commit
# it switches to the bare-repo + ssh push path). Host -> guest, one way.
# Usage: lab/sync.sh [ssh-destination [ssh options...]]
#   Lima (Mac and Linux): with no arguments, ~/.lima/pyre-lab/ssh.config is used if present (host: lima-pyre-lab).
#   Your own lab host:    lab/sync.sh user@host [-p 2222] [-i ~/.ssh/key] (or a Host alias from ~/.ssh/config).
# Works with GNU tar (Linux) and bsdtar (Mac); COPYFILE_DISABLE only matters on Mac.
set -euo pipefail

SSH=(ssh)
LIMA_SSH_CONFIG="$HOME/.lima/pyre-lab/ssh.config"
if [[ $# -eq 0 && -f "$LIMA_SSH_CONFIG" ]]; then
  SSH=(ssh -F "$LIMA_SSH_CONFIG")
  HOST=lima-pyre-lab
else
  HOST="${1:-pyre-lab}"
  if [[ $# -gt 0 ]]; then shift; fi
  if [[ "$HOST" == -* ]]; then echo "sync.sh: the first argument is the ssh destination" >&2; exit 2; fi
  SSH=(ssh -o ForwardAgent=no -o ForwardX11=no "$@")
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
# The prebuilt lab image carries the Python packages (lab/image/): no network needed. If they no
# longer match pyproject.toml, install from PyPI as usual.
if [ -d /opt/pyre/wheels ] && .venv/bin/pip install -q --no-index --find-links /opt/pyre/wheels -e ".[dev]" 2>/dev/null; then
  echo "python packages from the lab image"
else
  .venv/bin/pip install -q -e ".[dev]"
fi
echo "synced: $(hostname):~/pyre"'

# Deleted but not yet committed files stay in the list; only files that exist go to tar.
# corpus-local/ is git-ignored (samples that must not be published) but the lab needs it.
{ git ls-files -co --exclude-standard -z; git ls-files -oi --exclude-standard -z -- corpus-local; } \
  | while IFS= read -r -d '' f; do if [[ -e "$f" ]]; then printf '%s\0' "$f"; fi; done \
  | COPYFILE_DISABLE=1 tar --no-xattrs --null -T - -cf - | "${SSH[@]}" "$HOST" "$REMOTE"
