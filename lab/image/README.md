# Prebuilt lab image

A Lima VM disk with everything the lab installs already in it: Docker, Tetragon and PYRE's eBPF
policies, the gateway and researcher box images, the pre-pulled base images, and the Python packages
PYRE needs in the lab (a wheelhouse in `/opt/pyre/wheels`). Creating or resetting a lab from it is one
download and then no network at all, which also makes a reset possible somewhere without internet.

## How the web uses it

**Create lab** and **Reset lab** on the Lab page look up the image for this machine's architecture in
[`images.yaml`](images.yaml). When there is one, PYRE writes a Lima template with that image first and
the stock Ubuntu image second, so a failed download falls back to the old way (install everything,
about 10 minutes). Lima keeps the download in its cache, so later resets do not fetch it again.
After the VM starts, PYRE copies itself in (packages from the wheelhouse) and runs `bootstrap.sh`, which
finds everything already in place and only refreshes the eBPF policies and the lab marker.

To use a copy on disk instead of the download, for example on a laptop that has to work offline:

```bash
PYRE_LAB_IMAGE=~/Downloads/pyre-lab-arm64-20261217.qcow2 .venv/bin/pyre-web
```

A `.sha256` file next to it is used as the checksum when it is there. `PYRE_LAB_IMAGE=off` ignores the
image and creates the lab from the stock Ubuntu image.

## What is not in it

The image is built from the committed tree (`git archive HEAD`) and then cleaned: no user account, no
home directory, no ssh keys or host keys, no cloud-init state or machine id, no logs, runs or containers,
and no lab marker. Lima creates the user of whoever runs the lab on first boot, and cloud-init makes the
machine new. Samples kept out of the repository (`corpus-local/`) are never in it.

## Building it

On an Apple Silicon Mac with Lima 2.x and `qemu-img` (`brew install qemu`), from the repo root, with
`lab/` and `pyproject.toml` committed:

```bash
bash lab/image/build.sh
```

It creates a temporary VM from the lab template (24 GiB disk, grown to the template's size when a lab
is created from it), runs the bootstrap and builds the wheelhouse, runs [`clean-guest.sh`](clean-guest.sh)
inside it, and writes `dist/lab-image/pyre-lab-arm64-<date>.qcow2` (zstd-compressed qcow2) with its
`.sha256`. It prints the entry to add to `images.yaml` once the file is published.

The x86_64 image for Linux hosts is built the same way on an x86_64 Linux machine with KVM.
